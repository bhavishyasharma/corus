//! An MMTel AS behind an S-CSCF, over an HSS, UDM and UDR on loopback,
//! with fake P-CSCFs.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use corus_cscf::reply;
use corus_ims_test::{Core, DOMAIN, Subscriber, Ue};
use corus_mmtel_as::MmtelAs;
use corus_sbi::client::SbiClient;
use corus_scscf::config::{HssConfig, IfcSet};
use corus_sip::{ClientEvent, Endpoint, Inbound, Message, Method, Peer, Request, Response, ServerHandle, Transport};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

pub const WAIT: Duration = Duration::from_secs(10);
const SI: &str = corus_mmtel_as::services::SERVICE_INDICATION;

pub struct Net {
    pub core: Core,
    pub scscf: SocketAddr,
    pub mmtel: Arc<MmtelAs>,
    pub as_addr: SocketAddr,
    caller: Endpoint,
    _stops: Vec<oneshot::Sender<()>>,
}

fn spt(group: u64, condition: Value) -> Value {
    let mut spt = json!({ "conditionNegated": false, "sptGroup": [group] });
    spt.as_object_mut()
        .unwrap()
        .extend(condition.as_object().unwrap().clone());
    spt
}

/// The AS has registrations and INVITEs of every session case; the
/// S-CSCF's originating requests come back to it as terminating ones.
pub async fn start(subscribers: &[Subscriber], tune: impl FnOnce(&mut corus_mmtel_as::Config)) -> Net {
    start_with(subscribers, |c, _| tune(c)).await
}

/// [`start`], tuning the AS's configuration knowing the S-CSCF's
/// address.
pub async fn start_with(subscribers: &[Subscriber], tune: impl FnOnce(&mut corus_mmtel_as::Config, SocketAddr)) -> Net {
    let mut stops = Vec::new();
    let mut stop = || {
        let (tx, rx) = oneshot::channel::<()>();
        stops.push(tx);
        async move {
            let _ = rx.await;
        }
    };
    let bind = || Endpoint::bind(corus_sip::Config::new("127.0.0.1:0".parse().unwrap()));

    let (scscf_endpoint, scscf_inbound) = bind().await.unwrap();
    let scscf = scscf_endpoint.local_addr(Transport::Udp).unwrap();
    let scscf_name = format!("sip:{scscf}");
    let core = Core::start(subscribers, &[&scscf_name]).await;

    let (as_endpoint, as_inbound) = bind().await.unwrap();
    let as_addr = as_endpoint.local_addr(Transport::Udp).unwrap();
    let as_uri = format!("sip:{as_addr}");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = corus_mmtel_as::Config {
        name: as_uri.clone(),
        hss: corus_mmtel_as::config::HssConfig {
            api_root: Some(core.hss.clone()),
            ..Default::default()
        },
        ..Default::default()
    };
    tune(&mut config, scscf);
    let mmtel = MmtelAs::new(as_endpoint, config, listener.local_addr().unwrap()).unwrap();
    tokio::spawn(corus_mmtel_as::serve(mmtel.clone(), as_inbound, listener, stop()));

    let ifcs = json!([
        {
            "priority": 1,
            "appServer": { "asUri": as_uri, "serviceInfoList": ["INCLUDE_REGISTER_RESPONSE"] },
            "trigger": { "conditionType": "CNF", "sptList": [spt(0, json!({ "sipMethod": "REGISTER" }))] },
        },
        {
            "priority": 2,
            "appServer": { "asUri": as_uri },
            "trigger": { "conditionType": "CNF", "sptList": [
                spt(0, json!({ "sipMethod": "INVITE" })),
                spt(1, json!({ "sessionCase": "ORIGINATING_REGISTERED" })),
                spt(1, json!({ "sessionCase": "TERMINATING_REGISTERED" })),
                spt(1, json!({ "sessionCase": "TERMINATING_UNREGISTERED" })),
                spt(1, json!({ "sessionCase": "ORIGINATING_CDIV" })),
            ]},
        },
    ]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = corus_scscf::Config {
        name: scscf_name.clone(),
        hss: HssConfig {
            api_root: Some(core.hss.clone()),
        },
        domains: vec![DOMAIN.into()],
        icscf: Some(scscf_name),
        ifc_sets: vec![IfcSet {
            id: 1,
            ifcs: serde_json::from_value(ifcs).unwrap(),
        }],
        ..Default::default()
    };
    tokio::spawn(corus_scscf::serve(
        scscf_endpoint,
        scscf_inbound,
        listener,
        config,
        stop(),
    ));
    let (caller, _) = bind().await.unwrap();

    Net {
        core,
        scscf,
        mmtel,
        as_addr,
        caller,
        _stops: stops,
    }
}

impl Net {
    /// Stores the subscriber's settings in the HSS, as version `sequence`.
    pub async fn store(&self, s: &Subscriber, sequence: u64, document: &str) {
        let url = format!("{}/nhss-ims-sdm/v1/{}/repository-data/{SI}", self.core.hss, s.impu());
        let body = json!({
            "sequenceNumber": sequence,
            "serviceData": base64::engine::general_purpose::STANDARD.encode(document),
        });
        SbiClient::new().unwrap().put::<_, Value>(&url, &body).await.unwrap();
    }

    /// Waits until the AS holds `sequence` of the user's settings.
    pub async fn holds(&self, impu: &str, sequence: Option<u64>) {
        let deadline = Instant::now() + WAIT;
        loop {
            let now = self.mmtel.users.get(impu).and_then(|u| u.data).map(|d| d.sequence);
            if now == sequence {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "the AS holds {now:?} for {impu}, not {sequence:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub async fn registered(&self, s: &Subscriber, pcscf: SocketAddr) -> Ue {
        let mut ue = Ue::new(s.clone(), self.scscf).await;
        ue.extra.push(("Path".into(), format!("<sip:{pcscf};lr>")));
        assert_eq!(ue.register(600_000).await.status, 200);
        ue
    }

    /// An INVITE from `from` to `to` along its Service-Route, with more
    /// headers; its final response.
    pub async fn call(&self, from: &Subscriber, to: &str, extra: &str) -> Response {
        let text = format!(
            "INVITE {to} SIP/2.0\r\n\
             Route: <sip:{scscf};lr;orig>\r\n\
             Max-Forwards: 70\r\n\
             From: <{from}>;tag=a1\r\n\
             To: <{to}>\r\n\
             Call-ID: call-{id}@test\r\n\
             CSeq: 1 INVITE\r\n\
             P-Asserted-Identity: <{from}>\r\n\
             Contact: <sip:caller@127.0.0.1>\r\n\
             {extra}Content-Length: 0\r\n\r\n",
            from = from.impu(),
            scscf = self.scscf,
            id = corus_cscf::new_tag(),
        );
        let Message::Request(invite) = Message::parse_datagram(text.as_bytes()).unwrap() else {
            unreachable!()
        };
        let mut handle = self.caller.send_request(invite, Peer::udp(self.scscf));
        loop {
            match timeout(WAIT, handle.next()).await.expect("a response in time") {
                Some(ClientEvent::Response(r)) if r.status >= 200 => return r,
                Some(ClientEvent::Response(_)) => continue,
                other => panic!("no final response: {other:?}"),
            }
        }
    }
}

/// A P-CSCF answering every request with `status`; the requests come out.
pub async fn pcscf(status: u16) -> (SocketAddr, mpsc::UnboundedReceiver<Request>) {
    let (endpoint, mut inbound) = Endpoint::bind(corus_sip::Config::new("127.0.0.1:0".parse().unwrap()))
        .await
        .unwrap();
    let addr = endpoint.local_addr(Transport::Udp).unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let _endpoint = endpoint;
        while let Some(item) = inbound.recv().await {
            if let Inbound::Request(server) = item {
                let _ = tx.send(server.request().clone());
                server.respond(reply(server.request(), status, "Test"));
            }
        }
    });
    (addr, rx)
}

/// A P-CSCF whose UE rings and never answers: 180 to an INVITE, 487 once
/// it is cancelled; the requests come out, CANCEL included.
pub async fn ringing_pcscf() -> (SocketAddr, mpsc::UnboundedReceiver<Request>) {
    let (endpoint, mut inbound) = Endpoint::bind(corus_sip::Config::new("127.0.0.1:0".parse().unwrap()))
        .await
        .unwrap();
    let addr = endpoint.local_addr(Transport::Udp).unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let _endpoint = endpoint;
        let mut ringing: Vec<ServerHandle> = Vec::new();
        while let Some(item) = inbound.recv().await {
            let Inbound::Request(server) = item else { continue };
            let request = server.request().clone();
            let _ = tx.send(request.clone());
            match request.method {
                Method::Invite => {
                    let mut ring = reply(&request, 180, "Ringing");
                    ring.headers
                        .set("To", format!("{};tag=ue", request.headers.get("To").unwrap()));
                    server.respond(ring);
                    ringing.push(server);
                }
                Method::Cancel => {
                    server.respond(reply(&request, 200, "OK"));
                    let call_id = request.call_id().unwrap_or_default().to_owned();
                    if let Some(i) = ringing
                        .iter()
                        .position(|s| s.request().call_id().unwrap_or_default() == call_id)
                    {
                        let invite = ringing.remove(i);
                        let mut r = reply(invite.request(), 487, "Request Terminated");
                        r.headers
                            .set("To", format!("{};tag=ue", invite.request().headers.get("To").unwrap()));
                        invite.respond(r);
                    }
                }
                _ => server.respond(reply(&request, 200, "OK")),
            }
        }
    });
    (addr, rx)
}

pub async fn next(rx: &mut mpsc::UnboundedReceiver<Request>) -> Request {
    timeout(WAIT, rx.recv()).await.expect("a request").unwrap()
}

/// A simservs document of these service elements.
pub fn simservs(services: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<simservs xmlns="http://uri.etsi.org/ngn/params/xml/simservs/xcap" xmlns:cp="urn:ietf:params:xml:ns:common-policy">{services}</simservs>"#
    )
}

/// A CDIV element: rules of (id, conditions, target), and a no-reply
/// timer.
pub fn cdiv(timer: Option<u32>, rules: &[(&str, &str, &str)]) -> String {
    let timer = timer
        .map(|t| format!("<NoReplyTimer>{t}</NoReplyTimer>"))
        .unwrap_or_default();
    let rules: String = rules
        .iter()
        .map(|(id, conditions, target)| {
            format!(
                "<cp:rule id=\"{id}\"><cp:conditions>{conditions}</cp:conditions>\
                 <cp:actions><forward-to><target>{target}</target></forward-to></cp:actions></cp:rule>"
            )
        })
        .collect();
    format!(
        "<communication-diversion active=\"true\">{timer}<cp:ruleset>{rules}</cp:ruleset></communication-diversion>"
    )
}
