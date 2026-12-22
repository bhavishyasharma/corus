//! The MMTel AS behind an S-CSCF, over an HSS, UDM and UDR on loopback:
//! third-party registration and the users' settings from the HSS, and a
//! call through the AS on both sides. The P-CSCFs are fakes.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use corus_cscf::reply;
use corus_ims_test::{Core, DOMAIN, Subscriber, Ue};
use corus_mmtel_as::MmtelAs;
use corus_sbi::client::SbiClient;
use corus_scscf::config::{HssConfig, IfcSet};
use corus_sip::{ClientEvent, Endpoint, Inbound, Message, Peer, Request, Transport};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(10);
const SI: &str = corus_mmtel_as::services::SERVICE_INDICATION;

struct Net {
    core: Core,
    scscf: SocketAddr,
    mmtel: Arc<MmtelAs>,
    as_addr: SocketAddr,
    _stops: Vec<oneshot::Sender<()>>,
}

fn spt(group: u64, condition: Value) -> Value {
    let mut spt = json!({ "conditionNegated": false, "sptGroup": [group] });
    spt.as_object_mut()
        .unwrap()
        .extend(condition.as_object().unwrap().clone());
    spt
}

async fn start(subscribers: &[Subscriber]) -> Net {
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

    // The AS.
    let (as_endpoint, as_inbound) = bind().await.unwrap();
    let as_addr = as_endpoint.local_addr(Transport::Udp).unwrap();
    let as_uri = format!("sip:{as_addr}");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = corus_mmtel_as::Config {
        name: as_uri.clone(),
        hss: corus_mmtel_as::config::HssConfig {
            api_root: Some(core.hss.clone()),
            ..Default::default()
        },
        ..Default::default()
    };
    let mmtel = MmtelAs::new(as_endpoint, config, listener.local_addr().unwrap()).unwrap();
    tokio::spawn(corus_mmtel_as::serve(mmtel.clone(), as_inbound, listener, stop()));

    // The S-CSCF: registrations and INVITEs of both session cases to
    // the AS; originating requests come back to it as terminating ones.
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

    Net {
        core,
        scscf,
        mmtel,
        as_addr,
        _stops: stops,
    }
}

impl Net {
    /// Stores the subscriber's settings in the HSS, as the AS's version
    /// `sequence`.
    async fn store(&self, s: &Subscriber, sequence: u64, document: &str) {
        let url = format!("{}/nhss-ims-sdm/v1/{}/repository-data/{SI}", self.core.hss, s.impu());
        let body = json!({
            "sequenceNumber": sequence,
            "serviceData": base64::engine::general_purpose::STANDARD.encode(document),
        });
        SbiClient::new().unwrap().put::<_, Value>(&url, &body).await.unwrap();
    }

    /// Waits until the AS holds `sequence` of the user's settings.
    async fn holds(&self, impu: &str, sequence: Option<u64>) {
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

    async fn registered(&self, s: &Subscriber, pcscf: SocketAddr) -> Ue {
        let mut ue = Ue::new(s.clone(), self.scscf).await;
        ue.extra.push(("Path".into(), format!("<sip:{pcscf};lr>")));
        assert_eq!(ue.register(600_000).await.status, 200);
        ue
    }
}

/// A P-CSCF answering 486 to every request; the requests come out.
async fn busy_pcscf() -> (SocketAddr, mpsc::UnboundedReceiver<Request>) {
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
                server.respond(reply(server.request(), 486, "Busy Here"));
            }
        }
    });
    (addr, rx)
}

#[tokio::test]
async fn settings_follow_the_registration() {
    let s = Subscriber::numbered(1);
    let net = start(std::slice::from_ref(&s)).await;
    net.store(&s, 0, "<simservs/>").await;
    let (pcscf, _) = busy_pcscf().await;
    let mut ue = net.registered(&s, pcscf).await;

    net.holds(&s.impu(), Some(0)).await;
    // The tel IMPU of the registration set is the same user.
    assert_eq!(
        net.mmtel.users.get(&s.tel()).map(|u| u.impu),
        Some(s.impu()),
        "from the P-Associated-URI of the response"
    );
    assert_eq!(net.mmtel.settings(&s.tel()).await.unwrap().document, "<simservs/>");

    // A change in the HSS reaches the AS.
    net.store(&s, 1, "<simservs><v1/></simservs>").await;
    net.holds(&s.impu(), Some(1)).await;

    assert_eq!(ue.register(0).await.status, 200);
    let deadline = Instant::now() + WAIT;
    while net.mmtel.users.get(&s.impu()).is_some() {
        assert!(Instant::now() < deadline, "still registered at the AS");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Unregistered: read from the HSS when needed.
    assert_eq!(net.mmtel.settings(&s.impu()).await.unwrap().sequence, 1);
}

#[tokio::test]
async fn a_call_passes_through_the_as() {
    let (a, b) = (Subscriber::numbered(1), Subscriber::numbered(2));
    let net = start(&[a.clone(), b.clone()]).await;
    let (pcscf_a, _) = busy_pcscf().await;
    let (pcscf_b, mut at_b) = busy_pcscf().await;
    let _ue_a = net.registered(&a, pcscf_a).await;
    let _ue_b = net.registered(&b, pcscf_b).await;

    let text = format!(
        "INVITE {to} SIP/2.0\r\n\
         Route: <sip:{scscf};lr;orig>\r\n\
         Max-Forwards: 70\r\n\
         From: <{from}>;tag=a1\r\n\
         To: <{to}>\r\n\
         Call-ID: call-through-as@test\r\n\
         CSeq: 1 INVITE\r\n\
         P-Asserted-Identity: <{from}>\r\n\
         Contact: <sip:a@127.0.0.1>\r\n\
         Content-Length: 0\r\n\r\n",
        to = b.impu(),
        from = a.impu(),
        scscf = net.scscf,
    );
    let Message::Request(invite) = Message::parse_datagram(text.as_bytes()).unwrap() else {
        unreachable!()
    };
    let (caller, _) = Endpoint::bind(corus_sip::Config::new("127.0.0.1:0".parse().unwrap()))
        .await
        .unwrap();
    let mut handle = caller.send_request(invite, Peer::udp(net.scscf));
    let status = loop {
        match timeout(WAIT, handle.next()).await.expect("a response in time") {
            Some(ClientEvent::Response(r)) if r.status >= 200 => break r.status,
            Some(ClientEvent::Response(_)) => continue,
            other => panic!("no final response: {other:?}"),
        }
    };
    assert_eq!(status, 486, "the callee's answer, through the AS");

    let at_callee = timeout(WAIT, at_b.recv()).await.unwrap().unwrap();
    let through_as = at_callee
        .headers
        .get_all("Via")
        .filter(|v| v.contains(&net.as_addr.to_string()))
        .count();
    assert_eq!(through_as, 2, "through the AS for the caller and for the callee");
    let as_routes = at_callee
        .headers
        .get_all("Record-Route")
        .filter(|r| r.contains(&net.as_addr.to_string()))
        .count();
    assert_eq!(as_routes, 2, "the AS stays on the path");
}
