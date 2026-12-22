//! The S-CSCF and application servers over ISC (TS 24.229 §5.4.3.2,
//! §5.4.3.3, §5.4.1.7): iFC checking, requests that come back from the
//! AS, diversion, default handling, unregistered users and third-party
//! registration. Over an HSS, UDM and UDR on loopback; the ASs, the
//! I-CSCF and the P-CSCF are fakes.
//!
//! The test subscribers' profiles name the shared iFC set 1, which each
//! test gives the S-CSCF.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use corus_cscf::{ForwardOptions, Locator, Proxy, ProxyConfig, Target, reply};
use corus_ims_test::{Core, DOMAIN, Subscriber, Ue};
use corus_sbi::client::SbiClient;
use corus_scscf::Config;
use corus_scscf::config::{HssConfig, IfcSet};
use corus_sip::{ClientEvent, Endpoint, Inbound, Message, Method, Peer, Request, Response, Transport, Uri};
use serde_json::{Value, json};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(10);

struct Net {
    core: Core,
    scscf: SocketAddr,
    caller: Endpoint,
    _stop: oneshot::Sender<()>,
}

async fn start(subscribers: &[Subscriber], ifcs: Value, tune: impl FnOnce(&mut Config)) -> Net {
    let (endpoint, inbound) = Endpoint::bind(corus_sip::Config::new("127.0.0.1:0".parse().unwrap()))
        .await
        .unwrap();
    let sip = endpoint.local_addr(Transport::Udp).unwrap();
    let name = format!("sip:{sip}");
    let core = Core::start(subscribers, &[&name]).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config {
        name,
        hss: HssConfig {
            api_root: Some(core.hss.clone()),
        },
        domains: vec![DOMAIN.into()],
        ifc_sets: vec![IfcSet {
            id: 1,
            ifcs: serde_json::from_value(ifcs).unwrap(),
        }],
        ..Default::default()
    };
    config.isc.no_answer_ms = 300;
    tune(&mut config);
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(corus_scscf::serve(endpoint, inbound, listener, config, async {
        let _ = stopped.await;
    }));
    let (caller, _) = Endpoint::bind(corus_sip::Config::new("127.0.0.1:0".parse().unwrap()))
        .await
        .unwrap();
    Net {
        core,
        scscf: sip,
        caller,
        _stop: stop,
    }
}

impl Net {
    async fn status(&self, impu: &str) -> String {
        let url = format!("{}/nhss-ims-sdm/v1/{impu}/ims-data/registration-status", self.core.hss);
        let body = SbiClient::new()
            .unwrap()
            .get::<Value>(&url)
            .await
            .unwrap()
            .body
            .unwrap();
        body["imsUserStatus"].as_str().unwrap().to_owned()
    }

    async fn becomes(&self, impu: &str, status: &str) {
        let deadline = Instant::now() + WAIT;
        loop {
            let now = self.status(impu).await;
            if now == status {
                return;
            }
            assert!(Instant::now() < deadline, "{impu} stays {now}, not {status}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// A UE registered through the P-CSCF at `pcscf`.
    async fn registered(&self, s: &Subscriber, pcscf: SocketAddr) -> Ue {
        let mut ue = Ue::new(s.clone(), self.scscf).await;
        ue.extra.push(("Path".into(), format!("<sip:{pcscf};lr>")));
        assert_eq!(ue.register(600_000).await.status, 200);
        ue
    }

    /// The final response to a request sent to the S-CSCF.
    async fn send(&self, request: Request) -> Response {
        let mut handle = self.caller.send_request(request, Peer::udp(self.scscf));
        loop {
            match timeout(WAIT, handle.next()).await.expect("a response in time") {
                Some(ClientEvent::Response(r)) if r.status >= 200 => return r,
                Some(ClientEvent::Response(_)) => continue,
                other => panic!("no final response: {other:?}"),
            }
        }
    }

    /// An INVITE from the served user, along its Service-Route.
    async fn call_from(&self, s: &Subscriber, to: &str) -> Response {
        self.send(invite(to, &s.impu(), Some(&format!("<sip:{};lr;orig>", self.scscf))))
            .await
    }

    /// An INVITE to the user, as the I-CSCF sends it.
    async fn call_to(&self, s: &Subscriber) -> Response {
        self.send(invite(&s.impu(), &format!("sip:caller@{DOMAIN}"), None))
            .await
    }
}

fn invite(to: &str, from: &str, route: Option<&str>) -> Request {
    let route = route.map(|r| format!("Route: {r}\r\n")).unwrap_or_default();
    let text = format!(
        "INVITE {to} SIP/2.0\r\n\
         {route}Max-Forwards: 70\r\n\
         From: <{from}>;tag=c1\r\n\
         To: <{to}>\r\n\
         Call-ID: call-{id}@test\r\n\
         CSeq: 1 INVITE\r\n\
         P-Asserted-Identity: <{from}>\r\n\
         Contact: <sip:caller@127.0.0.1>\r\n\
         Content-Length: 0\r\n\r\n",
        id = corus_cscf::new_tag(),
    );
    match Message::parse_datagram(text.as_bytes()).unwrap() {
        Message::Request(r) => r,
        _ => unreachable!(),
    }
}

/// An AS that proxies each request back to the S-CSCF along the Route it
/// came with, to `divert` instead if given; the requests it got come out.
async fn proxy_as(divert: Option<&str>) -> (String, mpsc::UnboundedReceiver<Request>) {
    let (endpoint, mut inbound) = Endpoint::bind(corus_sip::Config::new("127.0.0.1:0".parse().unwrap()))
        .await
        .unwrap();
    let addr = endpoint.local_addr(Transport::Udp).unwrap();
    let Uri::Sip(uri) = Uri::parse(&format!("sip:{addr}")).unwrap() else {
        unreachable!()
    };
    let proxy = Arc::new(Proxy::new(
        endpoint,
        Arc::new(Locator::new(HashMap::new())),
        ProxyConfig::new(uri),
    ));
    let divert = divert.map(|d| Uri::parse(d).unwrap());
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(item) = inbound.recv().await {
            let proxy = proxy.clone();
            match item {
                Inbound::Request(server) => {
                    let mut request = server.request().clone();
                    let _ = tx.send(request.clone());
                    if request.method == Method::Cancel {
                        proxy.cancel(server);
                        continue;
                    }
                    proxy.preprocess_route(&mut request).unwrap();
                    if let Some(d) = &divert {
                        request.uri = d.clone();
                    }
                    let options = ForwardOptions {
                        record_route: Some(proxy.record_route()),
                        ..Default::default()
                    };
                    tokio::spawn(async move {
                        proxy.forward(server, request, vec![Target::as_is()], &options).await;
                    });
                }
                Inbound::Ack(ack, _) => {
                    let _ = proxy.forward_ack(ack).await;
                }
                Inbound::Response(r, _) => {
                    let _ = proxy.forward_response(r).await;
                }
            }
        }
    });
    (format!("sip:{addr}"), rx)
}

/// A UAS answering every request with `status`; the requests come out.
async fn answering(status: u16) -> (SocketAddr, mpsc::UnboundedReceiver<Request>) {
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
                let mut r = reply(server.request(), status, "Test");
                if status < 300 {
                    r.headers
                        .set("To", format!("{};tag=t", server.request().headers.get("To").unwrap()));
                }
                server.respond(r);
            }
        }
    });
    (addr, rx)
}

async fn next(rx: &mut mpsc::UnboundedReceiver<Request>) -> Request {
    timeout(WAIT, rx.recv()).await.expect("a request").unwrap()
}

fn spt(group: u64, condition: Value) -> Value {
    let mut spt = json!({ "conditionNegated": false, "sptGroup": [group] });
    spt.as_object_mut()
        .unwrap()
        .extend(condition.as_object().unwrap().clone());
    spt
}

/// An iFC for INVITEs in a session case.
fn invite_ifc(priority: u64, as_uri: &str, case: &str, session_continue: bool) -> Value {
    json!({
        "priority": priority,
        "appServer": { "asUri": as_uri, "sessionContinue": session_continue },
        "trigger": { "conditionType": "CNF", "sptList": [
            spt(0, json!({ "sipMethod": "INVITE" })),
            spt(1, json!({ "sessionCase": case })),
        ]},
    })
}

#[tokio::test]
async fn an_originating_invite_goes_through_the_as() {
    let s = Subscriber::numbered(1);
    let (as_uri, mut at_as) = proxy_as(None).await;
    let (icscf, mut at_icscf) = answering(486).await;
    let net = start(
        std::slice::from_ref(&s),
        json!([invite_ifc(1, &as_uri, "ORIGINATING_REGISTERED", true)]),
        |c| c.icscf = Some(format!("sip:{icscf}")),
    )
    .await;
    let (pcscf, _) = answering(486).await;
    let _ue = net.registered(&s, pcscf).await;

    let to = format!("sip:someone@{DOMAIN}");
    assert_eq!(net.call_from(&s, &to).await.status, 486);
    let seen = next(&mut at_as).await;
    let served = seen.headers.get("P-Served-User").unwrap();
    assert!(
        served.contains(&s.impu()) && served.contains("sescase=orig"),
        "{served}"
    );
    let routes = seen.name_addrs("Route").unwrap();
    assert!(routes[1].uri.to_string().contains("odi="), "a Route back with a token");

    // Back from the AS, on to the I-CSCF, without P-Served-User.
    let out = next(&mut at_icscf).await;
    assert_eq!(out.uri.to_string(), to);
    assert!(out.headers.get("P-Served-User").is_none());
    assert!(out.headers.get_all("Via").count() >= 3, "through the AS");
}

#[tokio::test]
async fn an_as_that_diverts_a_terminating_invite() {
    let s = Subscriber::numbered(1);
    let target = "tel:+15550009999";
    let (diverting, mut at_diverting) = proxy_as(Some(target)).await;
    let (cdiv, mut at_cdiv) = proxy_as(None).await;
    let (icscf, mut at_icscf) = answering(486).await;
    let net = start(
        std::slice::from_ref(&s),
        json!([
            invite_ifc(1, &diverting, "TERMINATING_REGISTERED", true),
            invite_ifc(2, &cdiv, "ORIGINATING_CDIV", true),
        ]),
        |c| c.icscf = Some(format!("sip:{icscf}")),
    )
    .await;
    let (pcscf, mut at_pcscf) = answering(486).await;
    let _ue = net.registered(&s, pcscf).await;

    assert_eq!(net.call_to(&s).await.status, 486);
    let seen = next(&mut at_diverting).await;
    assert!(seen.headers.get("P-Served-User").unwrap().contains("sescase=term"));
    let seen = next(&mut at_cdiv).await;
    assert!(seen.headers.get("P-Served-User").unwrap().contains("orig-cdiv"));
    assert_eq!(seen.uri.to_string(), target);
    // Out as an originating request, not to the user.
    assert_eq!(next(&mut at_icscf).await.uri.to_string(), target);
    assert!(at_pcscf.try_recv().is_err(), "not to the diverting user");
}

#[tokio::test]
async fn a_silent_as_is_passed_over_or_fails_the_request() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let as_uri = format!("sip:{}", silent.local_addr().unwrap());
    let s = Subscriber::numbered(1);

    // SESSION_CONTINUED: on to the user.
    let net = start(
        std::slice::from_ref(&s),
        json!([invite_ifc(1, &as_uri, "TERMINATING_REGISTERED", true)]),
        |_| {},
    )
    .await;
    let (pcscf, mut at_pcscf) = answering(486).await;
    let _ue = net.registered(&s, pcscf).await;
    assert_eq!(net.call_to(&s).await.status, 486);
    assert_eq!(next(&mut at_pcscf).await.method, Method::Invite);

    // SESSION_TERMINATED: the request fails.
    let net = start(
        std::slice::from_ref(&s),
        json!([invite_ifc(1, &as_uri, "TERMINATING_REGISTERED", false)]),
        |_| {},
    )
    .await;
    let (pcscf, mut at_pcscf) = answering(486).await;
    let _ue = net.registered(&s, pcscf).await;
    assert_eq!(net.call_to(&s).await.status, 408);
    assert!(at_pcscf.try_recv().is_err());
}

#[tokio::test]
async fn an_unregistered_user_is_served_by_the_as() {
    let s = Subscriber::numbered(1);
    let (voicemail, mut at_voicemail) = answering(200).await;
    let net = start(
        std::slice::from_ref(&s),
        json!([invite_ifc(
            1,
            &format!("sip:{voicemail}"),
            "TERMINATING_UNREGISTERED",
            true
        )]),
        |_| {},
    )
    .await;
    assert_eq!(net.call_to(&s).await.status, 200);
    let seen = next(&mut at_voicemail).await;
    assert!(seen.headers.get("P-Served-User").unwrap().contains("regstate=unreg"));
    net.becomes(&s.impu(), "REGISTERED_UNREG_SERVICES").await;
}

#[tokio::test]
async fn an_unregistered_user_without_services() {
    let s = Subscriber::numbered(1);
    let (as_addr, _) = answering(200).await;
    let net = start(
        std::slice::from_ref(&s),
        json!([invite_ifc(1, &format!("sip:{as_addr}"), "TERMINATING_REGISTERED", true)]),
        |_| {},
    )
    .await;
    assert_eq!(net.call_to(&s).await.status, 480);
    assert_eq!(net.status(&s.impu()).await, "NOT_REGISTERED");
}

fn register_ifc(as_uri: &str, session_continue: bool) -> Value {
    json!({
        "priority": 1,
        "appServer": {
            "asUri": as_uri,
            "sessionContinue": session_continue,
            "serviceInfoList": ["INCLUDE_REGISTER_RESPONSE"],
        },
        "trigger": { "conditionType": "CNF", "sptList": [
            spt(0, json!({ "sipMethod": "REGISTER" })),
        ]},
    })
}

#[tokio::test]
async fn third_party_registration() {
    let s = Subscriber::numbered(1);
    let (as_addr, mut at_as) = answering(200).await;
    let net = start(
        std::slice::from_ref(&s),
        json!([register_ifc(&format!("sip:{as_addr}"), true)]),
        |_| {},
    )
    .await;
    let (pcscf, _) = answering(486).await;
    let mut ue = net.registered(&s, pcscf).await;

    let r = next(&mut at_as).await;
    assert_eq!(r.method, Method::Register);
    assert_eq!(r.uri.to_string(), format!("sip:{as_addr}"));
    assert_eq!(r.to().unwrap().uri.to_string(), s.impu());
    assert_ne!(r.headers.get("Expires"), Some("0"));
    assert_eq!(r.headers.get("Content-Type"), Some("message/sip"));
    assert!(String::from_utf8_lossy(&r.body).starts_with("SIP/2.0 200"));

    assert_eq!(ue.register(0).await.status, 200);
    let r = next(&mut at_as).await;
    assert_eq!(r.headers.get("Expires"), Some("0"));
}

#[tokio::test]
async fn a_refused_third_party_registration_deregisters_the_user() {
    let s = Subscriber::numbered(1);
    let (as_addr, mut at_as) = answering(500).await;
    let net = start(
        std::slice::from_ref(&s),
        json!([register_ifc(&format!("sip:{as_addr}"), false)]),
        |_| {},
    )
    .await;
    let (pcscf, _) = answering(486).await;
    let _ue = net.registered(&s, pcscf).await;
    assert_ne!(next(&mut at_as).await.headers.get("Expires"), Some("0"));
    net.becomes(&s.impu(), "NOT_REGISTERED").await;
    // And the AS hears of the deregistration.
    assert_eq!(next(&mut at_as).await.headers.get("Expires"), Some("0"));
}

/// Numbers that are not the home network's users (TS 24.229 §5.4.3.2
/// step 10): a local number to the BGCF; an international one to the
/// I-CSCF to ask the HSS, or to the BGCF without an I-CSCF; 404 without
/// a BGCF. The Request-URI as it came.
#[tokio::test]
async fn numbers_go_to_the_icscf_or_the_bgcf() {
    let s = Subscriber::numbered(9);
    let (icscf, mut at_icscf) = answering(486).await;
    let (bgcf, mut at_bgcf) = answering(486).await;
    let net = start(std::slice::from_ref(&s), json!([]), |c| {
        c.icscf = Some(format!("sip:{icscf}"));
        c.bgcf = Some(format!("sip:{bgcf}"));
    })
    .await;
    let (pcscf, _) = answering(486).await;
    let _ue = net.registered(&s, pcscf).await;

    assert_eq!(net.call_from(&s, "tel:116123;phone-context=+44").await.status, 486);
    let out = next(&mut at_bgcf).await;
    assert_eq!(out.uri.to_string(), "tel:116123;phone-context=+44");
    assert_eq!(
        out.name_addrs("Route").unwrap()[0].uri.to_string(),
        format!("sip:{bgcf};lr")
    );
    assert_eq!(net.call_from(&s, "tel:+442079460000").await.status, 486);
    assert_eq!(next(&mut at_icscf).await.uri.to_string(), "tel:+442079460000");

    let s2 = Subscriber::numbered(10);
    let (bgcf, mut at_bgcf) = answering(486).await;
    let net = start(std::slice::from_ref(&s2), json!([]), |c| {
        c.bgcf = Some(format!("sip:{bgcf}"))
    })
    .await;
    let _ue = net.registered(&s2, pcscf).await;
    assert_eq!(net.call_from(&s2, "tel:+442079460000").await.status, 486);
    assert_eq!(next(&mut at_bgcf).await.uri.to_string(), "tel:+442079460000");

    let s3 = Subscriber::numbered(17);
    let net = start(std::slice::from_ref(&s3), json!([]), |_| {}).await;
    let _ue = net.registered(&s3, pcscf).await;
    assert_eq!(net.call_from(&s3, "tel:+442079460000").await.status, 404);
}
