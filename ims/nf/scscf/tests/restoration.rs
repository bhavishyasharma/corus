//! UDM/HSS based P-CSCF restoration at the S-CSCF (TS 24.229 §5.4.3.3,
//! TS 23.380 §5.4.2): a P-CSCF that lost its UE, or does not answer, has
//! the HSS restore the user through the UDM and the SMF. Over an HSS, UDM
//! and UDR on loopback; the P-CSCFs and the SMF are fakes.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use corus_cscf::reply;
use corus_ims_test::{Core, DOMAIN, Subscriber, Ue};
use corus_sbi::client::SbiClient;
use corus_scscf::Config;
use corus_scscf::config::HssConfig;
use corus_sip::{ClientEvent, Endpoint, Inbound, Message, Method, Peer, Request, Response, Transport};
use http::StatusCode;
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

async fn start(subscribers: &[Subscriber]) -> Net {
    start_with(subscribers, |_| {}).await
}

async fn start_with(subscribers: &[Subscriber], tune: impl FnOnce(&mut Config)) -> Net {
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
        ..Default::default()
    };
    config.restoration.no_answer_ms = 300;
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

    /// The SMF of the subscriber's IMS PDU session registers at the UDM
    /// to take P-CSCF restoration; its notifications come out here.
    async fn smf(&self, s: &Subscriber) -> mpsc::Receiver<Value> {
        let (tx, rx) = mpsc::channel(4);
        let app = axum::Router::new().route(
            "/restore",
            axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
                let tx = tx.clone();
                async move {
                    let _ = tx.send(body).await;
                    StatusCode::NO_CONTENT
                }
            }),
        );
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let callback = format!("http://{}/restore", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await });
        SbiClient::new()
            .unwrap()
            .put::<_, Value>(
                &format!(
                    "{}/nudm-uecm/v1/{}/registrations/smf-registrations/1",
                    self.core.udm,
                    s.supi()
                ),
                &json!({
                    "smfInstanceId": "5f8e7c1a-0000-4000-8000-000000000002",
                    "pduSessionId": 1,
                    "singleNssai": { "sst": 1 },
                    "dnn": "ims",
                    "plmnId": { "mcc": "001", "mnc": "01" },
                    "pcscfRestorationCallbackUri": callback,
                }),
            )
            .await
            .unwrap();
        rx
    }

    /// A UE registered through the P-CSCF at `pcscf`: its REGISTER
    /// carries the P-CSCF's Path.
    async fn registered(&self, s: &Subscriber, pcscf: SocketAddr) -> Ue {
        let mut ue = Ue::new(s.clone(), self.scscf).await;
        ue.extra.push(("Path".into(), format!("<sip:{pcscf};lr>")));
        assert_eq!(ue.register(600_000).await.status, 200);
        ue
    }

    /// An INVITE from the I-CSCF's side to the subscriber; its final
    /// response, and the Call-ID.
    async fn call(&self, s: &Subscriber) -> (Response, String) {
        let call_id = format!("call-{}@test", corus_cscf::new_tag());
        let text = format!(
            "INVITE {impu} SIP/2.0\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:caller@{DOMAIN}>;tag=c1\r\n\
             To: <{impu}>\r\n\
             Call-ID: {call_id}\r\n\
             CSeq: 1 INVITE\r\n\
             Contact: <sip:caller@127.0.0.1>\r\n\
             Content-Length: 0\r\n\r\n",
            impu = s.impu(),
        );
        let Message::Request(invite) = Message::parse_datagram(text.as_bytes()).unwrap() else {
            unreachable!()
        };
        let mut handle = self.caller.send_request(invite, Peer::udp(self.scscf));
        loop {
            match timeout(WAIT, handle.next()).await.expect("a response in time") {
                Some(ClientEvent::Response(r)) if r.status >= 200 => return (r, call_id),
                Some(ClientEvent::Response(_)) => continue,
                other => panic!("no final response: {other:?}"),
            }
        }
    }
}

/// A P-CSCF that has lost its bindings (TS 24.229 §5.2.6.4.1): 404 to
/// every request; the Call-IDs it saw come out.
async fn lost_pcscf() -> (SocketAddr, mpsc::UnboundedReceiver<String>) {
    let (endpoint, mut inbound) = Endpoint::bind(corus_sip::Config::new("127.0.0.1:0".parse().unwrap()))
        .await
        .unwrap();
    let addr = endpoint.local_addr(Transport::Udp).unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let _endpoint = endpoint;
        while let Some(item) = inbound.recv().await {
            if let Inbound::Request(server) = item {
                let _ = tx.send(server.request().call_id().unwrap_or_default().to_owned());
                server.respond(reply(server.request(), 404, "Not Found"));
            }
        }
    });
    (addr, rx)
}

/// A P-CSCF answering 404 to every request; the requests come out.
async fn refusing_pcscf() -> (SocketAddr, mpsc::UnboundedReceiver<Request>) {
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
                server.respond(reply(server.request(), 404, "Not Found"));
            }
        }
    });
    (addr, rx)
}

async fn next_request(rx: &mut mpsc::UnboundedReceiver<Request>) -> Request {
    timeout(WAIT, rx.recv()).await.expect("a request").unwrap()
}

/// The Call-IDs of the INVITEs a silent P-CSCF has received so far.
async fn received(socket: &UdpSocket) -> Vec<String> {
    let mut seen = Vec::new();
    let mut buf = vec![0; 65_535];
    while let Ok(Ok(n)) = timeout(Duration::from_millis(100), socket.recv(&mut buf)).await {
        if let Ok(Message::Request(r)) = Message::parse_datagram(&buf[..n])
            && r.method == Method::Invite
        {
            seen.push(r.call_id().unwrap_or_default().to_owned());
        }
    }
    seen
}

#[tokio::test]
async fn a_p_cscf_that_lost_the_ue() {
    let s = Subscriber::numbered(1);
    let net = start(std::slice::from_ref(&s)).await;
    let (pcscf, mut seen) = lost_pcscf().await;
    let _ue = net.registered(&s, pcscf).await;

    // The P-CSCF answers 404: the caller hears 480. No SMF takes
    // restoration, so the HSS refuses it and the registration stays.
    let (r, call_id) = net.call(&s).await;
    assert_eq!(r.status, 480);
    assert_eq!(seen.recv().await.unwrap(), call_id);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(net.status(&s.impu()).await, "REGISTERED");
    let (r, call_id) = net.call(&s).await;
    assert_eq!(r.status, 480);
    assert_eq!(seen.recv().await.unwrap(), call_id, "still tried");

    // With the SMF of the UE's IMS session registered, the SMF is told and
    // the user is unregistered (it registered with one IMPI).
    let mut smf = net.smf(&s).await;
    let (r, call_id) = net.call(&s).await;
    assert_eq!(r.status, 480);
    assert_eq!(seen.recv().await.unwrap(), call_id);
    let notified = timeout(WAIT, smf.recv()).await.unwrap().unwrap();
    assert_eq!(notified, json!({ "supi": s.supi() }));
    net.becomes(&s.impu(), "REGISTERED_UNREG_SERVICES").await;

    // The S-CSCF forgot the registration: no more tries at that P-CSCF.
    let (r, _) = net.call(&s).await;
    assert_eq!(r.status, 480);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(seen.try_recv().is_err(), "the P-CSCF was not tried");
}

#[tokio::test]
async fn a_p_cscf_that_does_not_answer() {
    let (s1, s2, s3) = (
        Subscriber::numbered(1),
        Subscriber::numbered(2),
        Subscriber::numbered(3),
    );
    let net = start(&[s1.clone(), s2.clone(), s3.clone()]).await;
    // Bound, but never answering, not even 100.
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pcscf = silent.local_addr().unwrap();
    let _ues = (
        net.registered(&s1, pcscf).await,
        net.registered(&s2, pcscf).await,
        net.registered(&s3, pcscf).await,
    );
    let (mut smf1, mut smf2) = (net.smf(&s1).await, net.smf(&s2).await);

    // No answer within the configured 300 ms: 480, long before timer B,
    // and restoration.
    let started = Instant::now();
    let (r, call_1) = net.call(&s1).await;
    assert_eq!(r.status, 480);
    assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
    assert_eq!(timeout(WAIT, smf1.recv()).await.unwrap().unwrap()["supi"], s1.supi());
    net.becomes(&s1.impu(), "REGISTERED_UNREG_SERVICES").await;
    assert!(received(&silent).await.contains(&call_1));

    // The P-CSCF is now unreachable: a call to another of its UEs is not
    // sent to it, and restores that UE too.
    let (r, call_2) = net.call(&s2).await;
    assert_eq!(r.status, 480);
    assert_eq!(timeout(WAIT, smf2.recv()).await.unwrap().unwrap()["supi"], s2.supi());
    net.becomes(&s2.impu(), "REGISTERED_UNREG_SERVICES").await;
    assert!(!received(&silent).await.contains(&call_2), "not tried");

    // Until a request comes from it.
    let options = format!(
        "OPTIONS sip:{scscf} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {pcscf};branch=z9hG4bK{tag}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:pcscf@{pcscf}>;tag={tag}\r\n\
         To: <sip:{scscf}>\r\n\
         Call-ID: ping-{tag}\r\n\
         CSeq: 1 OPTIONS\r\n\
         Content-Length: 0\r\n\r\n",
        scscf = net.scscf,
        tag = corus_cscf::new_tag(),
    );
    silent.send_to(options.as_bytes(), net.scscf).await.unwrap();
    let mut buf = vec![0; 65_535];
    timeout(WAIT, silent.recv(&mut buf)).await.unwrap().unwrap();
    let (r, call_3) = net.call(&s3).await;
    assert_eq!(r.status, 480);
    assert!(received(&silent).await.contains(&call_3), "tried again");
}

#[tokio::test]
async fn other_failures_pass_through() {
    let s = Subscriber::numbered(1);
    let net = start(std::slice::from_ref(&s)).await;
    let (endpoint, mut inbound) = Endpoint::bind(corus_sip::Config::new("127.0.0.1:0".parse().unwrap()))
        .await
        .unwrap();
    let pcscf = endpoint.local_addr(Transport::Udp).unwrap();
    let _ue = net.registered(&s, pcscf).await;
    let mut smf = net.smf(&s).await;
    tokio::spawn(async move {
        let _endpoint = endpoint;
        while let Some(item) = inbound.recv().await {
            if let Inbound::Request(server) = item {
                server.respond(reply(server.request(), 486, "Busy Here"));
            }
        }
    });
    let (r, _): (Response, _) = net.call(&s).await;
    assert_eq!(r.status, 486);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(smf.try_recv().is_err());
    assert_eq!(net.status(&s.impu()).await, "REGISTERED");
}

/// PCF based restoration (TS 23.380 §5.8.5.2, §5.5.2 option a): a failed
/// P-CSCF's UEs are reached through the alternative P-CSCF with their
/// IMSI, which has their PCF restore them.
#[tokio::test]
async fn restoration_through_the_alternative_p_cscf() {
    let (s1, s2) = (Subscriber::numbered(1), Subscriber::numbered(2));
    let (alternative, mut at_alternative) = refusing_pcscf().await;
    let net = start_with(&[s1.clone(), s2.clone()], |c| {
        c.restoration.alternative_pcscf = Some(format!("sip:{alternative}"));
    })
    .await;
    let (failed, mut at_failed) = refusing_pcscf().await;
    let ue1 = net.registered(&s1, failed).await;
    let ue2 = net.registered(&s2, failed).await;
    let imsi = |s: &Subscriber| format!("IMSI=\"{}\"", s.imsi);

    // The INVITE carries the IMSI (step 13F); the P-CSCF answers 404.
    let (r, call_id) = net.call(&s1).await;
    assert_eq!(r.status, 480);
    let got = next_request(&mut at_failed).await;
    assert_eq!(got.call_id().ok(), Some(call_id.as_str()));
    assert_eq!(got.headers.get("Restoration-Info"), Some(imsi(&s1).as_str()));
    // It goes again, to the alternative P-CSCF, for the UE's contact.
    let again = next_request(&mut at_alternative).await;
    assert_eq!(again.method, Method::Invite);
    assert_eq!(again.call_id().ok(), Some(call_id.as_str()));
    assert_eq!(format!("<{}>", again.uri), ue1.contact());
    assert_eq!(again.headers.get("Restoration-Info"), Some(imsi(&s1).as_str()));
    let route = again.name_addrs("Route").unwrap();
    assert_eq!(route.len(), 1);
    assert_eq!(route[0].uri.to_string(), format!("sip:{alternative};lr"));
    net.becomes(&s1.impu(), "NOT_REGISTERED").await;

    // The failed P-CSCF is not working: its other UE is reached through
    // the alternative P-CSCF at once (step 13G).
    let (r, call_id) = net.call(&s2).await;
    assert_eq!(r.status, 480);
    let got = next_request(&mut at_alternative).await;
    assert_eq!(got.call_id().ok(), Some(call_id.as_str()));
    assert_eq!(format!("<{}>", got.uri), ue2.contact());
    assert_eq!(got.headers.get("Restoration-Info"), Some(imsi(&s2).as_str()));
    net.becomes(&s2.impu(), "NOT_REGISTERED").await;
    assert!(at_failed.try_recv().is_err(), "the failed P-CSCF was not tried");
}
