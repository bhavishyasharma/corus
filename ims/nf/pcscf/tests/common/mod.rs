//! The IMS on loopback: an HSS stack, an S-CSCF, an I-CSCF and a
//! P-CSCF, and helpers to send requests through them.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::time::Duration;

use corus_ims_test::{Core, DOMAIN, Subscriber};
use corus_pcscf::Config;
use corus_sip::transaction::Timers;
use corus_sip::{ClientEvent, Endpoint, Inbound, Message, Peer, Request, Response, Transport, Uri};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

pub const WAIT: Duration = Duration::from_secs(10);

pub struct Net {
    pub pcscf: SocketAddr,
    /// The P-CSCF itself, to look at what it keeps.
    pub nf: std::sync::Arc<corus_pcscf::Pcscf>,
    /// The S-CSCF's SBI apiRoot.
    pub scscf_sbi: String,
    pub core: Core,
    _stops: Vec<oneshot::Sender<()>>,
}

pub async fn endpoint() -> (Endpoint, mpsc::Receiver<Inbound>) {
    let mut config = corus_sip::Config::new("127.0.0.1:0".parse().unwrap());
    config.timers = Timers {
        t1: Duration::from_millis(20),
        ..Timers::default()
    };
    Endpoint::bind(config).await.unwrap()
}

pub fn name(e: &Endpoint) -> String {
    format!("sip:{}", e.local_addr(Transport::Udp).unwrap())
}

pub async fn start(subscribers: &[Subscriber]) -> Net {
    start_with(subscribers, |_| {}).await
}

/// The IMS with the P-CSCF's configuration changed by `configure`.
pub async fn start_with(subscribers: &[Subscriber], configure: impl FnOnce(&mut Config)) -> Net {
    let mut stops = Vec::new();
    let mut stop = || {
        let (tx, rx) = oneshot::channel::<()>();
        stops.push(tx);
        async move {
            let _ = rx.await;
        }
    };
    let (s, s_in) = endpoint().await;
    let (i, i_in) = endpoint().await;
    let scscf_name = name(&s);
    let core = Core::start(subscribers, &[&scscf_name]).await;

    let mut scscf = corus_scscf::Config {
        name: scscf_name,
        icscf: Some(name(&i)),
        hss: corus_scscf::config::HssConfig {
            api_root: Some(core.hss.clone()),
        },
        domains: vec![DOMAIN.into()],
        ..Default::default()
    };
    // The P-CSCF is inside the trust domain: its integrity-protected is
    // believed.
    scscf.sip.trusted = vec!["127.0.0.1".into()];
    let sbi = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let scscf_sbi = format!("http://{}", sbi.local_addr().unwrap());
    tokio::spawn(corus_scscf::serve(s, s_in, sbi, scscf, stop()));

    let icscf = corus_icscf::Config {
        name: name(&i),
        hss: corus_icscf::config::HssConfig {
            api_root: Some(core.hss.clone()),
        },
        domains: vec![DOMAIN.into()],
        ..Default::default()
    };
    let icscf_name = icscf.name.clone();
    tokio::spawn(corus_icscf::serve(i, i_in, icscf, stop()));

    let mut config = Config {
        icscf: Some(icscf_name),
        visited_network_id: Some("visited.example".into()),
        ..Default::default()
    };
    config.sip.bind = "127.0.0.1:0".parse().unwrap();
    config.sip.trusted = vec!["127.0.0.1".into()];
    configure(&mut config);
    let mut sip = corus_pcscf::endpoint_config(&config);
    sip.timers = Timers {
        t1: Duration::from_millis(20),
        ..Timers::default()
    };
    let (p, p_in) = Endpoint::bind(sip).await.unwrap();
    config.name = name(&p);
    let pcscf = p.local_addr(Transport::Udp).unwrap();
    let nf = corus_pcscf::Pcscf::new(p, config).unwrap();
    tokio::spawn(nf.clone().serve(p_in, stop()));
    Net {
        pcscf,
        nf,
        scscf_sbi,
        core,
        _stops: stops,
    }
}

pub fn parse(text: String) -> Request {
    match Message::parse_datagram(text.as_bytes()).unwrap() {
        Message::Request(r) => r,
        _ => unreachable!(),
    }
}

pub async fn final_response(e: &Endpoint, request: Request, peer: Peer) -> Response {
    let mut h = e.send_request(request, peer);
    loop {
        match timeout(WAIT, h.next()).await.unwrap() {
            Some(ClientEvent::Response(r)) if r.status >= 200 => return r,
            Some(ClientEvent::Response(_)) => continue,
            other => panic!("no final response: {other:?}"),
        }
    }
}

/// The peer a SIP URI with an IP address names, over UDP.
pub fn peer_of(uri: &Uri) -> Peer {
    let u = uri.as_sip().expect("a SIP URI");
    let ip = match &u.host {
        corus_sip::Host::V4(a) => std::net::IpAddr::V4(*a),
        corus_sip::Host::V6(a) => std::net::IpAddr::V6(*a),
        corus_sip::Host::Name(n) => panic!("not an address: {n}"),
    };
    Peer::udp(SocketAddr::new(ip, u.port.unwrap_or(corus_sip::PORT)))
}

/// Waits for a condition, polling.
pub async fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !condition() {
        assert!(tokio::time::Instant::now() < deadline, "not in time: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The next request the UE receives.
pub async fn next_request(inbound: &mut mpsc::Receiver<Inbound>) -> corus_sip::ServerHandle {
    match timeout(WAIT, inbound.recv()).await.expect("a request in time") {
        Some(Inbound::Request(s)) => s,
        other => panic!("expected a request, got {other:?}"),
    }
}

/// An SDP offer or answer: one AMR-WB audio stream at `port`.
pub fn sdp(port: u16) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 96\r\nb=AS:41\r\na=rtpmap:96 AMR-WB/16000\r\n"
    )
}

pub fn invite(from: &corus_ims_test::Ue, to: &str, pcscf: std::net::SocketAddr) -> Request {
    let body = sdp(4000);
    let mut request = parse(format!(
        "INVITE {to} SIP/2.0\r\nMax-Forwards: 70\r\nRoute: <sip:{pcscf};lr>\r\n\
         From: <{}>;tag=caller-{}\r\nTo: <{to}>\r\nCall-ID: n5-{}\r\nCSeq: 1 INVITE\r\n\
         Contact: {}\r\nContent-Length: 0\r\n\r\n",
        from.subscriber.impu(),
        corus_cscf::new_tag(),
        corus_cscf::new_tag(),
        from.contact(),
    ));
    request.set_body(Some("application/sdp"), body.into_bytes());
    request
}

/// The callee's answer, with the Record-Route of the request.
pub fn answer(request: &Request, status: u16, tag: &str, ue: &corus_ims_test::Ue, body: Option<String>) -> Response {
    let mut r = request.response(status, if status == 200 { "OK" } else { "Ringing" });
    let mut to = request.to().unwrap();
    to.params.set("tag", Some(tag));
    r.headers.set("To", to.to_string());
    r.headers.push("Contact", ue.contact());
    for v in request.headers.get_all("Record-Route") {
        r.headers.push("Record-Route", v);
    }
    if let Some(body) = body {
        r.set_body(Some("application/sdp"), body.into_bytes());
    }
    r
}

pub async fn final_of(h: &mut corus_sip::ClientHandle) -> Response {
    loop {
        match timeout(WAIT, h.next()).await.unwrap() {
            Some(ClientEvent::Response(r)) if r.status >= 200 => return r,
            Some(ClientEvent::Response(_)) => continue,
            other => panic!("no final response: {other:?}"),
        }
    }
}
