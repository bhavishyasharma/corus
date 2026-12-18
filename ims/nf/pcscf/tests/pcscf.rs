//! A UE registering through the P-CSCF, I-CSCF and S-CSCF, then sending
//! and receiving requests through the P-CSCF.

use std::net::SocketAddr;
use std::time::Duration;

use corus_ims_test::{Core, DOMAIN, Subscriber, Ue};
use corus_pcscf::Config;
use corus_sip::auth::Auth;
use corus_sip::ims::{
    P_ACCESS_NETWORK_INFO, P_ASSERTED_IDENTITY, P_ASSOCIATED_URI, P_CHARGING_VECTOR, PATH, SERVICE_ROUTE,
};
use corus_sip::transaction::Timers;
use corus_sip::{ClientEvent, Endpoint, Inbound, Message, NameAddr, Peer, Request, Response, Transport};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(10);

struct Net {
    pcscf: SocketAddr,
    _core: Core,
    _stops: Vec<oneshot::Sender<()>>,
}

async fn endpoint() -> (Endpoint, mpsc::Receiver<Inbound>) {
    let mut config = corus_sip::Config::new("127.0.0.1:0".parse().unwrap());
    config.timers = Timers {
        t1: Duration::from_millis(20),
        ..Timers::default()
    };
    Endpoint::bind(config).await.unwrap()
}

fn name(e: &Endpoint) -> String {
    format!("sip:{}", e.local_addr(Transport::Udp).unwrap())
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
    let (s, s_in) = endpoint().await;
    let (i, i_in) = endpoint().await;
    let (p, p_in) = endpoint().await;
    let scscf_name = name(&s);
    let core = Core::start(subscribers, &[&scscf_name]).await;

    let scscf = corus_scscf::Config {
        name: scscf_name,
        hss: corus_scscf::config::HssConfig {
            api_root: Some(core.hss.clone()),
        },
        domains: vec![DOMAIN.into()],
        ..Default::default()
    };
    let sbi = TcpListener::bind("127.0.0.1:0").await.unwrap();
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

    let pcscf = p.local_addr(Transport::Udp).unwrap();
    let mut config = Config {
        name: name(&p),
        icscf: Some(icscf_name),
        visited_network_id: Some("visited.example".into()),
        ..Default::default()
    };
    config.sip.trusted = vec!["127.0.0.1".into()];
    tokio::spawn(corus_pcscf::serve(p, p_in, config, stop()));
    Net {
        pcscf,
        _core: core,
        _stops: stops,
    }
}

fn parse(text: String) -> Request {
    match Message::parse_datagram(text.as_bytes()).unwrap() {
        Message::Request(r) => r,
        _ => unreachable!(),
    }
}

async fn final_response(e: &Endpoint, request: Request, peer: Peer) -> Response {
    let mut h = e.send_request(request, peer);
    loop {
        match timeout(WAIT, h.next()).await.unwrap() {
            Some(ClientEvent::Response(r)) if r.status >= 200 => return r,
            Some(ClientEvent::Response(_)) => continue,
            other => panic!("no final response: {other:?}"),
        }
    }
}

#[tokio::test]
async fn registration_through_the_pcscf() {
    let s = Subscriber::numbered(21);
    let net = start(std::slice::from_ref(&s)).await;
    let mut ue = Ue::new(s.clone(), net.pcscf).await;

    let ok = ue.register(600_000).await;
    assert_eq!(ok.status, 200);
    let challenge: &Auth = ue.last_challenge().unwrap();
    assert!(
        challenge.ck().is_none() && challenge.ik().is_none(),
        "the P-CSCF kept CK and IK"
    );
    let path = ok.name_addrs(PATH).unwrap();
    assert_eq!(path.len(), 1);
    assert_eq!(path[0].uri.as_sip().unwrap().user.as_deref(), Some("term"));
    assert_eq!(ok.name_addrs(SERVICE_ROUTE).unwrap().len(), 1);
    assert_eq!(ok.name_addrs(P_ASSOCIATED_URI).unwrap().len(), 2);
    assert!(!ok.headers.contains(P_CHARGING_VECTOR), "kept inside the trust domain");

    assert_eq!(ue.register(0).await.status, 200);
}

#[tokio::test]
async fn requests_from_and_to_the_ue() {
    let alice = Subscriber::numbered(22);
    let bob = Subscriber::numbered(23);
    let net = start(&[alice.clone(), bob.clone()]).await;
    let mut ue = Ue::new(alice.clone(), net.pcscf).await;
    let ok = ue.register(600_000).await;
    assert_eq!(ok.status, 200);

    // Originating: along the Service-Route to the S-CSCF, which answers
    // 501 until it has session control.
    let message = parse(format!(
        "MESSAGE {} SIP/2.0\r\nMax-Forwards: 70\r\nRoute: <sip:{};lr>\r\n\
         From: <{}>;tag=a1\r\nTo: <{}>\r\nCall-ID: orig-1\r\nCSeq: 1 MESSAGE\r\n\
         P-Asserted-Identity: <sip:president@{DOMAIN}>\r\nContent-Length: 0\r\n\r\n",
        bob.tel(),
        net.pcscf,
        alice.impu(),
        bob.tel(),
    ));
    let r = final_response(&ue.endpoint, message, Peer::udp(net.pcscf)).await;
    assert_eq!(r.status, 501, "it reached the S-CSCF");

    // Terminating: from the trust domain, by the Path, to the contact.
    let path = ok.name_addrs(PATH).unwrap().remove(0);
    let contact: NameAddr = ok.name_addrs("Contact").unwrap().remove(0);
    let (network, _rx) = endpoint().await;
    let message = parse(format!(
        "MESSAGE {} SIP/2.0\r\nMax-Forwards: 70\r\nRoute: {path}\r\n\
         From: <{}>;tag=b1\r\nTo: <{}>\r\nCall-ID: term-1\r\nCSeq: 1 MESSAGE\r\n\
         P-Asserted-Identity: <{}>\r\nP-Charging-Vector: icid-value=abc\r\n\
         P-Access-Network-Info: 3GPP-NR-FDD;nrcgi=001010000000000001\r\nContent-Length: 0\r\n\r\n",
        contact.uri,
        bob.impu(),
        alice.impu(),
        bob.impu(),
    ));
    let sent = tokio::spawn({
        let network = network.clone();
        let pcscf = net.pcscf;
        async move { final_response(&network, message, Peer::udp(pcscf)).await }
    });
    let server = match timeout(WAIT, ue.inbound.recv()).await.unwrap().unwrap() {
        Inbound::Request(s) => s,
        other => panic!("expected the MESSAGE, got {other:?}"),
    };
    let got = server.request();
    assert_eq!(
        got.headers.get(P_ASSERTED_IDENTITY),
        Some(format!("<{}>", bob.impu()).as_str())
    );
    assert!(!got.headers.contains(P_CHARGING_VECTOR) && !got.headers.contains(P_ACCESS_NETWORK_INFO));
    assert!(!got.headers.contains("Route"));
    let mut answer = corus_cscf::reply(got, 200, "OK");
    answer
        .headers
        .push(P_ASSERTED_IDENTITY, "<sip:forged@elsewhere.example>");
    server.respond(answer);
    let r = sent.await.unwrap();
    assert_eq!(r.status, 200);
    assert!(!r.headers.contains(P_ASSERTED_IDENTITY), "the UE may not assert it");
}
