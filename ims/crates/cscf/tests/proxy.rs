//! The proxy between endpoints on loopback: a UAC, the proxy, and one or
//! more UASs.

use std::sync::Arc;
use std::time::Duration;

use corus_cscf::proxy::BranchFinal;
use corus_cscf::{ForwardOptions, Locator, Proxy, ProxyConfig, Target, reply};
use corus_sip::transaction::Timers;
use corus_sip::{
    ClientEvent, ClientHandle, Config, Endpoint, Inbound, Message, Method, NameAddr, Peer, Request, Response,
    ServerHandle, Transport, Uri,
};
use tokio::sync::mpsc;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);

/// A UA: Timer F after 3.2 s.
async fn endpoint() -> (Endpoint, mpsc::Receiver<Inbound>) {
    endpoint_with(Duration::from_millis(50)).await
}

async fn endpoint_with(t1: Duration) -> (Endpoint, mpsc::Receiver<Inbound>) {
    let mut config = Config::new("127.0.0.1:0".parse().unwrap());
    config.timers = Timers {
        t1,
        ..Timers::default()
    };
    Endpoint::bind(config).await.unwrap()
}

fn udp(e: &Endpoint) -> Peer {
    Peer::udp(e.local_addr(Transport::Udp).unwrap())
}

fn addr(e: &Endpoint) -> String {
    e.local_addr(Transport::Udp).unwrap().to_string()
}

/// A proxy whose TU forwards to the Request-URI, or forks to the URIs of
/// an `X-Fork` header.
async fn proxy() -> (Arc<Proxy>, Endpoint) {
    // Its Timer F, 640 ms, ends before the UAs'.
    let (endpoint, mut rx) = endpoint_with(Duration::from_millis(10)).await;
    let uri = Uri::parse(&format!("sip:{}", addr(&endpoint))).unwrap();
    let mut config = ProxyConfig::new(uri.as_sip().unwrap().clone());
    config.supported = vec!["sec-agree".to_owned()];
    let proxy = Arc::new(Proxy::new(
        endpoint.clone(),
        Arc::new(Locator::static_only(Default::default())),
        config,
    ));
    let p = proxy.clone();
    tokio::spawn(async move {
        while let Some(inbound) = rx.recv().await {
            let p = p.clone();
            tokio::spawn(async move {
                match inbound {
                    Inbound::Request(server) => tu(&p, server).await,
                    Inbound::Ack(ack, _) => p.forward_ack(ack).await.unwrap(),
                    Inbound::Response(r, _) => p.forward_response(r).await.unwrap(),
                }
            });
        }
    });
    (proxy, endpoint)
}

async fn tu(proxy: &Proxy, server: ServerHandle) {
    if server.request().method == Method::Cancel {
        proxy.cancel(server);
        return;
    }
    let mut request = server.request().clone();
    if let Err(r) = proxy.validate(&request) {
        server.respond(r);
        return;
    }
    proxy.preprocess_route(&mut request).unwrap();
    let targets = match request.headers.get("X-Fork") {
        Some(list) => list
            .split(',')
            .map(|u| Target::uri(Uri::parse(u.trim()).unwrap()))
            .collect(),
        None => vec![Target::as_is()],
    };
    // `X-Answer-Within: ms` gives up branches that hear nothing; each
    // branch's final response says whether its next hop answered.
    let answer_timeout = request
        .headers
        .get("X-Answer-Within")
        .map(|ms| Duration::from_millis(ms.trim().parse().unwrap()));
    let options = ForwardOptions {
        record_route: (request.method == Method::Invite).then(|| proxy.record_route()),
        answer_timeout,
        on_branch_final: Some(Arc::new(|f: &mut BranchFinal<'_>| {
            f.response.headers.set("X-Answered", f.answered.to_string());
        })),
        ..Default::default()
    };
    proxy.forward(server, request, targets, &options).await;
}

fn request(method: &str, uri: &str, extra: &str) -> Request {
    let text = format!(
        "{method} {uri} SIP/2.0\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@ims.example>;tag=a1\r\n\
         To: <sip:bob@ims.example>\r\n\
         Call-ID: {method}-{}@ims.example\r\n\
         CSeq: 1 {method}\r\n\
         Contact: <sip:alice@127.0.0.1>\r\n\
         {extra}Content-Length: 0\r\n\r\n",
        corus_cscf::new_tag()
    );
    match Message::parse_datagram(text.as_bytes()).unwrap() {
        Message::Request(r) => r,
        _ => unreachable!(),
    }
}

async fn next_request(rx: &mut mpsc::Receiver<Inbound>) -> ServerHandle {
    match timeout(WAIT, rx.recv()).await.unwrap().unwrap() {
        Inbound::Request(s) => s,
        other => panic!("expected a request, got {other:?}"),
    }
}

async fn next_response(h: &mut ClientHandle) -> Response {
    match timeout(WAIT, h.next()).await.unwrap() {
        Some(ClientEvent::Response(r)) => r,
        other => panic!("expected a response, got {other:?}"),
    }
}

/// The final response, skipping provisional ones.
async fn final_response(h: &mut ClientHandle) -> Response {
    loop {
        let r = next_response(h).await;
        if r.status >= 200 {
            return r;
        }
    }
}

#[tokio::test]
async fn invite_and_ack_through_the_proxy() {
    let (_proxy, p) = proxy().await;
    let (alice, _alice_rx) = endpoint().await;
    let (bob, mut bob_rx) = endpoint().await;

    let invite = request("INVITE", &format!("sip:bob@{}", addr(&bob)), "");
    let mut call = alice.send_request(invite, udp(&p));

    let server = next_request(&mut bob_rx).await;
    let got = server.request();
    assert_eq!(got.max_forwards().unwrap(), Some(69));
    assert_eq!(got.vias().unwrap().len(), 2);
    let rr = got.name_addrs("Record-Route").unwrap();
    assert_eq!(rr.len(), 1);
    assert!(rr[0].uri.as_sip().unwrap().params.has("lr"));

    let ringing = reply(got, 180, "Ringing");
    let tag = ringing.to().unwrap().tag().unwrap().to_owned();
    server.respond(ringing.clone());
    let r = next_response(&mut call).await;
    assert_eq!(r.status, 180);
    assert_eq!(r.vias().unwrap().len(), 1, "the proxy's Via is gone");

    let mut ok = got.response(200, "OK");
    ok.headers.set("To", ringing.headers.get("To").unwrap());
    ok.headers.push("Contact", format!("<sip:bob@{}>", addr(&bob)));
    for v in got.headers.get_all("Record-Route") {
        ok.headers.push("Record-Route", v);
    }
    server.respond(ok);
    let ok = final_response(&mut call).await;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.to().unwrap().tag(), Some(tag.as_str()));
    assert_eq!(ok.name_addrs("Record-Route").unwrap(), rr);

    // The ACK goes by the route set, the proxy, to bob's Contact.
    let mut ack = request("ACK", &format!("sip:bob@{}", addr(&bob)), "");
    for name in ["From", "Call-ID"] {
        ack.headers.set(name, call.request().headers.get(name).unwrap());
    }
    ack.headers.set("To", ok.headers.get("To").unwrap());
    ack.headers.set("CSeq", "1 ACK");
    ack.headers.set("Route", rr[0].to_string());
    ack.headers.push_front("Via", alice.via(Transport::Udp));
    alice.send(&Message::Request(ack), &udp(&p)).await.unwrap();
    match timeout(WAIT, bob_rx.recv()).await.unwrap().unwrap() {
        Inbound::Ack(ack, _) => {
            assert_eq!(ack.vias().unwrap().len(), 2);
            assert!(!ack.headers.contains("Route"), "the proxy removed its own Route");
            assert_eq!(ack.max_forwards().unwrap(), Some(69));
        }
        other => panic!("expected the ACK, got {other:?}"),
    }
}

#[tokio::test]
async fn forking_picks_the_2xx_and_cancels_the_rest() {
    let (_proxy, p) = proxy().await;
    let (alice, _alice_rx) = endpoint().await;
    let (bob1, mut rx1) = endpoint().await;
    let (bob2, mut rx2) = endpoint().await;

    let fork = format!("X-Fork: sip:bob@{}, sip:bob@{}\r\n", addr(&bob1), addr(&bob2));
    let mut call = alice.send_request(request("INVITE", "sip:bob@ims.example", &fork), udp(&p));

    let s1 = next_request(&mut rx1).await;
    let s2 = next_request(&mut rx2).await;
    s1.respond(reply(s1.request(), 180, "Ringing"));
    // Wait until the proxy has the 180, so that it may cancel bob1.
    assert_eq!(next_response(&mut call).await.status, 180);
    s2.respond(reply(s2.request(), 200, "OK"));
    assert_eq!(final_response(&mut call).await.status, 200);

    // bob1 gets the CANCEL; it answers 200, and 487 to the INVITE.
    let cancel = next_request(&mut rx1).await;
    assert_eq!(cancel.request().method, Method::Cancel);
    cancel.respond(reply(cancel.request(), 200, "OK"));
    s1.respond(reply(s1.request(), 487, "Request Terminated"));
}

#[tokio::test]
async fn forking_without_success_picks_the_best_failure() {
    let (_proxy, p) = proxy().await;
    let (alice, _alice_rx) = endpoint().await;
    let (bob1, mut rx1) = endpoint().await;
    let (bob2, mut rx2) = endpoint().await;

    let fork = format!("X-Fork: sip:bob@{}, sip:bob@{}\r\n", addr(&bob1), addr(&bob2));
    let mut call = alice.send_request(request("MESSAGE", "sip:bob@ims.example", &fork), udp(&p));
    let s1 = next_request(&mut rx1).await;
    let s2 = next_request(&mut rx2).await;
    s1.respond(reply(s1.request(), 486, "Busy Here"));
    s2.respond(reply(s2.request(), 480, "Temporarily Unavailable"));
    let r = final_response(&mut call).await;
    assert_eq!(r.status, 480);
    assert_eq!(r.vias().unwrap().len(), 1);
}

#[tokio::test]
async fn a_next_hop_that_says_nothing_is_given_up() {
    let (_proxy, p) = proxy().await;
    let (alice, _alice_rx) = endpoint().await;
    // Bound, never answering, not even 100.
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent = silent.local_addr().unwrap();

    let started = tokio::time::Instant::now();
    let invite = request("INVITE", &format!("sip:bob@{silent}"), "X-Answer-Within: 100\r\n");
    let mut call = alice.send_request(invite, udp(&p));
    let r = final_response(&mut call).await;
    assert_eq!(r.status, 408);
    assert_eq!(r.headers.get("X-Answered"), Some("false"));
    // Before the proxy's Timer B (640 ms).
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "{:?}",
        started.elapsed()
    );

    // A next hop that answers, if slowly, is waited for.
    let (bob, mut bob_rx) = endpoint().await;
    let invite = request("INVITE", &format!("sip:bob@{}", addr(&bob)), "X-Answer-Within: 100\r\n");
    let mut call = alice.send_request(invite, udp(&p));
    let s = next_request(&mut bob_rx).await;
    s.respond(reply(s.request(), 180, "Ringing"));
    tokio::time::sleep(Duration::from_millis(300)).await;
    s.respond(reply(s.request(), 486, "Busy Here"));
    let r = final_response(&mut call).await;
    assert_eq!(r.status, 486);
    assert_eq!(r.headers.get("X-Answered"), Some("true"));
}

#[tokio::test]
async fn cancel_from_the_caller() {
    let (_proxy, p) = proxy().await;
    let (alice, _alice_rx) = endpoint().await;
    let (bob, mut bob_rx) = endpoint().await;

    let mut call = alice.send_request(request("INVITE", &format!("sip:bob@{}", addr(&bob)), ""), udp(&p));
    let server = next_request(&mut bob_rx).await;
    server.respond(reply(server.request(), 180, "Ringing"));
    assert_eq!(next_response(&mut call).await.status, 180);

    let mut cancel = alice.cancel(&call);
    assert_eq!(final_response(&mut cancel).await.status, 200);
    let bob_cancel = next_request(&mut bob_rx).await;
    assert_eq!(bob_cancel.request().method, Method::Cancel);
    bob_cancel.respond(reply(bob_cancel.request(), 200, "OK"));
    server.respond(reply(server.request(), 487, "Request Terminated"));
    assert_eq!(final_response(&mut call).await.status, 487);

    // A CANCEL for nothing in progress.
    let mut stray = alice.send_request(request("CANCEL", "sip:bob@ims.example", ""), udp(&p));
    assert_eq!(final_response(&mut stray).await.status, 481);
}

#[tokio::test]
async fn validation_and_failures() {
    let (_proxy, p) = proxy().await;
    let (alice, _alice_rx) = endpoint().await;

    let mut r = request("OPTIONS", "sip:bob@127.0.0.1", "");
    r.headers.set("Max-Forwards", "0");
    let mut h = alice.send_request(r, udp(&p));
    assert_eq!(final_response(&mut h).await.status, 483);

    let r = request("OPTIONS", "sip:bob@127.0.0.1", "Proxy-Require: sec-agree, foo\r\n");
    let mut h = alice.send_request(r, udp(&p));
    let resp = final_response(&mut h).await;
    assert_eq!(resp.status, 420);
    assert_eq!(resp.headers.get("Unsupported"), Some("foo"));
    assert!(resp.to().unwrap().tag().is_some());

    // Nobody listens there: Timer F, a synthetic 408.
    let closed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead = closed.local_addr().unwrap();
    drop(closed);
    let mut h = alice.send_request(request("OPTIONS", &format!("sip:bob@{dead}"), ""), udp(&p));
    assert_eq!(final_response(&mut h).await.status, 408);

    // A name nobody knows.
    let mut h = alice.send_request(request("OPTIONS", "sip:bob@nowhere.invalid", ""), udp(&p));
    assert_eq!(final_response(&mut h).await.status, 404);
}

#[tokio::test]
async fn route_processing() {
    let (proxy, p) = proxy().await;
    let me = format!("sip:{};lr", addr(&p));
    let mut r = request(
        "INVITE",
        "sip:bob@ims.example",
        &format!("Route: <{me};orig>, <sip:next.example;lr>\r\n"),
    );
    let mine = proxy.preprocess_route(&mut r).unwrap().unwrap();
    assert!(mine.uri.as_sip().unwrap().params.has("orig"));
    assert_eq!(
        r.name_addrs("Route").unwrap(),
        [NameAddr::parse("<sip:next.example;lr>").unwrap()]
    );

    // From a strict router: the Request-URI is this proxy.
    let mut r = request(
        "INVITE",
        &format!("sip:{}", addr(&p)),
        "Route: <sip:bob@ims.example>\r\n",
    );
    assert_eq!(proxy.preprocess_route(&mut r).unwrap(), None);
    assert_eq!(r.uri.to_string(), "sip:bob@ims.example");
    assert!(!r.headers.contains("Route"));

    // A resource of the TU's at this proxy's host (a conference): no
    // Record-Route of its, so the Request-URI stays.
    let conference = format!("sip:conf-1@{}", addr(&p));
    let mut r = request("INVITE", &conference, "Route: <sip:next.example;lr>\r\n");
    assert_eq!(proxy.preprocess_route(&mut r).unwrap(), None);
    assert_eq!(r.uri.to_string(), conference);
    assert!(r.headers.contains("Route"));
}
