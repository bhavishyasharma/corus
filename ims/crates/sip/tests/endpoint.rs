//! Two endpoints on loopback: transactions over UDP and TCP.

use std::time::Duration;

use corus_sip::{ClientEvent, Config, Endpoint, Inbound, Message, Method, Peer, Request, Transport};
use tokio::sync::mpsc;
use tokio::time::timeout;

async fn endpoint() -> (Endpoint, mpsc::Receiver<Inbound>) {
    Endpoint::bind(Config::new("127.0.0.1:0".parse().unwrap()))
        .await
        .unwrap()
}

fn request(method: &str, to: &Endpoint) -> Request {
    let text = format!(
        "{method} sip:bob@{} SIP/2.0\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@example.com>;tag=a1\r\n\
         To: <sip:bob@example.com>\r\n\
         Call-ID: {method}-call@example.com\r\n\
         CSeq: 1 {method}\r\n\
         Content-Length: 0\r\n\r\n",
        to.local_addr()
    );
    match Message::parse_datagram(text.as_bytes()).unwrap() {
        Message::Request(r) => r,
        _ => unreachable!(),
    }
}

fn peer(transport: Transport, to: &Endpoint) -> Peer {
    Peer {
        transport,
        addr: to.local_addr(),
    }
}

async fn next<T>(rx: &mut mpsc::Receiver<T>) -> T {
    timeout(Duration::from_secs(5), rx.recv()).await.unwrap().unwrap()
}

async fn event(handle: &mut corus_sip::ClientHandle) -> ClientEvent {
    timeout(Duration::from_secs(5), handle.next()).await.unwrap().unwrap()
}

async fn options(transport: Transport) {
    let (alice, _alice_in) = endpoint().await;
    let (bob, mut bob_in) = endpoint().await;
    let mut call = alice.send_request(request("OPTIONS", &bob), peer(transport, &bob));

    let Inbound::Request(server) = next(&mut bob_in).await else {
        panic!("expected a request")
    };
    assert_eq!(server.request().method, Method::Options);
    let via = &server.request().vias().unwrap()[0];
    assert_eq!(via.transport, transport.as_str());
    assert!(via.branch().unwrap().starts_with("z9hG4bK"));
    assert!(matches!(via.rport(), Some(Some(_))), "rport filled in: {via}");

    let mut ok = server.request().response(200, "OK");
    ok.headers.set("To", "<sip:bob@example.com>;tag=b1");
    server.respond(ok);

    let ClientEvent::Response(response) = event(&mut call).await else {
        panic!("expected a response")
    };
    assert_eq!(response.status, 200);
    assert_eq!(response.to().unwrap().tag(), Some("b1"));
    // The transaction ends after its final response (Timer K is zero on
    // TCP; on UDP the handle stays open until it fires, so stop there).
    if transport == Transport::Tcp {
        assert!(timeout(Duration::from_secs(5), call.next()).await.unwrap().is_none());
    }
}

#[tokio::test]
async fn options_over_udp() {
    options(Transport::Udp).await;
}

#[tokio::test]
async fn options_over_tcp() {
    options(Transport::Tcp).await;
}

#[tokio::test]
async fn invite_gets_trying_ringing_ok_and_the_ack_reaches_the_callee() {
    let (alice, _alice_in) = endpoint().await;
    let (bob, mut bob_in) = endpoint().await;
    let invite = request("INVITE", &bob);
    let mut call = alice.send_request(invite, peer(Transport::Udp, &bob));

    let Inbound::Request(server) = next(&mut bob_in).await else {
        panic!("expected the INVITE")
    };
    // Bob's TU waits; the transaction sends 100 Trying after 200 ms.
    let ClientEvent::Response(trying) = event(&mut call).await else {
        panic!()
    };
    assert_eq!(trying.status, 100);

    let mut ringing = server.request().response(180, "Ringing");
    ringing.headers.set("To", "<sip:bob@example.com>;tag=b1");
    server.respond(ringing.clone());
    let ClientEvent::Response(r) = event(&mut call).await else {
        panic!()
    };
    assert_eq!(r.status, 180);

    let mut ok = ringing;
    ok.status = 200;
    ok.reason = "OK".into();
    server.respond(ok);
    let ClientEvent::Response(ok) = event(&mut call).await else {
        panic!()
    };
    assert_eq!(ok.status, 200);

    // Alice's TU sends the ACK for the 2xx itself, in a new transaction.
    let mut ack = request("ACK", &bob);
    ack.headers.set("CSeq", "1 ACK");
    ack.headers.set("To", ok.headers.get("To").unwrap());
    ack.headers.push_front("Via", alice.via(Transport::Udp));
    alice
        .send(&Message::Request(ack), peer(Transport::Udp, &bob))
        .await
        .unwrap();

    let Inbound::Ack(ack, _) = next(&mut bob_in).await else {
        panic!("expected the ACK")
    };
    assert_eq!(ack.method, Method::Ack);
}

#[tokio::test]
async fn an_unanswered_request_gets_500_when_the_tu_lets_go() {
    let (alice, _alice_in) = endpoint().await;
    let (bob, mut bob_in) = endpoint().await;
    let mut call = alice.send_request(request("MESSAGE", &bob), peer(Transport::Tcp, &bob));
    let Inbound::Request(server) = next(&mut bob_in).await else {
        panic!()
    };
    drop(server);
    let ClientEvent::Response(r) = event(&mut call).await else {
        panic!()
    };
    assert_eq!(r.status, 500);
}
