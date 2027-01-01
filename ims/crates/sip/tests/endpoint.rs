//! Two endpoints on loopback: transactions over UDP, TCP and TLS.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use corus_sip::transport::TlsSettings;
use corus_sip::{ClientEvent, Config, Endpoint, Inbound, Message, Method, Peer, Request, Transport};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, SanType};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::sync::mpsc;
use tokio::time::timeout;

/// A CA, and from it one certificate for 127.0.0.1 and `sip.example.com`
/// that every test endpoint serves.
fn tls() -> TlsSettings {
    static TLS: OnceLock<(Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>)> = OnceLock::new();
    let (server, client) = TLS.get_or_init(|| {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
        let mut params = CertificateParams::new(vec!["sip.example.com".to_owned()]).unwrap();
        params
            .subject_alt_names
            .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &ca).unwrap();

        let chain = vec![cert.der().clone()];
        let key = PrivateKeyDer::from_pem_slice(key.serialize_pem().as_bytes()).unwrap();
        let server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(ca.pem().as_bytes()).unwrap())
            .unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        (Arc::new(server), Arc::new(client))
    });
    TlsSettings {
        bind: "127.0.0.1:0".parse().unwrap(),
        server: server.clone(),
        client: client.clone(),
    }
}

async fn endpoint() -> (Endpoint, mpsc::Receiver<Inbound>) {
    let mut config = Config::new("127.0.0.1:0".parse().unwrap());
    config.tls = Some(tls());
    Endpoint::bind(config).await.unwrap()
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
        to.local_addr(Transport::Udp).unwrap()
    );
    match Message::parse_datagram(text.as_bytes()).unwrap() {
        Message::Request(r) => r,
        _ => unreachable!(),
    }
}

fn peer(transport: Transport, to: &Endpoint) -> Peer {
    let addr = to.local_addr(transport).unwrap();
    match transport {
        Transport::Tls => Peer::tls(addr, "sip.example.com"),
        _ => Peer::new(transport, addr),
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
    // TCP and TLS; on UDP the handle stays open until it fires, so stop
    // there).
    if transport.reliable() {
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
async fn options_over_tls() {
    options(Transport::Tls).await;
}

#[tokio::test]
async fn tls_to_a_name_the_certificate_lacks_fails() {
    let (alice, _alice_in) = endpoint().await;
    let (bob, _bob_in) = endpoint().await;
    let wrong = Peer::tls(bob.local_addr(Transport::Tls).unwrap(), "other.example.com");
    let mut call = alice.send_request(request("OPTIONS", &bob), wrong);
    assert_eq!(event(&mut call).await, ClientEvent::TransportError);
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
        .send(&Message::Request(ack), &peer(Transport::Udp, &bob))
        .await
        .unwrap();

    let Inbound::Ack(ack, _) = next(&mut bob_in).await else {
        panic!("expected the ACK")
    };
    assert_eq!(ack.method, Method::Ack);
}

/// Timers of a tenth: T1 is 50 ms.
async fn quick_endpoint() -> (Endpoint, mpsc::Receiver<Inbound>) {
    let mut config = Config::new("127.0.0.1:0".parse().unwrap());
    config.timers = corus_sip::transaction::Timers {
        t1: Duration::from_millis(50),
        t2: Duration::from_millis(400),
        t4: Duration::from_millis(500),
    };
    Endpoint::bind(config).await.unwrap()
}

fn ack_for(ok: &corus_sip::Response, to: &Endpoint) -> Request {
    let mut ack = request("ACK", to);
    ack.headers.set("Call-ID", ok.call_id().unwrap());
    ack.headers.set("CSeq", "1 ACK");
    ack.headers.set("To", ok.headers.get("To").unwrap());
    ack
}

#[tokio::test]
async fn a_user_agent_repeats_its_2xx_until_the_ack() {
    let (alice, _alice_in) = quick_endpoint().await;
    let (bob, mut bob_in) = quick_endpoint().await;
    let mut call = alice.send_request(request("INVITE", &bob), peer(Transport::Udp, &bob));
    let Inbound::Request(server) = next(&mut bob_in).await else {
        panic!("expected the INVITE")
    };
    let mut ok = server.request().response(200, "OK");
    ok.headers.set("To", "<sip:bob@example.com>;tag=b1");
    server.accept(ok.clone());
    for _ in 0..3 {
        let ClientEvent::Response(r) = event(&mut call).await else {
            panic!("expected the 200 again")
        };
        assert_eq!(r.status, 200);
        ok = r;
    }
    alice
        .acknowledge(ack_for(&ok, &bob), &peer(Transport::Udp, &bob))
        .await
        .unwrap();
    assert!(matches!(next(&mut bob_in).await, Inbound::Ack(..)));
    assert!(
        timeout(Duration::from_millis(600), call.next()).await.is_err(),
        "no 200 after the ACK"
    );
    assert!(
        timeout(Duration::from_millis(600), bob_in.recv()).await.is_err(),
        "nothing more to acknowledge"
    );
}

#[tokio::test]
async fn a_2xx_that_comes_again_gets_its_ack_again() {
    let (alice, mut alice_in) = quick_endpoint().await;
    // Bob, whose side loses the first ACK, is a socket.
    let bob = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let to = Peer::udp(bob.local_addr().unwrap());
    let mut call = alice.send_request(request("INVITE", &alice), to.clone());
    let mut buf = [0u8; 4096];
    let (n, from) = bob.recv_from(&mut buf).await.unwrap();
    let Message::Request(invite) = Message::parse_datagram(&buf[..n]).unwrap() else {
        panic!("expected the INVITE")
    };
    let mut ok = invite.response(200, "OK");
    ok.headers.set("To", "<sip:bob@example.com>;tag=b1");
    let bytes = Message::Response(ok.clone()).to_bytes();
    bob.send_to(&bytes, from).await.unwrap();
    assert!(matches!(event(&mut call).await, ClientEvent::Response(r) if r.status == 200));
    alice.acknowledge(ack_for(&ok, &alice), &to).await.unwrap();
    let mut acks = Vec::new();
    for _ in 0..3 {
        loop {
            let (n, _) = timeout(Duration::from_secs(5), bob.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            // Not an INVITE sent again before the 200 came.
            if buf.starts_with(b"ACK ") {
                acks.push(buf[..n].to_vec());
                break;
            }
        }
        bob.send_to(&bytes, from).await.unwrap();
    }
    assert!(acks.windows(2).all(|w| w[0] == w[1]), "the same ACK each time");
    assert!(alice_in.try_recv().is_err(), "the TU hears of none of them");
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

/// Extra UDP sockets, as protected ports (TS 33.203 §7.1): bob has a
/// server port and a client port that names it. A request to the server
/// port is heard as coming to it, and its response leaves from the client
/// port for the Via's sent-by port (not `rport`); a request sent from the
/// client port carries the server port in Via.
#[tokio::test]
async fn extra_udp_sockets() {
    let (alice, mut alice_in) = endpoint().await;
    let mut config = Config::new("127.0.0.1:0".parse().unwrap());
    let any = "127.0.0.1:0".parse().unwrap();
    config.extra_udp = vec![
        corus_sip::ExtraUdp {
            reply_from: Some(1),
            ..corus_sip::ExtraUdp::new(any)
        },
        corus_sip::ExtraUdp {
            sent_by: Some(0),
            ..corus_sip::ExtraUdp::new(any)
        },
    ];
    let (bob, mut bob_in) = Endpoint::bind(config).await.unwrap();
    let extra = bob.extra_udp();
    assert_eq!(extra.len(), 2);
    let (server_port, client_port) = (extra[0], extra[1]);

    // alice to bob's server port, from her main socket: the response
    // goes to her Via's port, which is that socket's.
    let mut call = alice.send_request(request("OPTIONS", &bob), Peer::udp(server_port));
    let Inbound::Request(server) = next(&mut bob_in).await else {
        panic!("expected a request")
    };
    assert_eq!(server.peer().local, Some(server_port));
    let mut ok = server.request().response(200, "OK");
    ok.headers.set("To", "<sip:bob@example.com>;tag=b1");
    server.respond(ok);
    let ClientEvent::Response(response) = event(&mut call).await else {
        panic!("expected a response")
    };
    assert_eq!(response.status, 200);

    // bob to alice from the client port.
    let alice_addr = alice.local_addr(Transport::Udp).unwrap();
    let _call = bob.send_request(request("MESSAGE", &alice), Peer::udp(alice_addr).via_local(client_port));
    let Inbound::Request(server) = next(&mut alice_in).await else {
        panic!("expected a request")
    };
    assert_eq!(server.peer().addr, client_port, "sent from the client port");
    assert_eq!(
        server.request().vias().unwrap()[0].port,
        Some(server_port.port()),
        "naming the server port"
    );
}
