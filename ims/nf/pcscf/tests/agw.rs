//! The P-CSCF as IMS-AGW: calls between two of its UEs with media
//! anchored, each UE's SDP naming the relay and RTP through it both
//! ways; an offer in a 2xx answered in the ACK; the relays released.

mod common;

use std::net::SocketAddr;

use common::*;
use corus_ims_test::{Subscriber, Ue};
use corus_pcscf::config::{Anchor, MediaConfig};
use corus_sip::sdp::SessionDescription;
use corus_sip::{Dialog, Inbound, Message, Method, Peer, Request, Response, Transport};
use tokio::net::UdpSocket;
use tokio::time::timeout;

async fn two_ues(anchor: Anchor) -> (Net, Ue, Ue) {
    let a = Subscriber::numbered(41);
    let b = Subscriber::numbered(42);
    let net = start_with(&[a.clone(), b.clone()], |c| {
        c.media = Some(MediaConfig {
            anchor,
            port_min: 44000,
            port_max: 44999,
            ..Default::default()
        });
    })
    .await;
    let mut alice = Ue::new(a, net.pcscf).await;
    let mut bob = Ue::new(b, net.pcscf).await;
    assert_eq!(alice.register(600_000).await.status, 200);
    assert_eq!(bob.register(600_000).await.status, 200);
    (net, alice, bob)
}

/// One G.711 stream at `port`.
fn g711(port: u16) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0\r\na=rtcp-mux\r\na=sendrecv\r\n"
    )
}

/// Where an SDP body sends RTP.
fn rtp_addr(body: &[u8]) -> SocketAddr {
    let sd = SessionDescription::parse(std::str::from_utf8(body).unwrap()).unwrap();
    corus_media::negotiate::remote(&sd, 0).unwrap().0
}

fn packet(seq: u8) -> Vec<u8> {
    let mut p = vec![0x80, 0, 0, seq, 0, 0, 0, 0, 9, 9, 9, 9];
    p.extend([0xff; 160]);
    p
}

/// `from` sends a packet to `to`; `at` receives it, from `source`.
async fn heard(from: &UdpSocket, to: SocketAddr, at: &UdpSocket, source: SocketAddr, seq: u8) {
    from.send_to(&packet(seq), to).await.unwrap();
    let mut b = [0u8; 2048];
    let (n, got_from) = timeout(WAIT, at.recv_from(&mut b)).await.unwrap().unwrap();
    assert_eq!((&b[..n], got_from), (&packet(seq)[..], source));
}

async fn send_ack(ue: &Ue, dialog: &mut Dialog, body: Option<String>) {
    let mut ack = dialog.request(Method::Ack);
    ack.headers.push_front("Via", ue.endpoint.via(Transport::Udp));
    if let Some(body) = body {
        ack.set_body(Some("application/sdp"), body.into_bytes());
    }
    let peer = peer_of(dialog.next_hop());
    ue.endpoint.send(&Message::Request(ack), &peer).await.unwrap();
}

async fn ack_of(ue: &mut Ue) -> Request {
    match timeout(WAIT, ue.inbound.recv()).await.unwrap().unwrap() {
        Inbound::Ack(ack, _) => ack,
        other => panic!("expected the ACK, got {other:?}"),
    }
}

fn without_body(mut request: Request) -> Request {
    request.set_body(None, Vec::new());
    request
}

async fn hang_up(alice: &mut Ue, bob: &Ue, bob_dialog: &mut Dialog) {
    let bye = bob_dialog.request(Method::Bye);
    let peer = peer_of(bob_dialog.next_hop());
    let endpoint = bob.endpoint.clone();
    let hangup = tokio::spawn(async move { final_response(&endpoint, bye, peer).await });
    let bye = next_request(&mut alice.inbound).await;
    assert_eq!(bye.request().method, Method::Bye);
    bye.respond(corus_cscf::reply(bye.request(), 200, "OK"));
    assert_eq!(hangup.await.unwrap().status, 200);
}

#[tokio::test]
async fn a_call_with_media_through_the_p_cscf() {
    let (net, mut alice, mut bob) = two_ues(Anchor::Always).await;
    let agw = net.nf.agw.clone().unwrap();
    let alice_media = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bob_media = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (a_port, b_port) = (
        alice_media.local_addr().unwrap().port(),
        bob_media.local_addr().unwrap().port(),
    );

    let mut invite = invite(&alice, &bob.subscriber.tel(), net.pcscf);
    invite.set_body(Some("application/sdp"), g711(a_port).into_bytes());
    let mut call = alice.endpoint.send_request(invite, Peer::udp(net.pcscf));

    // Bob is offered the relay, not Alice: his session's side A, which
    // relays from Alice's session's side B.
    let ringing = next_request(&mut bob.inbound).await;
    let got = ringing.request().clone();
    let offered = rtp_addr(&got.body);
    assert_ne!(offered.port(), a_port);
    assert!((44000..=44999).contains(&offered.port()));
    assert_eq!(agw.count(), 2, "both UEs' sessions are anchored");

    let ok = answer(&got, 200, "callee-1", &bob, Some(g711(b_port)));
    let mut bob_dialog = Dialog::as_uas(&got, &ok).unwrap();
    ringing.respond(ok);
    let ok = final_of(&mut call).await;
    assert_eq!(ok.status, 200);
    let answered = rtp_addr(&ok.body);
    assert_ne!(answered.port(), b_port);
    let mut alice_dialog = Dialog::as_uac(call.request(), &ok).unwrap();
    send_ack(&alice, &mut alice_dialog, None).await;
    ack_of(&mut bob).await;

    // Alice sends to the relay she was given; Bob hears it from the one
    // he was given, and back.
    heard(&alice_media, answered, &bob_media, offered, 1).await;
    heard(&bob_media, offered, &alice_media, answered, 2).await;

    hang_up(&mut alice, &bob, &mut bob_dialog).await;
    eventually("the relays released", || agw.count() == 0).await;
}

#[tokio::test]
async fn an_offer_in_the_2xx_answered_in_the_ack() {
    let (net, mut alice, mut bob) = two_ues(Anchor::Always).await;
    let agw = net.nf.agw.clone().unwrap();
    let alice_media = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bob_media = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (a_port, b_port) = (
        alice_media.local_addr().unwrap().port(),
        bob_media.local_addr().unwrap().port(),
    );

    // An INVITE without an offer, as a conference focus sends.
    let invite = without_body(invite(&alice, &bob.subscriber.tel(), net.pcscf));
    let mut call = alice.endpoint.send_request(invite, Peer::udp(net.pcscf));
    let ringing = next_request(&mut bob.inbound).await;
    let got = ringing.request().clone();
    assert!(got.body.is_empty());
    let ok = answer(&got, 200, "callee-1", &bob, Some(g711(b_port)));
    let mut bob_dialog = Dialog::as_uas(&got, &ok).unwrap();
    ringing.respond(ok);
    let ok: Response = final_of(&mut call).await;
    let offered = rtp_addr(&ok.body);
    assert_ne!(offered.port(), b_port);

    let mut alice_dialog = Dialog::as_uac(call.request(), &ok).unwrap();
    send_ack(&alice, &mut alice_dialog, Some(g711(a_port))).await;
    let ack = ack_of(&mut bob).await;
    let answered = rtp_addr(&ack.body);
    assert_ne!(answered.port(), a_port);

    heard(&alice_media, offered, &bob_media, answered, 1).await;
    heard(&bob_media, answered, &alice_media, offered, 2).await;

    hang_up(&mut alice, &bob, &mut bob_dialog).await;
    eventually("the relays released", || agw.count() == 0).await;
}

/// Media security with the access edge (TS 33.328): Alice asks for it
/// with SDES keys; Bob, in the network, gets plain RTP; Alice's answer
/// carries the IMS-AGW's key, and each hears the other.
#[tokio::test]
async fn srtp_between_the_ue_and_the_ims_agw() {
    use corus_media::sdes::Crypto;
    use corus_media::srtp::{Context, MasterKey, Suite};
    let (net, mut alice, mut bob) = two_ues(Anchor::Needed).await;
    let alice_media = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bob_media = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (a_port, b_port) = (
        alice_media.local_addr().unwrap().port(),
        bob_media.local_addr().unwrap().port(),
    );
    let alice_key = MasterKey::random(Suite::AesCm128HmacSha1_80);
    let crypto = Crypto { tag: 1, key: alice_key }.attribute();
    let offer = format!(
        "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
         m=audio {a_port} RTP/SAVP 0\r\na=rtcp-mux\r\na=crypto:{}\r\na=3ge2ae:requested\r\n",
        crypto.value.unwrap()
    );
    let mut invite = invite(&alice, &bob.subscriber.tel(), net.pcscf);
    invite.set_body(Some("application/sdp"), offer.into_bytes());
    let mut call = alice.endpoint.send_request(invite, Peer::udp(net.pcscf));

    // Anchored though behind no NAT: the UE asked for media security.
    let ringing = next_request(&mut bob.inbound).await;
    let got = ringing.request().clone();
    let text = String::from_utf8_lossy(&got.body).to_string();
    assert!(text.contains(" RTP/AVP 0\r\n"), "{text}");
    assert!(!text.contains("crypto") && !text.contains("3ge2ae"), "{text}");
    let offered = rtp_addr(&got.body);

    let ok = answer(&got, 200, "callee-1", &bob, Some(g711(b_port)));
    let mut bob_dialog = Dialog::as_uas(&got, &ok).unwrap();
    ringing.respond(ok);
    let ok = final_of(&mut call).await;
    let text = String::from_utf8_lossy(&ok.body).to_string();
    assert!(
        text.contains(" RTP/SAVP 0\r\n") && text.contains("a=3ge2ae:applied"),
        "{text}"
    );
    let sd = corus_sip::sdp::SessionDescription::parse(&text).unwrap();
    let theirs = corus_media::sdes::offered(&sd.media[0]).expect("the IMS-AGW's key");
    assert_eq!(theirs.tag, 1);
    assert_ne!(theirs.key, alice_key);
    let answered = rtp_addr(&ok.body);
    let mut alice_dialog = Dialog::as_uac(call.request(), &ok).unwrap();
    send_ack(&alice, &mut alice_dialog, None).await;
    ack_of(&mut bob).await;

    let (mut tx, mut rx) = (Context::new(&alice_key), Context::new(&theirs.key));
    let mut b = [0u8; 2048];
    alice_media
        .send_to(&tx.protect_rtp(&packet(1)).unwrap(), answered)
        .await
        .unwrap();
    let (n, _) = timeout(WAIT, bob_media.recv_from(&mut b)).await.unwrap().unwrap();
    assert_eq!(&b[..n], &packet(1)[..], "Bob hears plain RTP");
    bob_media.send_to(&packet(2), offered).await.unwrap();
    let (n, _) = timeout(WAIT, alice_media.recv_from(&mut b)).await.unwrap().unwrap();
    assert_eq!(rx.unprotect_rtp(&b[..n]).unwrap(), packet(2), "Alice hears SRTP");

    hang_up(&mut alice, &bob, &mut bob_dialog).await;
}

#[tokio::test]
async fn a_refused_call_and_the_nat_policy() {
    let (net, alice, mut bob) = two_ues(Anchor::Always).await;
    let agw = net.nf.agw.clone().unwrap();
    let mut call = alice
        .endpoint
        .send_request(invite(&alice, &bob.subscriber.tel(), net.pcscf), Peer::udp(net.pcscf));
    let ringing = next_request(&mut bob.inbound).await;
    assert_eq!(agw.count(), 2);
    let busy = answer(ringing.request(), 486, "callee-1", &bob, None);
    ringing.respond(busy);
    assert_eq!(final_of(&mut call).await.status, 486);
    eventually("the relays released", || agw.count() == 0).await;

    // Behind no NAT, `nat` anchors nothing: the SDP goes through as sent.
    let (net, alice, mut bob) = two_ues(Anchor::Needed).await;
    let _call = alice
        .endpoint
        .send_request(invite(&alice, &bob.subscriber.tel(), net.pcscf), Peer::udp(net.pcscf));
    let ringing = next_request(&mut bob.inbound).await;
    assert_eq!(rtp_addr(&ringing.request().body).port(), 4000);
    assert_eq!(net.nf.agw.as_ref().unwrap().count(), 0);
}
