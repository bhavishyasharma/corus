//! Calls between two UEs registered through the IMS: INVITE, ACK and BYE,
//! and a cancelled call, along P-CSCF, S-CSCF, I-CSCF, S-CSCF, P-CSCF.

mod common;

use common::*;
use corus_ims_test::{Subscriber, Ue};
use corus_sip::ims::{P_ASSERTED_IDENTITY, P_CALLED_PARTY_ID};
use corus_sip::{ClientEvent, ClientHandle, Dialog, Inbound, Message, Method, Peer, Request, Response, Transport};
use tokio::time::timeout;

/// Two registered UEs.
async fn two_ues() -> (Net, Ue, Ue) {
    let a = Subscriber::numbered(31);
    let b = Subscriber::numbered(32);
    let net = start(&[a.clone(), b.clone()]).await;
    let mut alice = Ue::new(a, net.pcscf).await;
    let mut bob = Ue::new(b, net.pcscf).await;
    assert_eq!(alice.register(600_000).await.status, 200);
    assert_eq!(bob.register(600_000).await.status, 200);
    (net, alice, bob)
}

fn invite(from: &Ue, to: &str, pcscf: std::net::SocketAddr) -> Request {
    parse(format!(
        "INVITE {to} SIP/2.0\r\nMax-Forwards: 70\r\nRoute: <sip:{pcscf};lr>\r\n\
         From: <{}>;tag=caller-{}\r\nTo: <{to}>\r\nCall-ID: call-{}\r\nCSeq: 1 INVITE\r\n\
         Contact: {}\r\nContent-Type: application/sdp\r\nContent-Length: 0\r\n\r\n",
        from.subscriber.impu(),
        corus_cscf::new_tag(),
        corus_cscf::new_tag(),
        from.contact(),
    ))
}

async fn next_response(h: &mut ClientHandle) -> Response {
    match timeout(WAIT, h.next()).await.unwrap() {
        Some(ClientEvent::Response(r)) => r,
        other => panic!("expected a response, got {other:?}"),
    }
}

/// A response from the callee: its To tag, its Contact, and the
/// Record-Route of the request (RFC 3261 §12.1.1).
fn answer(request: &Request, status: u16, reason: &str, tag: &str, ue: &Ue) -> Response {
    let mut r = request.response(status, reason);
    let mut to = request.to().unwrap();
    to.params.set("tag", Some(tag));
    r.headers.set("To", to.to_string());
    if status > 100 && status < 300 {
        r.headers.push("Contact", ue.contact());
        for v in request.headers.get_all("Record-Route") {
            r.headers.push("Record-Route", v);
        }
    }
    r
}

/// Sends a request inside a dialog, with a Via, outside any transaction
/// (an ACK).
async fn send_ack(ue: &Ue, dialog: &mut Dialog) {
    let mut ack = dialog.request(Method::Ack);
    ack.headers.push_front("Via", ue.endpoint.via(Transport::Udp));
    let peer = peer_of(dialog.next_hop());
    ue.endpoint.send(&Message::Request(ack), &peer).await.unwrap();
}

#[tokio::test]
async fn a_call() {
    let (net, alice, mut bob) = two_ues().await;
    let mut call = alice
        .endpoint
        .send_request(invite(&alice, &bob.subscriber.tel(), net.pcscf), Peer::udp(net.pcscf));

    // Bob's phone rings: the INVITE went through every CSCF.
    let ringing = next_request(&mut bob.inbound).await;
    let got = ringing.request().clone();
    assert_eq!(got.method, Method::Invite);
    assert_eq!(
        got.headers.get(P_ASSERTED_IDENTITY),
        Some(format!("<{}>", alice.subscriber.impu()).as_str()),
        "the caller's identity, asserted by her P-CSCF"
    );
    assert_eq!(
        got.headers.get(P_CALLED_PARTY_ID),
        Some(format!("<{}>", bob.subscriber.tel()).as_str())
    );
    let rr = got.name_addrs("Record-Route").unwrap();
    assert_eq!(rr.len(), 4, "both P-CSCFs and both S-CSCFs stay in the dialog");
    assert_eq!(got.uri.to_string(), bob.contact().trim_matches(['<', '>']));

    ringing.respond(answer(&got, 180, "Ringing", "callee-1", &bob));
    loop {
        let r = next_response(&mut call).await;
        if r.status == 180 {
            break;
        }
        assert_eq!(r.status, 100);
    }
    let ok = answer(&got, 200, "OK", "callee-1", &bob);
    let bob_dialog = Dialog::as_uas(&got, &ok).unwrap();
    ringing.respond(ok);
    let ok = loop {
        let r = next_response(&mut call).await;
        if r.status >= 200 {
            break r;
        }
    };
    assert_eq!(ok.status, 200);
    assert_eq!(ok.name_addrs("Record-Route").unwrap().len(), 4);

    // Alice acknowledges along the route set; the ACK reaches Bob.
    let mut alice_dialog = Dialog::as_uac(call.request(), &ok).unwrap();
    send_ack(&alice, &mut alice_dialog).await;
    match timeout(WAIT, bob.inbound.recv()).await.unwrap().unwrap() {
        Inbound::Ack(ack, _) => assert_eq!(ack.call_id().unwrap(), got.call_id().unwrap()),
        other => panic!("expected the ACK, got {other:?}"),
    }

    // Bob hangs up.
    let mut bob_dialog = bob_dialog;
    let bye = bob_dialog.request(Method::Bye);
    let peer = peer_of(bob_dialog.next_hop());
    let mut alice_in = alice.inbound;
    let hangup = tokio::spawn({
        let endpoint = bob.endpoint.clone();
        async move { final_response(&endpoint, bye, peer).await }
    });
    let bye = next_request(&mut alice_in).await;
    assert_eq!(bye.request().method, Method::Bye);
    bye.respond(corus_cscf::reply(bye.request(), 200, "OK"));
    assert_eq!(hangup.await.unwrap().status, 200);
}

#[tokio::test]
async fn a_cancelled_call() {
    let (net, alice, mut bob) = two_ues().await;
    let mut call = alice
        .endpoint
        .send_request(invite(&alice, &bob.subscriber.impu(), net.pcscf), Peer::udp(net.pcscf));
    let ringing = next_request(&mut bob.inbound).await;
    let got = ringing.request().clone();
    ringing.respond(answer(&got, 180, "Ringing", "callee-2", &bob));
    loop {
        if next_response(&mut call).await.status == 180 {
            break;
        }
    }

    // Alice gives up; the CANCEL is answered hop by hop and reaches Bob.
    let mut cancel = alice.endpoint.cancel(&call);
    assert_eq!(next_response(&mut cancel).await.status, 200);
    let bob_cancel = next_request(&mut bob.inbound).await;
    assert_eq!(bob_cancel.request().method, Method::Cancel);
    bob_cancel.respond(corus_cscf::reply(bob_cancel.request(), 200, "OK"));
    ringing.respond(answer(&got, 487, "Request Terminated", "callee-2", &bob));
    let last = loop {
        let r = next_response(&mut call).await;
        if r.status >= 200 {
            break r;
        }
    };
    assert_eq!(last.status, 487);
}

#[tokio::test]
async fn calls_to_unregistered_and_from_unregistered() {
    let a = Subscriber::numbered(33);
    let b = Subscriber::numbered(34);
    let net = start(&[a.clone(), b.clone()]).await;
    let mut alice = Ue::new(a, net.pcscf).await;
    assert_eq!(alice.register(600_000).await.status, 200);

    let to_bob = invite(&alice, &b.tel(), net.pcscf);
    let r = final_response(&alice.endpoint, to_bob, Peer::udp(net.pcscf)).await;
    assert_eq!(r.status, 480, "bob is not registered");
    let to_nobody = invite(&alice, "tel:+19999999999", net.pcscf);
    let r = final_response(&alice.endpoint, to_nobody, Peer::udp(net.pcscf)).await;
    assert_eq!(r.status, 404, "no such user");
}

#[tokio::test]
async fn a_call_to_a_ue_the_p_cscf_has_lost() {
    let (net, alice, mut bob) = two_ues().await;
    // As after a restart of the P-CSCF: bob's binding is gone.
    let flow = bob.endpoint.local_addr(Transport::Udp).unwrap();
    assert!(net.nf.registry.remove(flow).is_some());

    // The P-CSCF answers 404 (TS 24.229 §5.2.6.4.1); the S-CSCF makes it
    // 480 and tries P-CSCF restoration, which no SMF takes here.
    let to_bob = invite(&alice, &bob.subscriber.impu(), net.pcscf);
    let r = final_response(&alice.endpoint, to_bob, Peer::udp(net.pcscf)).await;
    assert_eq!(r.status, 480);
    let heard = timeout(std::time::Duration::from_millis(200), bob.inbound.recv()).await;
    assert!(heard.is_err(), "bob hears nothing: {heard:?}");
}

/// The lab's UE (`corus-test-ims-ue`): one calls, the other answers, and
/// each step is reported, until the caller hangs up.
#[tokio::test]
async fn the_lab_ues_call() {
    use corus_ims_test::calls;
    use std::sync::{Arc, Mutex};

    let (net, mut alice, mut bob) = two_ues().await;
    let wait = std::time::Duration::from_secs(5);
    let heard = Arc::new(Mutex::new(Vec::<String>::new()));
    let log = |who: &'static str| {
        let heard = heard.clone();
        move |line: &str| heard.lock().unwrap().push(format!("{who}: {line}"))
    };
    let (bob_say, alice_say) = (log("bob"), log("alice"));
    let to = bob.subscriber.tel();
    let answering = tokio::spawn(async move {
        let r = calls::answer(&mut bob, wait, &bob_say).await;
        (r, bob)
    });
    let pcscf = net.pcscf;
    calls::call(&mut alice, &to, std::time::Duration::ZERO, pcscf, wait, &alice_say)
        .await
        .unwrap();
    let (answered, _bob) = answering.await.unwrap();
    answered.unwrap();

    let heard = heard.lock().unwrap().clone();
    for step in [
        "bob: answered",
        "alice: 180 Ringing",
        "alice: call answered",
        "alice: call established",
        "bob: call established",
        "alice: call ended",
        "bob: call ended by the caller",
    ] {
        assert!(heard.iter().any(|h| h == step), "{step} in {heard:#?}");
    }
    assert_eq!(alice.register(0).await.status, 200, "and deregisters");
}
