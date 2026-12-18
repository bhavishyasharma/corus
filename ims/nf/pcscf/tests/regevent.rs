//! The reg event package: the P-CSCF and the UE subscribe at the
//! S-CSCF, and hear when the registration ends.

mod common;

use common::*;
use corus_ims_test::{Subscriber, Ue};
use corus_sbi::client::SbiClient;
use corus_sip::{Peer, Request, Transport};
use serde_json::{Value, json};

/// The UE's own SUBSCRIBE to its registration state.
fn subscribe(ue: &Ue) -> Request {
    let impu = ue.subscriber.impu();
    parse(format!(
        "SUBSCRIBE {impu} SIP/2.0\r\nMax-Forwards: 70\r\n\
         From: <{impu}>;tag=ue1\r\nTo: <{impu}>\r\nCall-ID: reg-{imsi}\r\nCSeq: 1 SUBSCRIBE\r\n\
         Contact: {contact}\r\nEvent: reg\r\nExpires: 600000\r\n\
         Accept: application/reginfo+xml\r\nContent-Length: 0\r\n\r\n",
        imsi = ue.subscriber.imsi,
        contact = ue.contact(),
    ))
}

/// The next NOTIFY the UE receives, answered: its body.
async fn notified(ue: &mut Ue) -> (String, String) {
    let server = next_request(&mut ue.inbound).await;
    let notify = server.request().clone();
    assert_eq!(notify.method, corus_sip::Method::Notify);
    assert_eq!(notify.headers.get("Event"), Some("reg"));
    server.respond(notify.response(200, "OK"));
    let state = notify.headers.get("Subscription-State").unwrap_or_default().to_owned();
    (state, String::from_utf8_lossy(&notify.body).into_owned())
}

async fn registered_and_subscribed(net: &Net, ue: &mut Ue) {
    assert_eq!(ue.register(600_000).await.status, 200);
    let flow = ue.endpoint.local_addr(Transport::Udp).unwrap();
    let nf = net.nf.clone();
    eventually("the P-CSCF subscribed", || {
        nf.subscriptions.len() == 1 && nf.registry.by_flow(flow).is_some_and(|r| r.subscription.is_some())
    })
    .await;

    let ok = final_response(&ue.endpoint, subscribe(ue), Peer::udp(net.pcscf)).await;
    assert_eq!(ok.status, 200);
    assert!(ok.headers.get("Expires").is_some());
    let (state, body) = notified(ue).await;
    assert!(state.starts_with("active"), "{state}");
    for impu in [ue.subscriber.impu(), ue.subscriber.tel()] {
        assert!(body.contains(&format!("aor=\"{impu}\"")), "{impu} in {body}");
    }
    assert!(body.contains("state=\"active\" event=\"registered\""), "{body}");
}

#[tokio::test]
async fn the_network_ends_the_registration() {
    let s = Subscriber::numbered(41);
    let net = start(std::slice::from_ref(&s)).await;
    let mut ue = Ue::new(s.clone(), net.pcscf).await;
    registered_and_subscribed(&net, &mut ue).await;

    // The HSS deregisters the user.
    let url = format!("{}{}", net.scscf_sbi, corus_scscf::DEREG_CALLBACK);
    let body = json!({ "deregReason": { "reasonCode": "PERMANENT_TERMINATION" }, "impi": s.impi() });
    let status = SbiClient::new()
        .unwrap()
        .post::<_, Value>(&url, &body)
        .await
        .unwrap()
        .status;
    assert_eq!(status, 204);

    let (state, body) = notified(&mut ue).await;
    assert!(state.starts_with("terminated"), "{state}");
    assert!(body.contains("event=\"deactivated\""), "{body}");
    let flow = ue.endpoint.local_addr(Transport::Udp).unwrap();
    let nf = net.nf.clone();
    eventually("the P-CSCF dropped the UE", || {
        nf.registry.by_flow(flow).is_none() && nf.subscriptions.is_empty()
    })
    .await;
}

#[tokio::test]
async fn the_ue_deregisters() {
    let s = Subscriber::numbered(42);
    let net = start(std::slice::from_ref(&s)).await;
    let mut ue = Ue::new(s.clone(), net.pcscf).await;
    registered_and_subscribed(&net, &mut ue).await;

    assert_eq!(ue.register(0).await.status, 200);
    let (state, body) = notified(&mut ue).await;
    assert!(state.starts_with("terminated"), "{state}");
    assert!(body.contains("event=\"unregistered\""), "{body}");
    let nf = net.nf.clone();
    eventually("the P-CSCF's subscription ended", || nf.subscriptions.is_empty()).await;

    // Registering again subscribes again.
    assert_eq!(ue.register(600_000).await.status, 200);
    let nf = net.nf.clone();
    eventually("subscribed again", || nf.subscriptions.len() == 1).await;
}
