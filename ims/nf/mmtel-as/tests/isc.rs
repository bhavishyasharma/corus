//! The MMTel AS behind an S-CSCF: third-party registration and the
//! users' settings from the HSS, and a call through the AS on both sides.

mod common;

use common::{pcscf, start};
use corus_ims_test::Subscriber;
use std::time::{Duration, Instant};
use tokio::time::timeout;

const WAIT: Duration = common::WAIT;

#[tokio::test]
async fn settings_follow_the_registration() {
    let s = Subscriber::numbered(1);
    let net = start(std::slice::from_ref(&s), |_| {}).await;
    net.store(&s, 0, "<simservs/>").await;
    let (pcscf, _) = pcscf(486).await;
    let mut ue = net.registered(&s, pcscf).await;

    net.holds(&s.impu(), Some(0)).await;
    // The tel IMPU of the registration set is the same user.
    assert_eq!(
        net.mmtel.users.get(&s.tel()).map(|u| u.impu),
        Some(s.impu()),
        "from the P-Associated-URI of the response"
    );
    assert_eq!(net.mmtel.settings(&s.tel()).await.unwrap().document, "<simservs/>");

    // A change in the HSS reaches the AS.
    net.store(&s, 1, "<simservs><v1/></simservs>").await;
    net.holds(&s.impu(), Some(1)).await;

    assert_eq!(ue.register(0).await.status, 200);
    let deadline = Instant::now() + WAIT;
    while net.mmtel.users.get(&s.impu()).is_some() {
        assert!(Instant::now() < deadline, "still registered at the AS");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Unregistered: read from the HSS when needed.
    assert_eq!(net.mmtel.settings(&s.impu()).await.unwrap().sequence, 1);
}

#[tokio::test]
async fn a_call_passes_through_the_as() {
    let (a, b) = (Subscriber::numbered(1), Subscriber::numbered(2));
    let net = start(&[a.clone(), b.clone()], |_| {}).await;
    let (pcscf_a, _) = pcscf(486).await;
    let (pcscf_b, mut at_b) = pcscf(486).await;
    let _ue_a = net.registered(&a, pcscf_a).await;
    let _ue_b = net.registered(&b, pcscf_b).await;

    let status = net.call(&a, &b.impu(), "").await.status;
    assert_eq!(status, 486, "the callee's answer, through the AS");

    let at_callee = timeout(WAIT, at_b.recv()).await.unwrap().unwrap();
    let through_as = at_callee
        .headers
        .get_all("Via")
        .filter(|v| v.contains(&net.as_addr.to_string()))
        .count();
    assert_eq!(through_as, 2, "through the AS for the caller and for the callee");
    let as_routes = at_callee
        .headers
        .get_all("Record-Route")
        .filter(|r| r.contains(&net.as_addr.to_string()))
        .count();
    assert_eq!(as_routes, 2, "the AS stays on the path");
}
