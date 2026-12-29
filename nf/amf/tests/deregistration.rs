//! Network-initiated deregistration on the UDM's deregistration
//! notification (TS 23.502 §4.2.2.3.3, TS 24.501 §5.5.2.3).

mod common;

use std::time::Duration;

use common::*;
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::security::header_type;
use corus_nas::types::{Guti, MobileIdentity, Ngksi, STmsi};

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..200 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

fn guti_of(accept: &GmmMessage) -> Guti {
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!("no 5G-GUTI")
    };
    guti
}

/// The DEREGISTRATION REQUEST to the UE: its de-registration type.
async fn deregistration_request(gnb: &mut Gnb, ue: &mut Ue) -> u8 {
    let downlink = gnb.downlink().await;
    match ue.read(&downlink.nas).body {
        GmmBody::DeregistrationRequestUeTerminated { deregistration_type } => deregistration_type,
        other => panic!("expected DEREGISTRATION REQUEST, got {other:?}"),
    }
}

/// The UE is gone: a SERVICE REQUEST with its 5G-GUTI is refused (#9).
async fn unknown(gnb: &mut Gnb, ue: &mut Ue, guti: &Guti, ran_id: u32) {
    let request = GmmMessage::new(GmmBody::ServiceRequest {
        ngksi: Ngksi { mapped: false, ksi: 0 },
        service_type: 0,
        s_tmsi: MobileIdentity::STmsi(STmsi {
            amf_set_id: guti.amf_set_id,
            amf_pointer: guti.amf_pointer,
            tmsi: guti.tmsi,
        }),
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED, &request);
    gnb.initial_ue_message(ran_id, nas).await;
    let reject = gnb.downlink().await;
    assert_eq!(
        GmmMessage::decode(&reject.nas).unwrap().body,
        GmmBody::ServiceReject { cause: 9 }
    );
}

/// Subscription withdrawn: the connected UE is told to deregister, without
/// re-registration, and released once it accepts.
#[tokio::test]
async fn a_withdrawn_subscription_deregisters_the_ue() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let guti = guti_of(&accept);

    assert_eq!(
        dereg_notify(&core.amf, "SUBSCRIPTION_WITHDRAWN", "3GPP_ACCESS").await,
        http::StatusCode::NO_CONTENT
    );
    assert_eq!(deregistration_request(&mut gnb, &mut ue).await, 0x01);
    send_protected(&gnb, &mut ue, amf_id, RAN_ID, GmmBody::DeregistrationAcceptUeTerminated).await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    until("the UE context removed", || core.amf.ue_count() == 0).await;
    unknown(&mut gnb, &mut ue, &guti, RAN_ID + 1).await;
}

/// Re-registration required: the request says so, and comes again on each
/// expiry of T3522 until the UE answers.
#[tokio::test]
async fn reregistration_required_is_sent_again_on_t3522() {
    let core = Core::start_with_amf_tweak(Box::new(|c| c.timers.t3522 = 1)).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;

    dereg_notify(&core.amf, "REREGISTRATION_REQUIRED", "3GPP_ACCESS").await;
    assert_eq!(deregistration_request(&mut gnb, &mut ue).await, 0x05);
    // No answer: T3522 (1 s here) expires.
    assert_eq!(deregistration_request(&mut gnb, &mut ue).await, 0x05);
    send_protected(&gnb, &mut ue, amf_id, RAN_ID, GmmBody::DeregistrationAcceptUeTerminated).await;
    gnb.expect_release().await;
}

/// The UE deregisters itself while the network does: it is answered, and
/// released.
#[tokio::test]
async fn a_deregistration_from_the_ue_meanwhile_ends_it() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let guti = guti_of(&accept);

    dereg_notify(&core.amf, "SUBSCRIPTION_WITHDRAWN", "3GPP_ACCESS").await;
    deregistration_request(&mut gnb, &mut ue).await;
    let request = GmmBody::DeregistrationRequestUeOriginating {
        deregistration_type: 0x01,
        ngksi: Ngksi { mapped: false, ksi: 0 },
        mobile_identity: MobileIdentity::Guti(guti),
    };
    send_protected(&gnb, &mut ue, amf_id, RAN_ID, request).await;
    let downlink = gnb.downlink().await;
    assert_eq!(ue.read(&downlink.nas).body, GmmBody::DeregistrationAcceptUeOriginating);
    gnb.expect_release().await;
}

/// A UE in CM-IDLE is deregistered implicitly: not paged; it learns of it
/// when it comes back.
#[tokio::test]
async fn a_ue_in_cm_idle_is_deregistered_implicitly() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let guti = guti_of(&accept);
    gnb.ue_context_release_request(amf_id, RAN_ID).await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    until("the UE in CM-IDLE", || core.amf.ue_count() == 0).await;

    dereg_notify(&core.amf, "REREGISTRATION_REQUIRED", "3GPP_ACCESS").await;
    assert!(
        tokio::time::timeout(Duration::from_millis(300), gnb.from_amf.recv())
            .await
            .is_err(),
        "not paged"
    );
    unknown(&mut gnb, &mut ue, &guti, RAN_ID + 1).await;
}

/// Another AMF took the UE over: its context here is released without NAS
/// signalling.
#[tokio::test]
async fn a_ue_another_amf_serves_is_released_locally() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let guti = guti_of(&accept);

    registered_with_another_amf(&core, &uuid::Uuid::new_v4().to_string(), "010080").await;
    dereg_notify(&core.amf, "UE_REGISTRATION_AREA_CHANGE", "3GPP_ACCESS").await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    until("the UE context removed", || core.amf.ue_count() == 0).await;
    unknown(&mut gnb, &mut ue, &guti, RAN_ID + 1).await;
}

/// A notification that another AMF serves the UE, while the UDM has this
/// one registered (it was meant for another AMF of the set, or the UE came
/// back since): the UE is kept.
#[tokio::test]
async fn a_ue_registered_with_this_amf_is_kept() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    register(&mut gnb, &mut ue).await;
    for reason in ["UE_REGISTRATION_AREA_CHANGE", "UE_INITIAL_REGISTRATION"] {
        assert_eq!(
            dereg_notify(&core.amf, reason, "3GPP_ACCESS").await,
            http::StatusCode::NO_CONTENT
        );
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(300), gnb.from_amf.recv())
            .await
            .is_err(),
        "nothing sent"
    );
    assert_eq!(core.amf.registered_count(), 1);
}

/// Notifications that are not for this AMF's 3GPP registration change
/// nothing; one for an unknown UE is acknowledged.
#[tokio::test]
async fn other_notifications_change_nothing() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    assert_eq!(
        dereg_notify(&core.amf, "SUBSCRIPTION_WITHDRAWN", "3GPP_ACCESS").await,
        http::StatusCode::NO_CONTENT,
        "no such UE"
    );
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;

    for (reason, access) in [
        ("SUBSCRIPTION_WITHDRAWN", "NON_3GPP_ACCESS"),
        ("SMF_CONTEXT_TRANSFERRED", "3GPP_ACCESS"),
    ] {
        assert_eq!(
            dereg_notify(&core.amf, reason, access).await,
            http::StatusCode::NO_CONTENT
        );
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(300), gnb.from_amf.recv())
            .await
            .is_err(),
        "nothing sent"
    );
    // Still registered: it deregisters itself as usual.
    send_protected(
        &gnb,
        &mut ue,
        amf_id,
        RAN_ID,
        GmmBody::DeregistrationRequestUeOriginating {
            deregistration_type: 0x01,
            ngksi: Ngksi { mapped: false, ksi: 0 },
            mobile_identity: MobileIdentity::Guti(guti_of(&accept)),
        },
    )
    .await;
    let downlink = gnb.downlink().await;
    assert_eq!(ue.read(&downlink.nas).body, GmmBody::DeregistrationAcceptUeOriginating);
}
