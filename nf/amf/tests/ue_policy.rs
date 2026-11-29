//! UE policy, in process (UERANSIM does not take URSP): at registration
//! the AMF opens a UE policy association at the PCF; the PCF sends the UE
//! its URSP rules through the AMF in a MANAGE UE POLICY COMMAND (TS 24.501
//! Annex D, in DL NAS TRANSPORT), the UE answers MANAGE UE POLICY COMPLETE
//! (in UL NAS TRANSPORT), which the AMF passes back to the PCF. When the
//! UE's subscriber categories change, the PCF sends the new rules.

mod common;

use std::time::Duration;

use common::*;
use corus_crypto::nas::Direction;
use corus_nas::gmm::{GmmBody, GmmMessage, iei, payload_container_type};
use corus_nas::security::header_type;
use corus_nas::types::{MobileIdentity, Ngksi, SNssai, STmsi};
use corus_nas::ue_policy::{Message, PART_URSP, Route, Traffic, decode_ursp};

const PCF: &str = r#"
[[ursp-rules]]
precedence = 1
subscriber-category = "gold"
dnn = "ims"
[[ursp-rules.routes]]
precedence = 1
sst = 1
sd = "000001"
dnn = "ims"
ssc-mode = 1
[[ursp-rules]]
precedence = 255
[[ursp-rules.routes]]
precedence = 1
dnn = "internet"
pdu-session-type = "IPV4"
"#;

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..300 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

/// The next UE policy command for the UE: its PTI and URSP rules.
async fn command(gnb: &mut Gnb, ue: &mut Ue) -> (u8, Vec<corus_nas::ue_policy::UrspRule>) {
    let dl = gnb.downlink().await;
    let GmmBody::DlNasTransport {
        payload_container_type: kind,
        payload_container,
    } = ue.read(&dl.nas).body
    else {
        panic!("expected DL NAS TRANSPORT")
    };
    assert_eq!(kind, payload_container_type::UE_POLICY);
    let Message::Command { pti, sublists } = Message::decode(&payload_container).unwrap() else {
        panic!("expected MANAGE UE POLICY COMMAND")
    };
    assert_eq!(sublists.len(), 1);
    let (plmn, instructions) = &sublists[0];
    assert_eq!((plmn.mcc.as_str(), plmn.mnc.as_str()), ("001", "01"));
    assert_eq!(instructions.len(), 1);
    assert_eq!(instructions[0].upsc, 1);
    let rules = match instructions[0].parts.as_slice() {
        [] => Vec::new(),
        [(kind, contents)] => {
            assert_eq!(*kind, PART_URSP);
            decode_ursp(contents).unwrap()
        }
        other => panic!("unexpected parts {other:?}"),
    };
    (pti, rules)
}

/// MANAGE UE POLICY COMPLETE, in UL NAS TRANSPORT.
async fn complete(gnb: &Gnb, ue: &mut Ue, amf_id: u64, pti: u8) {
    complete_on(gnb, ue, amf_id, RAN_ID, pti).await;
}

async fn complete_on(gnb: &Gnb, ue: &mut Ue, amf_id: u64, ran_id: u32, pti: u8) {
    let ul = GmmMessage::new(GmmBody::UlNasTransport {
        payload_container_type: payload_container_type::UE_POLICY,
        payload_container: Message::Complete { pti }.encode().unwrap(),
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ul);
    gnb.uplink_nas(amf_id, ran_id, nas).await;
}

/// A SERVICE REQUEST answering paging (mobile terminated services), its
/// full message ciphered in the NAS message container.
fn service_request(ue: &mut Ue, s_tmsi: STmsi) -> Vec<u8> {
    let body = GmmBody::ServiceRequest {
        ngksi: Ngksi { mapped: false, ksi: 0 },
        service_type: 2,
        s_tmsi: MobileIdentity::STmsi(s_tmsi),
    };
    let mut container = GmmMessage::new(body.clone()).encode().unwrap();
    let keys = ue.keys.as_ref().unwrap();
    keys.ciphering
        .apply(&keys.k_nas_enc, ue.ul_count, 1, Direction::Uplink, &mut container)
        .unwrap();
    let mut outer = GmmMessage::new(body);
    outer.ies.set(iei::NAS_MESSAGE_CONTAINER, container).unwrap();
    ue.protect(header_type::INTEGRITY_PROTECTED, &outer)
}

#[tokio::test]
async fn ursp_rules_are_delivered_and_follow_the_subscriber_category() {
    let core = Core::start_with_pcf(PCF).await;
    let pcf = core.pcf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    assert_eq!(pcf.ue_policies.count(), 1);

    // As "gold": the IMS rule and the catch-all one.
    let (pti, rules) = command(&mut gnb, &mut ue).await;
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0].traffic, [Traffic::Dnn("ims".into())]);
    assert_eq!(
        rules[0].routes[0].components,
        [
            Route::Snssai(SNssai::new(1, Some([0, 0, 1]))),
            Route::Dnn("ims".into()),
            Route::SscMode(1),
        ]
    );
    assert_eq!(rules[1].traffic, [Traffic::MatchAll]);
    assert_eq!(
        pcf.ue_policies.delivered(SUPI),
        Some(vec![]),
        "not until the UE answers"
    );
    complete(&gnb, &mut ue, amf_id, pti).await;
    until("the UE policy delivered", || {
        pcf.ue_policies.delivered(SUPI).is_some_and(|d| d.len() == 2)
    })
    .await;

    // No longer gold: only the catch-all rule.
    let profile = default_profile();
    corus_udr::provision::set_policy(&core.store, SUPI, &profile.slices, &profile.dnns, &["silver".into()])
        .await
        .unwrap();
    let (pti2, rules) = command(&mut gnb, &mut ue).await;
    assert_ne!(pti2, pti);
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].traffic, [Traffic::MatchAll]);
    complete(&gnb, &mut ue, amf_id, pti2).await;
    until("the new UE policy delivered", || {
        pcf.ue_policies.delivered(SUPI).is_some_and(|d| d.len() == 1)
    })
    .await;

    // Deregistration ends the association.
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!()
    };
    let dereg = GmmMessage::new(GmmBody::DeregistrationRequestUeOriginating {
        deregistration_type: 0x09,
        ngksi: Ngksi { mapped: false, ksi: 0 },
        mobile_identity: MobileIdentity::Guti(guti),
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &dereg);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    until("the UE policy association deleted", || pcf.ue_policies.count() == 0).await;
}

/// UE policy for a UE in CM-IDLE waits until the UE is back: the AMF
/// pages it, and sends the command once the Service Request is done.
#[tokio::test]
async fn ue_policy_for_an_idle_ue_waits_for_it() {
    let core = Core::start_with_pcf(PCF).await;
    let pcf = core.pcf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let (pti, _) = command(&mut gnb, &mut ue).await;
    complete(&gnb, &mut ue, amf_id, pti).await;
    until("the UE policy delivered", || {
        pcf.ue_policies.delivered(SUPI).is_some_and(|d| d.len() == 2)
    })
    .await;

    // AN release: the UE goes to CM-IDLE.
    gnb.ue_context_release_request(amf_id, RAN_ID).await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;

    let profile = default_profile();
    corus_udr::provision::set_policy(&core.store, SUPI, &profile.slices, &profile.dnns, &["silver".into()])
        .await
        .unwrap();
    // The AMF pages the UE.
    match gnb.recv().await {
        corus_ngap::NGAP_PDU::InitiatingMessage(corus_ngap::InitiatingMessage {
            value: corus_ngap::InitiatingMessageValue::Id_Paging(_),
            ..
        }) => {}
        other => panic!("expected PAGING, got {other:?}"),
    }
    assert_eq!(
        pcf.ue_policies.delivered(SUPI).map(|d| d.len()),
        Some(2),
        "still the old rules"
    );

    // The UE answers the page; once it is connected, it gets the command.
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!()
    };
    let s_tmsi = STmsi {
        amf_set_id: guti.amf_set_id,
        amf_pointer: guti.amf_pointer,
        tmsi: guti.tmsi,
    };
    let nas = service_request(&mut ue, s_tmsi);
    gnb.initial_ue_message(RAN_ID + 1, nas).await;
    let setup = gnb.downlink().await;
    assert!(setup.kgnb.is_some(), "an initial context setup");
    assert_eq!(ue.read(&setup.nas).body, GmmBody::ServiceAccept);
    gnb.initial_context_setup_response(setup.amf_ue_ngap_id, RAN_ID + 1)
        .await;
    let (pti, rules) = command(&mut gnb, &mut ue).await;
    assert_eq!(rules.len(), 1);
    complete_on(&gnb, &mut ue, setup.amf_ue_ngap_id, RAN_ID + 1, pti).await;
    until("the new UE policy delivered", || {
        pcf.ue_policies.delivered(SUPI).is_some_and(|d| d.len() == 1)
    })
    .await;
}
