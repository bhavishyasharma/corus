//! Mobility restrictions (TS 23.501 §5.3.4.1): the Service Area List to
//! the UE (TS 24.501 §5.3.5), the Mobility Restriction List to the gNB
//! (TS 38.413 §9.3.1.85), and their enforcement.

mod common;

use std::time::Duration;

use common::*;
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::gsm::{self, GsmBody, GsmMessage};
use corus_nas::security::header_type;
use corus_nas::types::{Guti, MobileIdentity, Ngksi, SNssai, STmsi};
use corus_ngap::*;
use corus_udr::provision::{self, Profile};

/// The test PLMN 001/01, encoded.
const PLMN: [u8; 3] = [0x00, 0xf1, 0x10];

fn tacs(list: &[TAC]) -> Vec<u32> {
    list.iter()
        .map(|t| u32::from_be_bytes([0, t.0[0], t.0[1], t.0[2]]))
        .collect()
}

fn guti_of(accept: &GmmMessage) -> Guti {
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!("no 5G-GUTI")
    };
    guti
}

async fn to_idle(core: &Core, gnb: &mut Gnb, amf_id: u64) {
    gnb.ue_context_release_request(amf_id, RAN_ID).await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    for _ in 0..200 {
        if core.amf.ue_count() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the UE did not go to CM-IDLE");
}

/// A SERVICE REQUEST of `service_type` from the UE in CM-IDLE: the
/// answer.
async fn service_request(gnb: &mut Gnb, ue: &mut Ue, guti: &Guti, ran_id: u32, service_type: u8) -> Downlink {
    let request = GmmMessage::new(GmmBody::ServiceRequest {
        ngksi: Ngksi { mapped: false, ksi: 0 },
        service_type,
        s_tmsi: MobileIdentity::STmsi(STmsi {
            amf_set_id: guti.amf_set_id,
            amf_pointer: guti.amf_pointer,
            tmsi: guti.tmsi,
        }),
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED, &request);
    gnb.initial_ue_message(ran_id, nas).await;
    gnb.downlink().await
}

/// The UE learns its service area in REGISTRATION ACCEPT, and the gNB the
/// UE's restrictions in INITIAL CONTEXT SETUP REQUEST.
#[tokio::test]
async fn the_ue_and_the_gnb_learn_the_restrictions() {
    let core = Core::start_with_profile(Profile {
        allowed_tacs: vec!["000001".into(), "000002".into()],
        forbidden_tacs: vec!["000009".into()],
        restricted_rats: vec!["EUTRA".into()],
        ..default_profile()
    })
    .await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (_, accept) = register(&mut gnb, &mut ue).await;

    let mut expected = vec![0x01];
    expected.extend_from_slice(&PLMN);
    expected.extend_from_slice(&[0, 0, 1, 0, 0, 2]);
    assert_eq!(accept.ies.get(iei::SERVICE_AREA_LIST), Some(&expected[..]));

    let list = gnb.last_restrictions.clone().expect("Mobility Restriction List");
    assert_eq!(list.serving_plmn.0, PLMN);
    let rats = &list.rat_restrictions.expect("RAT restrictions").0[0];
    assert!(rats.rat_restriction_information.0[0], "E-UTRA restricted");
    assert!(!rats.rat_restriction_information.0[1], "NR not restricted");
    let forbidden = &list.forbidden_area_information.expect("forbidden areas").0[0];
    assert_eq!(tacs(&forbidden.forbidden_ta_cs.0), vec![9]);
    let area = &list.service_area_information.expect("service area").0[0];
    assert_eq!(tacs(&area.allowed_ta_cs.as_ref().unwrap().0), vec![1, 2]);
    assert!(area.not_allowed_ta_cs.is_none());
}

/// Without restrictions there is neither list.
#[tokio::test]
async fn no_restrictions_no_lists() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (_, accept) = register(&mut gnb, &mut ue).await;
    assert!(accept.ies.get(iei::SERVICE_AREA_LIST).is_none());
    assert!(gnb.last_restrictions.is_none());
}

async fn rejected(profile: Profile) -> u8 {
    let core = Core::start_with_profile(profile).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    authenticate_and_secure(&mut gnb, &mut ue).await;
    let reject = gnb.downlink().await;
    match ue.read(&reject.nas).body {
        GmmBody::RegistrationReject { cause } => cause,
        other => panic!("expected REGISTRATION REJECT, got {other:?}"),
    }
}

/// A forbidden TA (#12) and a restricted NR (#15) reject the registration.
#[tokio::test]
async fn registration_where_it_is_not_allowed_is_rejected() {
    let forbidden = Profile {
        forbidden_tacs: vec!["0001".into()],
        ..default_profile()
    };
    assert_eq!(rejected(forbidden).await, 12);
    let nr = Profile {
        restricted_rats: vec!["NR".into()],
        ..default_profile()
    };
    assert_eq!(rejected(nr).await, 15);
}

/// Outside its allowed area the UE is registered, but may not establish a
/// PDU session or ask for service, other than to answer paging.
#[tokio::test]
async fn outside_its_allowed_area_the_ue_only_answers_paging() {
    let core = Core::start_with_profile(Profile {
        allowed_tacs: vec!["000002".into()],
        ..default_profile()
    })
    .await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let guti = guti_of(&accept);

    // PDU session establishment: returned with #28.
    let mut sm = GsmMessage::new(
        5,
        1,
        GsmBody::EstablishmentRequest {
            integrity_protection_max_data_rate: [0xff, 0xff],
        },
    );
    sm.ies.set(gsm::iei::PDU_SESSION_TYPE, vec![1]).unwrap();
    let mut ul = GmmMessage::new(GmmBody::UlNasTransport {
        payload_container_type: 1,
        payload_container: sm.encode().unwrap(),
    });
    ul.ies.set(iei::PDU_SESSION_ID, vec![5]).unwrap();
    ul.ies.set(iei::REQUEST_TYPE, vec![1]).unwrap();
    ul.ies.set(iei::S_NSSAI, SNssai::new(1, None).encode()).unwrap();
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ul);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    let dl = ue.read(&gnb.downlink().await.nas);
    assert!(matches!(dl.body, GmmBody::DlNasTransport { .. }), "{dl:?}");
    assert_eq!(dl.ies.get(iei::CAUSE), Some(&[28][..]));

    // Service for data: rejected with #28.
    to_idle(&core, &mut gnb, amf_id).await;
    let reject = service_request(&mut gnb, &mut ue, &guti, RAN_ID + 1, 1).await;
    assert_eq!(ue.read(&reject.nas).body, GmmBody::ServiceReject { cause: 28 });
    gnb.expect_release().await;
    gnb.ue_context_release_complete(reject.amf_ue_ngap_id, RAN_ID + 1).await;
    for _ in 0..200 {
        if core.amf.ue_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Mobile terminated services: accepted.
    let accept = service_request(&mut gnb, &mut ue, &guti, RAN_ID + 2, 2).await;
    assert_eq!(ue.read(&accept.nas).body, GmmBody::ServiceAccept);
    assert!(gnb.last_restrictions.is_some());
}

/// New restrictions for a connected UE: CONFIGURATION UPDATE COMMAND with
/// its Service Area List, the gNB's Mobility Restriction List with it.
#[tokio::test]
async fn new_restrictions_reach_the_ue_and_the_gnb() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (_, _) = register(&mut gnb, &mut ue).await;

    let profile = Profile {
        not_allowed_tacs: vec!["000005".into()],
        ..default_profile()
    };
    provision::set_profile(&core.store, SUPI, &profile).await.unwrap();
    let dl = gnb.downlink().await;
    let command = ue.read(&dl.nas);
    assert_eq!(command.body, GmmBody::ConfigurationUpdateCommand, "{command:?}");
    let mut expected = vec![0x80];
    expected.extend_from_slice(&PLMN);
    expected.extend_from_slice(&[0, 0, 5]);
    assert_eq!(command.ies.get(iei::SERVICE_AREA_LIST), Some(&expected[..]));
    let list = gnb.last_restrictions.clone().expect("Mobility Restriction List");
    let area = &list.service_area_information.expect("service area").0[0];
    assert_eq!(tacs(&area.not_allowed_ta_cs.as_ref().unwrap().0), vec![5]);
    send_protected(
        &gnb,
        &mut ue,
        dl.amf_ue_ngap_id,
        RAN_ID,
        GmmBody::ConfigurationUpdateComplete,
    )
    .await;

    // And lifted: every TA allowed, and a list without restrictions.
    provision::set_profile(&core.store, SUPI, &default_profile())
        .await
        .unwrap();
    let dl = gnb.downlink().await;
    let command = ue.read(&dl.nas);
    let mut all = vec![0x60];
    all.extend_from_slice(&PLMN);
    assert_eq!(command.ies.get(iei::SERVICE_AREA_LIST), Some(&all[..]));
    let list = gnb.last_restrictions.clone().expect("Mobility Restriction List");
    assert!(list.service_area_information.is_none());
}
