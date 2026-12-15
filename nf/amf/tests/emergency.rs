//! Emergency services (TS 23.501 §5.16.4, TS 24.501 §5.5.1.2): emergency
//! registration where the AMF supports it, without the UE's restrictions;
//! a UE registered for emergency services has only emergency PDU sessions,
//! in the emergency S-NSSAI of the Emergency Configuration Data.

mod common;

use common::*;
use corus_nas::gmm::{GmmBody, GmmMessage, RegistrationType, iei};
use corus_nas::gsm::{self, GsmBody, GsmMessage};
use corus_nas::security::header_type;
use corus_nas::types::{MobileIdentity, SNssai};
use corus_udr::provision::{self, Profile};

fn emergency_ue() -> Ue {
    let mut ue = Ue::new(0);
    ue.registration_kind = RegistrationType::EMERGENCY;
    ue
}

/// An emergency core: emergency services supported, the emergency
/// S-NSSAI 1:000001, and the SMF's emergency DNN "sos" there.
async fn emergency_core() -> Core {
    emergency_core_with(false).await
}

/// [`emergency_core`], with unauthenticated emergency services if
/// `unauthenticated`.
async fn emergency_core_with(unauthenticated: bool) -> Core {
    Core::start_with_tweaks(
        Box::new(move |c| {
            c.emergency.supported = true;
            c.emergency.unauthenticated = unauthenticated;
            c.emergency.slice = Some(corus_amf::config::SliceConfig {
                sst: 1,
                sd: Some("000001".into()),
            });
        }),
        Box::new(|c| {
            c.dnns.push(corus_smf::config::DnnConfig {
                dnn: "sos".into(),
                sd: Some("000001".into()),
                pool: "10.46.0.0/16".into(),
                emergency: true,
                ..Default::default()
            });
        }),
    )
    .await
}

fn establishment(psi: u8, request_type: u8) -> GmmMessage {
    let mut sm = GsmMessage::new(
        psi,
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
    ul.ies.set(iei::PDU_SESSION_ID, vec![psi]).unwrap();
    ul.ies.set(iei::REQUEST_TYPE, vec![request_type]).unwrap();
    if request_type == 1 {
        ul.ies.set(iei::S_NSSAI, SNssai::new(1, None).encode()).unwrap();
        ul.ies.set(iei::DNN, b"\x08internet".to_vec()).unwrap();
    }
    ul
}

/// Where the UE may not register (a forbidden tracking area, #12), it
/// registers for emergency services: the accept says so, and the network
/// supports emergency services.
#[tokio::test]
async fn emergency_registration_where_the_ue_is_restricted() {
    let core = emergency_core().await;
    let profile = Profile {
        forbidden_tacs: vec!["000001".into()],
        ..default_profile()
    };
    provision::set_profile(&core.store, SUPI, &profile).await.unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = emergency_ue();
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let GmmBody::RegistrationAccept { result } = &accept.body else {
        panic!("{accept:?}")
    };
    assert_eq!(result[0] & 0x20, 0x20, "registered for emergency services");
    let features = accept.ies.get(iei::NETWORK_FEATURE_SUPPORT).unwrap();
    assert_eq!(features[0] & 0x0c, 0x04, "EMC: in NR connected to 5GCN");

    // A session other than for emergency is not forwarded (#90).
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment(1, 1));
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    let back = ue.read(&gnb.downlink().await.nas);
    assert!(matches!(back.body, GmmBody::DlNasTransport { .. }), "{back:?}");
    assert_eq!(back.ies.get(iei::CAUSE), Some(&[90][..]));

    // An emergency session: to the emergency DNN, in the emergency slice.
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment(2, 3));
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    let smf = core.smf.as_ref().unwrap();
    for _ in 0..250 {
        if smf.session_count() == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(smf.session_count(), 1);
}

/// A normal registration there is rejected, as before.
#[tokio::test]
async fn a_normal_registration_there_is_rejected() {
    let core = emergency_core().await;
    let profile = Profile {
        forbidden_tacs: vec!["000001".into()],
        ..default_profile()
    };
    provision::set_profile(&core.store, SUPI, &profile).await.unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    authenticate_and_secure(&mut gnb, &mut ue).await;
    let reject = gnb.downlink().await;
    assert_eq!(ue.read(&reject.nas).body, GmmBody::RegistrationReject { cause: 12 });
}

/// Without emergency services, an emergency registration is rejected and
/// the network does not offer them.
#[tokio::test]
async fn no_emergency_services_no_emergency_registration() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let ue = emergency_ue();
    gnb.initial_ue_message(RAN_ID, ue.registration_request().encode().unwrap())
        .await;
    let reject = GmmMessage::decode(&gnb.downlink().await.nas).unwrap();
    assert_eq!(reject.body, GmmBody::RegistrationReject { cause: 111 });
    gnb.expect_release().await;
    gnb.ue_context_release_complete(1, RAN_ID).await;

    let mut ue = Ue::new(0);
    let (_, accept) = register(&mut gnb, &mut ue).await;
    assert_eq!(accept.ies.get(iei::NETWORK_FEATURE_SUPPORT).unwrap()[0] & 0x0c, 0);
}

/// A UE known by its IMEI alone is not registered for emergency services
/// (#5): unauthenticated emergency services are not offered.
#[tokio::test]
async fn an_imei_alone_is_not_accepted() {
    let core = emergency_core().await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let ue = emergency_ue();
    let mut request = ue.registration_request();
    if let GmmBody::RegistrationRequest { mobile_identity, .. } = &mut request.body {
        *mobile_identity = MobileIdentity::Imei("490154203237518".into());
    }
    gnb.initial_ue_message(RAN_ID, request.encode().unwrap()).await;
    let reject = GmmMessage::decode(&gnb.downlink().await.nas).unwrap();
    assert_eq!(reject.body, GmmBody::RegistrationReject { cause: 5 });
}

/// After an initial UE message with the REGISTRATION REQUEST, the rest of
/// an unauthenticated emergency registration: SECURITY MODE COMMAND with
/// NIA0 and NEA0, the accept, and an emergency session that reaches the
/// SMF by the UE's PEI.
async fn unauthenticated_to_an_emergency_session(
    core: &Core,
    gnb: &mut Gnb,
    ue: &mut Ue,
    request: GmmMessage,
    amf_id: u64,
) {
    let smc = ue.read(&gnb.downlink().await.nas);
    let GmmBody::SecurityModeCommand { algorithms, .. } = &smc.body else {
        panic!("expected a security mode command, got {smc:?}")
    };
    assert_eq!((algorithms.integrity, algorithms.ciphering), (0, 0), "NIA0 and NEA0");
    let mut complete = GmmMessage::new(GmmBody::SecurityModeComplete);
    complete
        .ies
        .set(iei::IMEISV, MobileIdentity::Imeisv(IMEISV.into()).encode().unwrap())
        .unwrap();
    complete
        .ies
        .set(iei::NAS_MESSAGE_CONTAINER, request.encode().unwrap())
        .unwrap();
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED_NEW_CONTEXT, &complete);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;

    let ics = gnb.downlink().await;
    let accept = ue.read(&ics.nas);
    let GmmBody::RegistrationAccept { result } = &accept.body else {
        panic!("{accept:?}")
    };
    assert_eq!(result[0] & 0x20, 0x20, "registered for emergency services");
    gnb.initial_context_setup_response(amf_id, RAN_ID).await;
    let nas = ue.protect(
        header_type::INTEGRITY_PROTECTED_AND_CIPHERED,
        &GmmMessage::new(GmmBody::RegistrationComplete),
    );
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;

    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment(1, 3));
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    let smf = core.smf.as_ref().unwrap();
    for _ in 0..250 {
        if smf.session_count() == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(smf.session_count(), 1, "the emergency session, by the PEI");
}

/// A UE known by its IMEI alone, where unauthenticated emergency services
/// are allowed (TS 33.501 §10.2.2): registered for emergency services with
/// the null algorithms, and its emergency session set up.
#[tokio::test]
async fn unauthenticated_by_imei() {
    let core = emergency_core_with(true).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = emergency_ue();
    let mut request = ue.registration_request();
    if let GmmBody::RegistrationRequest { mobile_identity, .. } = &mut request.body {
        *mobile_identity = MobileIdentity::Imei("490154203237518".into());
    }
    gnb.initial_ue_message(RAN_ID, request.encode().unwrap()).await;
    unauthenticated_to_an_emergency_session(&core, &mut gnb, &mut ue, request, 1).await;
}

/// Authentication fails (a wrong RES*): no AUTHENTICATION REJECT, and the
/// UE goes on for emergency services unauthenticated (TS 24.501
/// §5.4.1.3.5).
#[tokio::test]
async fn authentication_failure_goes_on_unauthenticated() {
    let core = emergency_core_with(true).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = emergency_ue();
    let request = ue.registration_request();
    gnb.initial_ue_message(RAN_ID, request.encode().unwrap()).await;
    let dl = gnb.downlink().await;
    let auth = ue.read(&dl.nas);
    assert!(matches!(auth.body, GmmBody::AuthenticationRequest { .. }), "{auth:?}");
    let mut wrong = GmmMessage::new(GmmBody::AuthenticationResponse);
    wrong.ies.set(iei::RES, vec![0; 16]).unwrap();
    gnb.uplink_nas(dl.amf_ue_ngap_id, RAN_ID, wrong.encode().unwrap()).await;
    unauthenticated_to_an_emergency_session(&core, &mut gnb, &mut ue, request, dl.amf_ue_ngap_id).await;
}

/// A normal registration with an IMEI is not unauthenticated: the AMF asks
/// for the SUCI.
#[tokio::test]
async fn a_normal_registration_by_imei_is_identified() {
    let core = emergency_core_with(true).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let ue = Ue::new(0);
    let mut request = ue.registration_request();
    if let GmmBody::RegistrationRequest { mobile_identity, .. } = &mut request.body {
        *mobile_identity = MobileIdentity::Imei("490154203237518".into());
    }
    gnb.initial_ue_message(RAN_ID, request.encode().unwrap()).await;
    let identity = GmmMessage::decode(&gnb.downlink().await.nas).unwrap();
    assert!(
        matches!(identity.body, GmmBody::IdentityRequest { identity_type: 1 }),
        "{identity:?}"
    );
}
