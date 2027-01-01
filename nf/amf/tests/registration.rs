//! Registration end to end, in process (see `common` for the harness).

mod common;

use std::time::Duration;

use common::*;
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::gsm::{GsmBody, GsmMessage};
use corus_nas::security::header_type;
use corus_nas::types::{MobileIdentity, Ngksi, Nssai, SNssai};
use corus_ngap::*;

#[tokio::test]
async fn register_and_deregister() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    let response = gnb.ng_setup("001", "01").await;
    assert!(is_ng_setup_response(&response), "{response:?}");
    let NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
        value: SuccessfulOutcomeValue::Id_NGSetup(setup),
        ..
    }) = &response
    else {
        unreachable!()
    };
    use NGSetupResponseProtocolIEs_EntryValue as S;
    assert_eq!(find_ie!(setup.protocol_i_es, S::Id_AMFName).unwrap().0, "corus-amf");
    let plmns = find_ie!(setup.protocol_i_es, S::Id_PLMNSupportList).unwrap();
    assert_eq!(plmns.0[0].slice_support_list.0.len(), 2);

    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;

    let guti = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap();
    let MobileIdentity::Guti(guti) = guti else {
        panic!("{guti:?}")
    };
    assert_eq!(
        (guti.plmn.mcc.as_str(), guti.amf_region_id, guti.amf_set_id),
        ("001", 1, 1)
    );
    let allowed = Nssai::decode(accept.ies.get(iei::ALLOWED_NSSAI).unwrap()).unwrap();
    assert_eq!(
        allowed.0,
        vec![SNssai::new(1, None), SNssai::new(1, Some([0, 0, 1]))],
        "the requested slices, which are served"
    );
    assert!(accept.ies.get(iei::TAI_LIST).is_some() && accept.ies.get(iei::T3512).is_some());
    assert_eq!(core.amf.ue_count(), 1);

    // Deregistration (not switch-off).
    let request = GmmMessage::new(GmmBody::DeregistrationRequestUeOriginating {
        deregistration_type: 0x01,
        ngksi: Ngksi { mapped: false, ksi: 0 },
        mobile_identity: MobileIdentity::Guti(guti),
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &request);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    let dl = gnb.downlink().await;
    assert!(matches!(
        ue.read(&dl.nas).body,
        GmmBody::DeregistrationAcceptUeOriginating
    ));
    assert_eq!(gnb.expect_release().await, Cause::Nas(CauseNas(CauseNas::DEREGISTER)));
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    for _ in 0..50 {
        if core.amf.ue_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(core.amf.ue_count(), 0, "the UE context is gone");
}

#[tokio::test]
async fn ng_setup_rejects_an_unserved_plmn() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    let response = gnb.ng_setup("999", "99").await;
    let NGAP_PDU::UnsuccessfulOutcome(UnsuccessfulOutcome {
        value: UnsuccessfulOutcomeValue::Id_NGSetup(failure),
        ..
    }) = response
    else {
        panic!("expected NG setup failure, got {response:?}")
    };
    use NGSetupFailureProtocolIEs_EntryValue as F;
    assert_eq!(
        find_ie!(failure.protocol_i_es, F::Id_Cause).unwrap(),
        &Cause::Misc(CauseMisc(CauseMisc::UNKNOWN_PLMN_OR_SNPN))
    );
    // Nothing else is accepted before a successful setup.
    gnb.initial_ue_message(1, Ue::new(0).registration_request().encode().unwrap())
        .await;
    assert!(matches!(
        gnb.recv().await,
        NGAP_PDU::InitiatingMessage(InitiatingMessage {
            value: InitiatingMessageValue::Id_ErrorIndication(_),
            ..
        })
    ));
}

#[tokio::test]
async fn resynchronises_when_the_usim_is_ahead() {
    // The UDR's SQN is behind the USIM's.
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0x10_000);
    let (_, accept) = register(&mut gnb, &mut ue).await;
    assert!(matches!(accept.body, GmmBody::RegistrationAccept { .. }));
    assert!(ue.sqn_ms > 0x10_000, "the new vector is ahead of the USIM");
}

#[tokio::test]
async fn wrong_res_star_is_rejected() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let ue = Ue::new(0);
    gnb.initial_ue_message(RAN_ID, ue.registration_request().encode().unwrap())
        .await;
    let dl = gnb.downlink().await;
    let mut wrong = GmmMessage::new(GmmBody::AuthenticationResponse);
    wrong.ies.set(iei::RES, vec![0; 16]).unwrap();
    gnb.uplink_nas(dl.amf_ue_ngap_id, RAN_ID, wrong.encode().unwrap()).await;
    let reject = gnb.downlink().await;
    assert!(matches!(
        GmmMessage::decode(&reject.nas).unwrap().body,
        GmmBody::AuthenticationReject
    ));
    assert_eq!(
        gnb.expect_release().await,
        Cause::Nas(CauseNas(CauseNas::AUTHENTICATION_FAILURE))
    );
}

#[tokio::test]
async fn authentication_request_is_retransmitted() {
    let core = Core::start("000000000000", 1).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let ue = Ue::new(0);
    gnb.initial_ue_message(RAN_ID, ue.registration_request().encode().unwrap())
        .await;
    let first = gnb.downlink().await;
    // No answer: T3560 (1 s here) expires and the request comes again.
    let again = gnb.downlink().await;
    assert_eq!(again.nas, first.nas);
}

#[tokio::test]
async fn session_requests_are_returned_until_there_is_an_smf() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;

    let sm = GsmMessage::new(
        5,
        1,
        GsmBody::EstablishmentRequest {
            integrity_protection_max_data_rate: [0xff, 0xff],
        },
    );
    let mut ul = GmmMessage::new(GmmBody::UlNasTransport {
        payload_container_type: 1,
        payload_container: sm.encode().unwrap(),
    });
    ul.ies.set(iei::PDU_SESSION_ID, vec![5]).unwrap();
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ul);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    let dl = gnb.downlink().await;
    let back = ue.read(&dl.nas);
    assert!(matches!(back.body, GmmBody::DlNasTransport { .. }), "{back:?}");
    assert_eq!(back.ies.get(iei::CAUSE), Some(&[90u8][..]), "payload was not forwarded");
    assert_eq!(back.ies.get(iei::PDU_SESSION_ID), Some(&[5u8][..]));
}

#[tokio::test]
async fn unsubscribed_slices_are_not_allowed() {
    // Subscribed to SST 1 only; the UE asks for 1/000001, which the AMF serves.
    let core = Core::start_with_profile(corus_udr::provision::Profile::default()).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (_, accept) = register(&mut gnb, &mut ue).await;
    let allowed = Nssai::decode(accept.ies.get(iei::ALLOWED_NSSAI).unwrap()).unwrap();
    assert_eq!(
        allowed.0,
        vec![SNssai::new(1, None)],
        "the default subscribed slice instead"
    );
    // Not all it asked for is allowed: it learns what it may ask for.
    let configured = Nssai::decode(accept.ies.get(iei::CONFIGURED_NSSAI).unwrap()).unwrap();
    assert_eq!(configured.0, vec![SNssai::new(1, None)]);
}

/// REGISTRATION ACCEPT carries T3502, the 5GS network feature support and
/// the DRX the UE asked for, with which it is then paged; no configured
/// NSSAI when all the UE asked for is allowed (TS 24.501 §5.5.1.2.4).
#[tokio::test]
async fn registration_accept_contents() {
    let core = Core::start_with_amf_tweak(Box::new(|c| c.ims_voice_over_ps = true)).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    // Requested DRX parameters: 64 radio frames.
    ue.extra.push((iei::DRX_PARAMETERS, vec![0x02]));
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;

    assert_eq!(accept.ies.get(iei::T3502), Some(&[0x2c][..]), "12 minutes");
    assert_eq!(
        accept.ies.get(iei::NETWORK_FEATURE_SUPPORT),
        Some(&[0x01, 0x00][..]),
        "IMS voice over PS, no emergency services"
    );
    assert_eq!(accept.ies.get(iei::DRX_PARAMETERS), Some(&[0x02][..]));
    assert_eq!(accept.ies.half(iei::MICO_INDICATION), None);
    let allowed = Nssai::decode(accept.ies.get(iei::ALLOWED_NSSAI).unwrap()).unwrap();
    assert!(allowed.0.contains(&SNssai::new(1, Some([0, 0, 1]))));
    assert_eq!(accept.ies.get(iei::CONFIGURED_NSSAI), None);

    gnb.ue_context_release_request(amf_id, RAN_ID).await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    for _ in 0..200 {
        if core.amf.ue_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    reach_ue(&core, serde_json::json!({ "pduSessionId": 5 })).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_Paging(paging),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected paging")
    };
    use PagingProtocolIEs_EntryValue as P;
    assert_eq!(
        find_ie!(paging.protocol_i_es, P::Id_PagingDRX),
        Some(&PagingDRX(PagingDRX::V64))
    );
}

#[tokio::test]
async fn no_served_subscribed_slice_is_rejected() {
    let profile = corus_udr::provision::Profile {
        slices: vec!["7".into()],
        ..Default::default()
    };
    let core = Core::start_with_profile(profile).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let request = ue.registration_request();
    gnb.initial_ue_message(RAN_ID, request.encode().unwrap()).await;
    let dl = gnb.downlink().await;
    let auth = ue.read(&dl.nas);
    let answer = ue.authenticate(&auth);
    gnb.uplink_nas(dl.amf_ue_ngap_id, RAN_ID, answer.encode().unwrap())
        .await;
    let smc = gnb.downlink().await;
    ue.read(&smc.nas);
    let mut complete = GmmMessage::new(GmmBody::SecurityModeComplete);
    complete
        .ies
        .set(iei::NAS_MESSAGE_CONTAINER, request.encode().unwrap())
        .unwrap();
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED_NEW_CONTEXT, &complete);
    gnb.uplink_nas(dl.amf_ue_ngap_id, RAN_ID, nas).await;
    let reject = gnb.downlink().await;
    assert_eq!(ue.read(&reject.nas).body, GmmBody::RegistrationReject { cause: 62 });
}

/// Authenticated by the SUPI of its 5G-GUTI, the UE reports a MAC failure:
/// the AMF asks for its SUCI and authenticates again (TS 24.501
/// §5.4.1.3.7).
#[tokio::test]
async fn a_mac_failure_leads_to_identification() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let guti = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap();
    gnb.ue_context_release_request(amf_id, RAN_ID).await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    for _ in 0..200 {
        if core.amf.ue_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // An unprotected periodic update: the AMF authenticates it again.
    let mut request = GmmMessage::new(GmmBody::RegistrationRequest {
        registration_type: corus_nas::gmm::RegistrationType {
            follow_on_request: false,
            kind: corus_nas::gmm::RegistrationType::PERIODIC_UPDATING,
        },
        ngksi: Ngksi::NO_KEY,
        mobile_identity: guti,
    });
    request
        .ies
        .set(iei::UE_SECURITY_CAPABILITY, ue_security_capability().encode())
        .unwrap();
    let ran = RAN_ID + 1;
    gnb.initial_ue_message(ran, request.encode().unwrap()).await;
    let dl = gnb.downlink().await;
    let id = dl.amf_ue_ngap_id;
    assert!(matches!(ue.read(&dl.nas).body, GmmBody::AuthenticationRequest { .. }));
    let failure = GmmMessage::new(GmmBody::AuthenticationFailure { cause: 20 });
    gnb.uplink_nas(id, ran, failure.encode().unwrap()).await;

    let identity = ue.read(&gnb.downlink().await.nas);
    assert_eq!(identity.body, GmmBody::IdentityRequest { identity_type: 1 }, "SUCI");
    let GmmBody::RegistrationRequest {
        mobile_identity: suci, ..
    } = ue.registration_request().body
    else {
        unreachable!()
    };
    let response = GmmMessage::new(GmmBody::IdentityResponse { mobile_identity: suci });
    gnb.uplink_nas(id, ran, response.encode().unwrap()).await;

    let auth = ue.read(&gnb.downlink().await.nas);
    assert!(matches!(auth.body, GmmBody::AuthenticationRequest { .. }), "{auth:?}");
    let answer = ue.authenticate(&auth);
    gnb.uplink_nas(id, ran, answer.encode().unwrap()).await;
    (ue.ul_count, ue.dl_count) = (0, 0);
    let smc = ue.read(&gnb.downlink().await.nas);
    assert!(matches!(smc.body, GmmBody::SecurityModeCommand { .. }), "{smc:?}");
    let mut complete = GmmMessage::new(GmmBody::SecurityModeComplete);
    complete
        .ies
        .set(iei::NAS_MESSAGE_CONTAINER, request.encode().unwrap())
        .unwrap();
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED_NEW_CONTEXT, &complete);
    gnb.uplink_nas(id, ran, nas).await;
    let accept = ue.read(&gnb.downlink().await.nas);
    assert!(matches!(accept.body, GmmBody::RegistrationAccept { .. }), "{accept:?}");
}

/// The AMF registers at the UDM (Nudm_UECM) before it accepts the UE: once
/// the accept is out, the UDM names this AMF, for an initial registration.
#[tokio::test]
async fn uecm_registration_comes_before_the_accept() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    register(&mut gnb, &mut ue).await;
    let registration = core
        .store
        .get(&corus_udr::store::Key::new(SUPI, "context-amf-3gpp-access"))
        .await
        .unwrap()
        .expect("registered at the UDM");
    assert_eq!(registration["initialRegistrationInd"], true);
    assert_eq!(registration["amfInstanceId"], core.amf.nf_instance_id.to_string());
}

/// A UDM that refuses the UECM registration: the registration is rejected,
/// here with #11 for ROAMING_NOT_ALLOWED.
#[tokio::test]
async fn a_udm_refusing_uecm_rejects_the_registration() {
    let (listener, root) = listener().await;
    let refuse = axum::Router::new().fallback(|| async {
        (
            http::StatusCode::FORBIDDEN,
            [(http::header::CONTENT_TYPE, "application/problem+json")],
            r#"{"status":403,"cause":"ROAMING_NOT_ALLOWED"}"#,
        )
    });
    tokio::spawn(async move { axum::serve(listener, refuse).await });
    let core = Core::start_with_amf_tweak(Box::new(move |c| c.udm.api_root = Some(root))).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let amf_id = authenticate_and_secure(&mut gnb, &mut ue).await;
    let reject = gnb.downlink().await;
    assert_eq!(reject.amf_ue_ngap_id, amf_id);
    assert_eq!(ue.read(&reject.nas).body, GmmBody::RegistrationReject { cause: 11 });
    gnb.expect_release().await;
}

/// The AUSF does not let this network serve the UE (TS 33.501 §6.1.2): the
/// UE is told, to look for another.
#[tokio::test]
async fn a_serving_network_the_home_does_not_authorize() {
    let (l, root) = listener().await;
    let ausf = corus_ausf::Config {
        plmn_list: vec![corus_ausf::config::Plmn {
            mcc: "999".into(),
            mnc: "99".into(),
            nid: None,
        }],
        ..Default::default()
    };
    tokio::spawn(corus_ausf::serve(l, ausf, std::future::pending()));
    let core = Core::start_with_amf_tweak(Box::new(move |c| c.ausf.api_root = Some(root))).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    gnb.initial_ue_message(RAN_ID, ue.registration_request().encode().unwrap())
        .await;
    let dl = gnb.downlink().await;
    let reject = ue.read(&dl.nas);
    assert!(
        matches!(reject.body, GmmBody::RegistrationReject { cause: 73 }),
        "{reject:?}"
    );
}
