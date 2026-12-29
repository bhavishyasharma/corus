//! UE context purge at the UDM (TS 23.502 §4.5.3): the AMF sets
//! `purgeFlag` in its UECM registration when the UE's context goes.

mod common;

use std::time::Duration;

use common::*;
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::security::header_type;
use corus_nas::types::{MobileIdentity, Ngksi};
use serde_json::Value;

/// The AMF's UECM registration in the UDR.
async fn registration(core: &Core) -> Option<Value> {
    core.store
        .get(&corus_udr::store::Key::new(SUPI, "context-amf-3gpp-access"))
        .await
        .unwrap()
}

async fn until_purged(core: &Core) -> Value {
    for _ in 0..200 {
        if let Some(r) = registration(core).await
            && r["purgeFlag"] == true
        {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the UE context was not purged at the UDM");
}

/// A UE that deregisters is purged at the UDM.
#[tokio::test]
async fn deregistration_purges_the_ue_context() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    assert!(registration(&core).await.unwrap().get("purgeFlag").is_none());
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!("no 5G-GUTI")
    };
    let request = GmmMessage::new(GmmBody::DeregistrationRequestUeOriginating {
        deregistration_type: 0x01,
        ngksi: Ngksi { mapped: false, ksi: 0 },
        mobile_identity: MobileIdentity::Guti(guti),
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &request);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    gnb.downlink().await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    let purged = until_purged(&core).await;
    assert_eq!(purged["amfInstanceId"], core.amf.nf_instance_id.to_string());

    // Before that, the AUSF was told (AMF U5): it has no K_AUSF left for
    // the UE.
    let client = corus_sbi::client::SbiClient::new().unwrap();
    let ausf = corus_sbi::nrf::NrfClient::new(client.clone(), &core.nrf.api_root)
        .discover_api_root("AUSF", "AMF", "nausf-auth")
        .await
        .unwrap()
        .unwrap();
    let err = client
        .post::<_, Value>(
            &format!("{ausf}/nausf-auth/v1/ue-authentications/deregister"),
            &serde_json::json!({ "supi": SUPI }),
        )
        .await
        .unwrap_err();
    let corus_sbi::client::ClientError::Problem(problem) = err else {
        panic!("{err}")
    };
    assert_eq!(problem.status, http::StatusCode::NOT_FOUND);
}

/// A registration rejected after the UECM registration (no slice served)
/// does not leave the UDM naming this AMF.
#[tokio::test]
async fn a_rejected_registration_is_purged() {
    let profile = corus_udr::provision::Profile {
        slices: vec!["7".into()],
        ..Default::default()
    };
    let core = Core::start_with_profile(profile).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let amf_id = authenticate_and_secure(&mut gnb, &mut ue).await;
    let reject = gnb.downlink().await;
    assert_eq!(reject.amf_ue_ngap_id, amf_id);
    assert_eq!(ue.read(&reject.nas).body, GmmBody::RegistrationReject { cause: 62 });
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    until_purged(&core).await;
}

/// The UDM's own deregistration of the UE leaves nothing to purge.
#[tokio::test]
async fn no_purge_after_the_udm_deregisters_the_ue() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    registered_with_another_amf(&core, &uuid::Uuid::new_v4().to_string(), "010080").await;
    let status = dereg_notify(&core.amf, "UE_INITIAL_REGISTRATION", "3GPP_ACCESS").await;
    assert_eq!(status, http::StatusCode::NO_CONTENT);
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    for _ in 0..200 {
        if core.amf.ue_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(core.amf.ue_count(), 0);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(registration(&core).await.unwrap().get("purgeFlag").is_none());
    // Nor is the AUSF told: its K_AUSF is that of the UE's registration
    // with the new AMF.
    let client = corus_sbi::client::SbiClient::new().unwrap();
    let ausf = corus_sbi::nrf::NrfClient::new(client.clone(), &core.nrf.api_root)
        .discover_api_root("AUSF", "AMF", "nausf-auth")
        .await
        .unwrap()
        .unwrap();
    client
        .post::<_, Value>(
            &format!("{ausf}/nausf-auth/v1/ue-authentications/deregister"),
            &serde_json::json!({ "supi": SUPI }),
        )
        .await
        .expect("the AUSF still has the UE's K_AUSF");
}
