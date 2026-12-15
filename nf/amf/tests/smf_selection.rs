//! SMF selection (TS 23.501 §6.3.2): the AMF asks the NRF for an SMF that
//! serves the session's S-NSSAI and DNN, in the serving PLMN, where the UE
//! is.

mod common;

use std::time::Duration;

use common::*;
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::gsm::{self, GsmBody, GsmMessage};
use corus_nas::security::header_type;
use corus_nas::types::SNssai;
use corus_sbi::nrf::NrfClient;
use corus_udr::provision::{self, Profile};

fn establishment_request(psi: u8, slice: SNssai, dnn: &[u8]) -> GmmMessage {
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
    ul.ies.set(iei::REQUEST_TYPE, vec![1]).unwrap();
    ul.ies.set(iei::S_NSSAI, slice.encode()).unwrap();
    ul.ies.set(iei::DNN, dnn.to_vec()).unwrap();
    ul
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..250 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {what}");
}

/// The core with two SMFs: the core's, for "internet" in slice 1, and
/// another, for "ims" in 1:000001; the UE subscribed to both DNNs.
async fn with_two_smfs() -> (
    Core,
    std::sync::Arc<corus_smf::Smf>,
    FakeUpf,
    Vec<tokio::sync::oneshot::Sender<()>>,
) {
    let core = Core::start_with_smf().await;
    let profile = Profile {
        dnns: vec!["internet".into(), "ims".into()],
        ..default_profile()
    };
    provision::set_profile(&core.store, SUPI, &profile).await.unwrap();

    let upf = FakeUpf::start().await;
    let first = core.smf_config.clone().unwrap();
    let mut nrf = first.nrf.clone().unwrap();
    nrf.nf_instance_id = None;
    let config = corus_smf::Config {
        nrf: Some(nrf),
        upfs: vec![corus_smf::config::UpfConfig {
            n4: upf.addr,
            ..Default::default()
        }],
        dnns: vec![corus_smf::config::DnnConfig {
            dnn: "ims".into(),
            sd: Some("000001".into()),
            pool: "10.46.0.0/16".into(),
            ..Default::default()
        }],
        ..first
    };
    let (l, _) = listener().await;
    let (ims_smf, serving) = corus_smf::start(l, config).await.unwrap();
    for u in &ims_smf.upfs {
        assert!(u.n4.wait_associated(Duration::from_secs(5)).await, "PFCP association");
    }
    let mut stops = Vec::new();
    tokio::spawn(serving.serve(ims_smf.clone(), stopper(&mut stops)));
    let client = NrfClient::new(corus_sbi::client::SbiClient::new().unwrap(), &core.nrf.api_root);
    for _ in 0..100 {
        let found = client
            .discover_with("SMF", "AMF", &["nsmf-pdusession"], &[("dnn", "ims".into())])
            .await
            .unwrap();
        if !found.nf_instances.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    (core, ims_smf, upf, stops)
}

/// Each session goes to the SMF that serves it.
#[tokio::test]
async fn each_session_goes_to_the_smf_that_serves_it() {
    let (core, ims_smf, _upf, _stops) = with_two_smfs().await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let internet_smf = core.smf.as_ref().unwrap();

    let ims = establishment_request(1, SNssai::new(1, Some([0, 0, 1])), b"\x03ims");
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ims);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    until("the IMS session at its SMF", || ims_smf.session_count() == 1).await;
    assert_eq!(internet_smf.session_count(), 0);

    let internet = establishment_request(2, SNssai::new(1, None), b"\x08internet");
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &internet);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    until("the internet session at its SMF", || internet_smf.session_count() == 1).await;
    assert_eq!(ims_smf.session_count(), 1);
}

/// A new session with the ID of one the UE has at another SMF: the old SM
/// context is released there (TS 24.501 §5.4.5.2.5), not left behind.
#[tokio::test]
async fn a_duplicate_session_id_releases_the_old_context_at_its_smf() {
    let (core, ims_smf, _upf, _stops) = with_two_smfs().await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let internet_smf = core.smf.as_ref().unwrap();

    let internet = establishment_request(1, SNssai::new(1, None), b"\x08internet");
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &internet);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    until("the internet session", || internet_smf.session_count() == 1).await;

    let ims = establishment_request(1, SNssai::new(1, Some([0, 0, 1])), b"\x03ims");
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ims);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    until("the IMS session at its SMF", || ims_smf.session_count() == 1).await;
    until("the old context released", || internet_smf.session_count() == 0).await;
}

/// A session in a slice the UE's Allowed NSSAI lacks: the AMF returns it
/// with #90 (TS 24.501 §5.4.5.2.5) and no SMF hears of it, though one
/// serves the slice.
#[tokio::test]
async fn a_slice_not_allowed_is_returned_without_asking_an_smf() {
    let (core, ims_smf, _upf, _stops) = with_two_smfs().await;
    let profile = Profile {
        slices: vec!["1".into()],
        dnns: vec!["internet".into(), "ims".into()],
        ..default_profile()
    };
    provision::set_profile(&core.store, SUPI, &profile).await.unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;

    let ims = establishment_request(1, SNssai::new(1, Some([0, 0, 1])), b"\x03ims");
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ims);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    let back = ue.read(&gnb.downlink().await.nas);
    let GmmBody::DlNasTransport { payload_container, .. } = &back.body else {
        panic!("{back:?}")
    };
    assert_eq!(back.ies.get(iei::CAUSE), Some(&[90][..]));
    let returned = GsmMessage::decode(payload_container).unwrap();
    assert!(matches!(returned.body, GsmBody::EstablishmentRequest { .. }));
    assert_eq!(ims_smf.session_count(), 0);
    assert_eq!(core.smf.as_ref().unwrap().session_count(), 0);
}

/// A session with no S-NSSAI: the subscription's default S-NSSAI in the
/// Allowed NSSAI (TS 23.502 §4.3.2.2.1), not the AMF's first slice.
#[tokio::test]
async fn without_an_s_nssai_the_subscribed_default_slice() {
    let (core, ims_smf, _upf, _stops) = with_two_smfs().await;
    let profile = Profile {
        slices: vec!["1:000001".into()],
        dnns: vec!["ims".into()],
        ..default_profile()
    };
    provision::set_profile(&core.store, SUPI, &profile).await.unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;

    let mut ims = establishment_request(1, SNssai::new(1, None), b"\x03ims");
    ims.ies.remove(iei::S_NSSAI);
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ims);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    until("the IMS session in 1:000001", || ims_smf.session_count() == 1).await;
    assert_eq!(core.smf.as_ref().unwrap().session_count(), 0);
}
