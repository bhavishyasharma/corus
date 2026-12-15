//! LADN information to the UE (TS 24.501 §5.5.1.2.4, §9.11.3.30; TS
//! 23.501 §5.6.5): the LADNs the UE is subscribed to, in its registration
//! area, in the REGISTRATION ACCEPT and, on a change, in a CONFIGURATION
//! UPDATE COMMAND.

mod common;

use common::*;
use corus_nas::gmm::{GmmBody, iei};
use corus_udr::provision::{self, Profile};

/// LADN information for one LADN in tracking area 1 of PLMN 001/01.
fn one_ladn(dnn: &str) -> Vec<u8> {
    let mut out = vec![dnn.len() as u8 + 1, dnn.len() as u8];
    out.extend_from_slice(dnn.as_bytes());
    out.extend_from_slice(&[7, 0x00, 0x00, 0xf1, 0x10, 0, 0, 1]);
    out
}

/// An LADN indication (TS 24.501 §9.11.3.29) naming `dnn`.
fn indication(dnn: &str) -> Vec<u8> {
    let mut out = vec![dnn.len() as u8 + 1, dnn.len() as u8];
    out.extend_from_slice(dnn.as_bytes());
    out
}

#[tokio::test]
async fn a_subscribed_ladn_in_the_accept() {
    let core = Core::start_with_ladn("internet", vec![1]).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (_, accept) = register(&mut gnb, &mut ue).await;
    assert_eq!(accept.ies.get(iei::LADN_INFORMATION), Some(&one_ladn("internet")[..]));
}

/// An LADN whose service area is outside the UE's registration area.
#[tokio::test]
async fn an_ladn_out_of_the_registration_area_is_left_out() {
    let core = Core::start_with_ladn("internet", vec![2]).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (_, accept) = register(&mut gnb, &mut ue).await;
    assert!(accept.ies.get(iei::LADN_INFORMATION).is_none());
}

/// An LADN indication naming DNNs: only those.
#[tokio::test]
async fn only_the_ladns_the_ue_names() {
    let core = Core::start_with_ladn("internet", vec![1]).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    ue.extra.push((iei::LADN_INDICATION, indication("ims")));
    let (_, accept) = register(&mut gnb, &mut ue).await;
    assert!(accept.ies.get(iei::LADN_INFORMATION).is_none());

    let core = Core::start_with_ladn("internet", vec![1]).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    ue.extra.push((iei::LADN_INDICATION, indication("internet")));
    let (_, accept) = register(&mut gnb, &mut ue).await;
    assert_eq!(accept.ies.get(iei::LADN_INFORMATION), Some(&one_ladn("internet")[..]));
}

/// The subscription comes to include an LADN's DNN, then no longer does:
/// CONFIGURATION UPDATE COMMAND with its LADN information, then with none.
#[tokio::test]
async fn a_new_subscribed_ladn_reaches_the_ue() {
    let core = Core::start_with_ladn("ims", vec![1]).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (_, accept) = register(&mut gnb, &mut ue).await;
    assert!(accept.ies.get(iei::LADN_INFORMATION).is_none(), "not subscribed");

    let profile = Profile {
        dnns: vec!["internet".into(), "ims".into()],
        ..default_profile()
    };
    provision::set_profile(&core.store, SUPI, &profile).await.unwrap();
    let dl = gnb.downlink().await;
    let command = ue.read(&dl.nas);
    assert_eq!(command.body, GmmBody::ConfigurationUpdateCommand, "{command:?}");
    assert_eq!(command.ies.get(iei::LADN_INFORMATION), Some(&one_ladn("ims")[..]));
    send_protected(
        &gnb,
        &mut ue,
        dl.amf_ue_ngap_id,
        RAN_ID,
        GmmBody::ConfigurationUpdateComplete,
    )
    .await;

    provision::set_profile(&core.store, SUPI, &default_profile())
        .await
        .unwrap();
    let command = ue.read(&gnb.downlink().await.nas);
    assert_eq!(command.body, GmmBody::ConfigurationUpdateCommand, "{command:?}");
    assert_eq!(command.ies.get(iei::LADN_INFORMATION), Some(&[][..]), "deleted");
}
