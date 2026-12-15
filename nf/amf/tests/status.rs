//! 5GMM STATUS for messages the AMF cannot take (TS 24.501 §7), and the
//! integrity protection uplink messages need (TS 24.501 §4.4.4.3).

mod common;

use std::time::Duration;

use common::*;
use corus_nas::gmm::{GmmBody, GmmMessage, iei, message_type};
use corus_nas::types::{MobileIdentity, Ngksi};

/// The 5GMM STATUS the AMF answers with: its cause.
async fn status(gnb: &mut Gnb, ue: &mut Ue) -> u8 {
    let downlink = gnb.downlink().await;
    match ue.read(&downlink.nas).body {
        GmmBody::Status { cause } => cause,
        other => panic!("expected 5GMM STATUS, got {other:?}"),
    }
}

async fn silence(gnb: &mut Gnb) {
    assert!(
        tokio::time::timeout(Duration::from_millis(300), gnb.from_amf.recv())
            .await
            .is_err(),
        "nothing sent"
    );
}

/// An unknown message type gets #97; a known one the state has no use
/// for, #98; one with an invalid mandatory IE, #96.
#[tokio::test]
async fn status_causes() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;

    let unknown = GmmBody::Other {
        message_type: 0x7f,
        rest: Vec::new(),
    };
    send_protected(&gnb, &mut ue, amf_id, RAN_ID, unknown).await;
    assert_eq!(status(&mut gnb, &mut ue).await, 97);

    send_protected(&gnb, &mut ue, amf_id, RAN_ID, GmmBody::AuthenticationResponse).await;
    assert_eq!(status(&mut gnb, &mut ue).await, 98);

    // IDENTITY RESPONSE with an empty mobile identity.
    let invalid = GmmBody::Other {
        message_type: message_type::IDENTITY_RESPONSE,
        rest: vec![0x00, 0x00],
    };
    send_protected(&gnb, &mut ue, amf_id, RAN_ID, invalid).await;
    assert_eq!(status(&mut gnb, &mut ue).await, 96);
}

/// Once secure exchange is established, unprotected messages are discarded,
/// even those taken unprotected before it.
#[tokio::test]
async fn unprotected_messages_after_security_are_discarded() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let guti = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap();
    let deregistration = GmmBody::DeregistrationRequestUeOriginating {
        deregistration_type: 0x01,
        ngksi: Ngksi { mapped: false, ksi: 0 },
        mobile_identity: guti,
    };

    let plain = GmmMessage::new(deregistration.clone()).encode().unwrap();
    gnb.uplink_nas(amf_id, RAN_ID, plain).await;
    silence(&mut gnb).await;

    // Protected, it is taken.
    send_protected(&gnb, &mut ue, amf_id, RAN_ID, deregistration).await;
    let downlink = gnb.downlink().await;
    assert_eq!(ue.read(&downlink.nas).body, GmmBody::DeregistrationAcceptUeOriginating);
}
