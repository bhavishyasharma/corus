//! Registration with EAP-AKA' (TS 33.501 §6.1.3.1, TS 24.501 §5.4.1.2),
//! through the AUSF and UDM, for a subscriber provisioned for it.

mod common;

use common::*;
use corus_crypto::eap_aka_prime::{self as aka, Packet, code};
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_udr::provision::{self, Credentials};

/// The core, with the test subscriber authenticated by EAP-AKA'.
async fn core_with_eap() -> Core {
    let core = Core::start("000000000000", 6).await;
    provision::add(
        &core.store,
        &Credentials {
            supi: SUPI.into(),
            k: K.into(),
            opc: OPC.into(),
            amf: "8000".into(),
            sqn: "000000000000".into(),
            eap_aka_prime: true,
            akma: false,
        },
    )
    .await
    .unwrap();
    core
}

/// The UE registers; EAP-Success comes in the SECURITY MODE COMMAND.
#[tokio::test]
async fn registration_with_eap_aka_prime() {
    let core = core_with_eap().await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (_, accept) = register(&mut gnb, &mut ue).await;
    assert!(accept.ies.get(iei::GUTI).is_some());
    let success = Packet::decode(ue.eap_in_smc.as_ref().expect("EAP-Success in the SMC")).unwrap();
    assert_eq!(success.code, code::SUCCESS);
}

/// A UE ahead of the network's SQN: its synchronization failure goes to the
/// AUSF, which resynchronises at the UDM and challenges it again.
#[tokio::test]
async fn eap_synchronization_failure_resynchronises() {
    let core = core_with_eap().await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(1000);
    let (_, accept) = register(&mut gnb, &mut ue).await;
    assert!(matches!(accept.body, GmmBody::RegistrationAccept { .. }));
}

/// The UE rejects the network's challenge: EAP-Failure in AUTHENTICATION
/// REJECT.
#[tokio::test]
async fn eap_failure_rejects_authentication() {
    let core = core_with_eap().await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let ue = Ue::new(0);
    gnb.initial_ue_message(RAN_ID, ue.registration_request().encode().unwrap())
        .await;
    let dl = gnb.downlink().await;
    let request = GmmMessage::decode(&dl.nas).unwrap();
    let eap = Packet::decode(request.ies.get(iei::EAP_MESSAGE).expect("an EAP request")).unwrap();
    assert_eq!(eap.subtype(), Some(aka::subtype::CHALLENGE));

    let mut response = GmmMessage::new(GmmBody::AuthenticationResponse);
    response
        .ies
        .set(iei::EAP_MESSAGE, aka::authentication_reject(eap.identifier).encode())
        .unwrap();
    gnb.uplink_nas(dl.amf_ue_ngap_id, RAN_ID, response.encode().unwrap())
        .await;
    let reject = GmmMessage::decode(&gnb.downlink().await.nas).unwrap();
    assert_eq!(reject.body, GmmBody::AuthenticationReject);
    let failure = Packet::decode(reject.ies.get(iei::EAP_MESSAGE).expect("EAP-Failure")).unwrap();
    assert_eq!(failure.code, code::FAILURE);
    gnb.expect_release().await;
}

/// An answer whose AT_MAC does not verify fails the authentication.
#[tokio::test]
async fn a_wrong_eap_mac_fails() {
    let core = core_with_eap().await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    gnb.initial_ue_message(RAN_ID, ue.registration_request().encode().unwrap())
        .await;
    let dl = gnb.downlink().await;
    let request = GmmMessage::decode(&dl.nas).unwrap();
    let mut response = ue.authenticate(&request);
    let mut answer = Packet::decode(response.ies.get(iei::EAP_MESSAGE).unwrap()).unwrap();
    if let Some((_, attributes)) = &mut answer.aka {
        let mac = attributes
            .iter_mut()
            .find(|a| a.kind == aka::attribute::AT_MAC)
            .unwrap();
        mac.value[17] ^= 0x01;
    }
    response.ies.set(iei::EAP_MESSAGE, answer.encode()).unwrap();
    gnb.uplink_nas(dl.amf_ue_ngap_id, RAN_ID, response.encode().unwrap())
        .await;
    let reject = GmmMessage::decode(&gnb.downlink().await.nas).unwrap();
    assert_eq!(reject.body, GmmBody::AuthenticationReject);
}
