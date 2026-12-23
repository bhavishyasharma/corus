//! Steering of roaming (AMF F8) and UE parameters update (AMF F9) end to
//! end: provisioned in the UDR, protected by the AUSF for the UDM, sent to
//! the UE by the AMF, and the UE's acknowledgement checked by the UDM.

mod common;

use std::time::Duration;

use common::*;
use corus_crypto::kdf;
use corus_nas::gmm::{GmmBody, GmmMessage, iei, payload_container_type};
use corus_nas::security::header_type;
use corus_udr::provision::{self, Credentials};
use serde_json::{Value, json};

const TIME: &str = "2026-12-23T10:00:00Z";

/// Add attributes to a UE's access and mobility data in the UDR.
async fn provision_am(core: &Core, supi: &str, fields: Value) {
    let key = corus_udr::store::Key::new(supi, "am-data");
    let mut am = core.store.get(&key).await.unwrap().unwrap();
    for (k, v) in fields.as_object().unwrap() {
        am[k] = v.clone();
    }
    core.store.put(&key, am).await.unwrap();
}

/// The UE update confirmation data in the UDR, once its status is `status`.
async fn until_status(core: &Core, supi: &str, resource: &'static str, status: &str) -> Value {
    let key = corus_udr::store::Key::new(supi, resource);
    for _ in 0..200 {
        if let Some(data) = core.store.get(&key).await.unwrap()
            && data["ueUpdateStatus"] == status
        {
            return data;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{resource} of {supi} never {status}");
}

/// A UE of PLMN 001/02 registers with the AMF of 001/01: the UDM's
/// steering list comes in the REGISTRATION ACCEPT, protected with the UE's
/// K_AUSF, and the UE's acknowledgement in REGISTRATION COMPLETE reaches
/// the UDM, which finds its MAC good.
#[tokio::test]
async fn steering_of_roaming_in_registration() {
    let core = Core::start("000000000000", 6).await;
    let supi = "imsi-001020000000001";
    provision::add(
        &core.store,
        &Credentials {
            supi: supi.into(),
            k: K.into(),
            opc: OPC.into(),
            amf: "8000".into(),
            sqn: "000000000000".into(),
            eap_aka_prime: false,
            akma: false,
        },
    )
    .await
    .unwrap();
    provision::set_profile(&core.store, supi, &default_profile())
        .await
        .unwrap();
    let steering = json!([{ "plmnId": { "mcc": "001", "mnc": "03" }, "accessTechList": ["NR"] }]);
    provision_am(
        &core,
        supi,
        json!({ "sorInfo": { "ackInd": true, "provisioningTime": TIME, "steeringContainer": steering } }),
    )
    .await;

    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    ue.home_mnc = "02";
    let amf_id = authenticate_and_secure(&mut gnb, &mut ue).await;
    let ics = gnb.downlink().await;
    let accept = ue.read(&ics.nas);
    assert!(matches!(accept.body, GmmBody::RegistrationAccept { .. }), "{accept:?}");
    let sor = accept
        .ies
        .get(iei::SOR_TRANSPARENT_CONTAINER)
        .expect("SOR transparent container")
        .to_vec();

    // As the UE checks it (TS 33.501 §6.14.2.1): list type 1, ACK.
    let kausf = ue.kausf.unwrap();
    let header = sor[0];
    assert_eq!(header, 0x0e);
    let counter = u16::from_be_bytes([sor[17], sor[18]]);
    assert_eq!(counter, 1, "the first CounterSoR of this K_AUSF");
    assert_eq!(&sor[19..], &[0x00, 0xf1, 0x30, 0x08, 0x00], "001/03 over NR");
    assert_eq!(
        sor[1..17],
        kdf::sor_mac_iausf(&kausf, header, counter, Some(&sor[19..])),
        "SoR-MAC-IAUSF verifies"
    );

    gnb.initial_context_setup_response(amf_id, RAN_ID).await;
    let mut complete = GmmMessage::new(GmmBody::RegistrationComplete);
    let mut ack = vec![0x01];
    ack.extend_from_slice(&kdf::sor_mac_iue(&kausf, counter));
    complete.ies.set(iei::SOR_TRANSPARENT_CONTAINER, ack).unwrap();
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &complete);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;

    let sent = until_status(&core, supi, "ue-update-sor-data", "ACK_RECEIVED").await;
    assert_eq!(sent["sorMacIue"], sent["sorXmacIue"]);
}

/// A UE at home gets no steering of roaming information.
#[tokio::test]
async fn no_steering_at_home() {
    let core = Core::start("000000000000", 6).await;
    provision_am(
        &core,
        SUPI,
        json!({ "sorInfo": { "ackInd": true, "provisioningTime": TIME }, "sorInfoExpectInd": true }),
    )
    .await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (_, accept) = register(&mut gnb, &mut ue).await;
    assert!(accept.ies.get(iei::SOR_TRANSPARENT_CONTAINER).is_none());
}

/// A routing indicator update from the UDM reaches the registered UE in DL
/// NAS TRANSPORT, and the UE's acknowledgement in UL NAS TRANSPORT reaches
/// the UDM, which finds its MAC good.
#[tokio::test]
async fn ue_parameters_update_after_registration() {
    let core = Core::start("000000000000", 6).await;
    provision_am(
        &core,
        SUPI,
        json!({ "upuInfo": {
            "upuDataList": [{ "routingId": "12" }],
            "upuAckInd": true,
            "upuRegInd": false,
            "provisioningTime": TIME,
        } }),
    )
    .await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;

    let dl = gnb.downlink().await;
    let message = ue.read(&dl.nas);
    let GmmBody::DlNasTransport {
        payload_container_type: kind,
        payload_container: upu,
    } = message.body
    else {
        panic!("expected DL NAS TRANSPORT, got {message:?}")
    };
    assert_eq!(kind, payload_container_type::UE_PARAMETERS_UPDATE);
    let kausf = ue.kausf.unwrap();
    assert_eq!(upu[0], 0x02, "UPU header: ACK");
    let counter = u16::from_be_bytes([upu[17], upu[18]]);
    assert_eq!(&upu[19..], &[0x04, 0x00, 0x02, 0x21, 0xff], "routing indicator 12");
    assert_eq!(
        upu[1..17],
        kdf::upu_mac_iausf(&kausf, &upu[19..], counter),
        "UPU-MAC-IAUSF verifies"
    );

    let mut ack = vec![0x01];
    ack.extend_from_slice(&kdf::upu_mac_iue(&kausf, counter));
    let ul = GmmMessage::new(GmmBody::UlNasTransport {
        payload_container_type: payload_container_type::UE_PARAMETERS_UPDATE,
        payload_container: ack,
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ul);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    until_status(&core, SUPI, "ue-update-upu-data", "ACK_RECEIVED").await;
}
