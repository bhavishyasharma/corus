//! AMF overload control (TS 23.501 §5.19.5, TS 38.413 §8.7.6, §8.7.7) and
//! AMF status (§8.7.5): OVERLOAD START and STOP to the gNBs as the load
//! crosses the configured limit, REGISTRATION and SERVICE REJECT #22 with
//! the back-off timer T3346 meanwhile (TS 24.501 §5.3.9), and AMF STATUS
//! INDICATION when the AMF goes.

mod common;

use std::time::Duration;

use common::*;
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::security::header_type;
use corus_nas::types::{Guti, MobileIdentity, Ngksi, STmsi};
use corus_ngap::*;

/// TS 38.413 §9.3.1.105: reject non-emergency mobile originated data.
const REJECT_DATA: u8 = 0;
/// TS 24.501 §9.11.3.50 Service type: data.
const DATA: u8 = 1;
/// #22 Congestion.
const CONGESTION: u8 = 22;

/// A core whose AMF is overloaded from one registered UE on, and back
/// below it at none.
async fn core() -> Core {
    Core::start_with_amf_tweak(Box::new(|c| {
        c.overload.ue_limit = Some(1);
        c.overload.stop_percent = 100;
        c.overload.t3346 = 60;
    }))
    .await
}

fn guti_of(accept: &GmmMessage) -> Guti {
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!("no 5G-GUTI")
    };
    guti
}

/// T3346 of one minute, GPRS timer 2: 30 times 2 seconds (unit 0b000).
const ONE_MINUTE: [u8; 1] = [30];

#[tokio::test]
async fn overload_starts_and_stops_with_the_load() {
    let core = core().await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    assert_eq!(gnb.overload, None);

    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    gnb.until_overload(true).await;
    assert_eq!(gnb.overload, Some(REJECT_DATA));

    // A gNB that sets up meanwhile learns at once.
    let mut late = core.connect_gnb("gnb-2", 2).await;
    assert!(is_ng_setup_response(&late.ng_setup("001", "01").await));
    late.until_overload(true).await;

    // Another registration is turned away, with the back-off timer.
    let other = Ue::new(0);
    late.initial_ue_message(1, other.registration_request().encode().unwrap())
        .await;
    let reject = GmmMessage::decode(&late.downlink().await.nas).unwrap();
    assert_eq!(reject.body, GmmBody::RegistrationReject { cause: CONGESTION });
    assert_eq!(reject.ies.get(iei::T3346), Some(&ONE_MINUTE[..]));
    late.expect_release().await;

    // The UE leaves: the load is below the limit again.
    let request = GmmBody::DeregistrationRequestUeOriginating {
        deregistration_type: 0x01,
        ngksi: Ngksi { mapped: false, ksi: 0 },
        mobile_identity: MobileIdentity::Guti(guti_of(&accept)),
    };
    send_protected(&gnb, &mut ue, amf_id, RAN_ID, request).await;
    let downlink = gnb.downlink().await;
    assert_eq!(ue.read(&downlink.nas).body, GmmBody::DeregistrationAcceptUeOriginating);
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    gnb.until_overload(false).await;
    late.until_overload(false).await;
}

/// A UE-initiated SERVICE REQUEST for data is turned away while the AMF is
/// overloaded.
#[tokio::test]
async fn a_service_request_for_data_is_rejected_in_overload() {
    let core = core().await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    gnb.until_overload(true).await;
    let guti = guti_of(&accept);

    gnb.ue_context_release_request(amf_id, RAN_ID).await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    for _ in 0..200 {
        if core.amf.ue_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let request = GmmMessage::new(GmmBody::ServiceRequest {
        ngksi: Ngksi { mapped: false, ksi: 0 },
        service_type: DATA,
        s_tmsi: MobileIdentity::STmsi(STmsi {
            amf_set_id: guti.amf_set_id,
            amf_pointer: guti.amf_pointer,
            tmsi: guti.tmsi,
        }),
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED, &request);
    gnb.initial_ue_message(RAN_ID + 1, nas).await;
    let reject = ue.read(&gnb.downlink().await.nas);
    assert_eq!(reject.body, GmmBody::ServiceReject { cause: CONGESTION });
    assert_eq!(reject.ies.get(iei::T3346), Some(&ONE_MINUTE[..]));
}

/// The last worker of the AMF goes: its gNBs are told its GUAMI is
/// unavailable.
#[tokio::test]
async fn the_gnbs_learn_the_amf_is_gone() {
    let mut core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));

    core.restart_amf().await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_AMFStatusIndication(m),
        ..
    }) = gnb.recv().await
    else {
        panic!("not an AMF STATUS INDICATION")
    };
    use AMFStatusIndicationProtocolIEs_EntryValue as V;
    let V::Id_UnavailableGUAMIList(list) = &m.protocol_i_es.0[0].value;
    let guami = &list.0[0].guami;
    assert_eq!(guami.plmn_identity, plmn());
    assert_eq!(guami.amf_region_id.0.len(), 8);
}
