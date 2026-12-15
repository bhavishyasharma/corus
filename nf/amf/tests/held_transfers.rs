//! N1N2 message transfers for a UE in CM-IDLE (TS 23.502 §4.2.3.3): held
//! while the UE is paged and delivered once it is connected.

mod common;

use common::*;
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::gsm::{GsmBody, GsmMessage};
use corus_nas::security::header_type;
use corus_nas::types::{MobileIdentity, Ngksi, STmsi};
use corus_ngap::*;
use corus_sbi::multipart::{NAS, Part};
use serde_json::{Value, json};

/// An N1 SM message for a UE in CM-IDLE is not dropped: the UE is paged,
/// and gets it once its Service Request has brought it back.
#[tokio::test]
async fn an_n1_message_waits_for_the_paged_ue() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!()
    };
    gnb.ue_context_release_request(amf_id, RAN_ID).await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    for _ in 0..200 {
        if core.amf.ue_count() == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    // As from an SMF: a 5GSM STATUS for PDU session 5.
    let n1 = GsmMessage::new(5, 0, GsmBody::Status { cause: 111 }).encode().unwrap();
    let data = json!({
        "pduSessionId": 5,
        "n1MessageContainer": { "n1MessageClass": "SM", "n1MessageContent": { "contentId": "n1" } },
    });
    let response = corus_sbi::client::SbiClient::new()
        .unwrap()
        .send_multipart::<_, Value>(
            http::Method::POST,
            &format!(
                "{}/namf-comm/v1/ue-contexts/{SUPI}/n1-n2-messages",
                core.amf.sbi_api_root()
            ),
            &data,
            &[Part::new("n1", NAS, n1.clone())],
        )
        .await
        .unwrap();
    assert_eq!(response.body.unwrap().json["cause"], "ATTEMPTING_TO_REACH_UE");
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_Paging(_),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected paging")
    };

    let request = GmmMessage::new(GmmBody::ServiceRequest {
        ngksi: Ngksi { mapped: false, ksi: 0 },
        service_type: 2,
        s_tmsi: MobileIdentity::STmsi(STmsi {
            amf_set_id: guti.amf_set_id,
            amf_pointer: guti.amf_pointer,
            tmsi: guti.tmsi,
        }),
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED, &request);
    gnb.initial_ue_message(RAN_ID + 1, nas).await;
    let ics = gnb.downlink().await;
    assert_eq!(ue.read(&ics.nas).body, GmmBody::ServiceAccept);
    gnb.initial_context_setup_response(ics.amf_ue_ngap_id, RAN_ID + 1).await;

    // A paged UE gets a new 5G-GUTI; the held message comes too.
    let mut delivered = None;
    for _ in 0..2 {
        let dl = ue.read(&gnb.downlink().await.nas);
        if let GmmBody::DlNasTransport { payload_container, .. } = dl.body {
            assert_eq!(dl.ies.get(iei::PDU_SESSION_ID), Some(&[5][..]));
            delivered = Some(payload_container);
        }
    }
    assert_eq!(delivered, Some(n1));
}
