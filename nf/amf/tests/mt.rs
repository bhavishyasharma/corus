//! Namf_MT (TS 29.518 §5.4): EnableUEReachability pages a UE in CM-IDLE
//! and answers once it is connected, or that it is not reachable; and
//! ProvideDomainSelectionInfo tells whether IMS voice over PS is supported
//! and when an idle UE was last active.

mod common;

use std::time::Duration;

use common::*;
use corus_crypto::nas::Direction;
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::security::header_type;
use corus_nas::types::{MobileIdentity, Ngksi, STmsi};
use corus_ngap::{InitiatingMessage, InitiatingMessageValue, NGAP_PDU};
use corus_sbi::client::SbiClient;
use serde_json::{Value, json};

/// A request to the AMF: its status and body.
async fn ask(core: &Core, method: http::Method, path: &str, body: Option<Value>) -> (http::StatusCode, Value) {
    let (status, _, body) = SbiClient::new()
        .unwrap()
        .send_raw(
            method,
            &format!("{}{path}", core.amf.sbi_api_root()),
            body.map(|b| ("application/json", serde_json::to_vec(&b).unwrap())),
            &[],
        )
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

fn reachind() -> String {
    format!("/namf-mt/v1/ue-contexts/{SUPI}/ue-reachind")
}

async fn enable_reachability(core: &Core) -> (http::StatusCode, Value) {
    ask(
        core,
        http::Method::PUT,
        &reachind(),
        Some(json!({ "reachability": "REACHABLE" })),
    )
    .await
}

/// A SERVICE REQUEST answering paging, its full message ciphered in the NAS
/// message container.
fn service_request(ue: &mut Ue, s_tmsi: STmsi) -> Vec<u8> {
    let body = GmmBody::ServiceRequest {
        ngksi: Ngksi { mapped: false, ksi: 0 },
        service_type: 2,
        s_tmsi: MobileIdentity::STmsi(s_tmsi),
    };
    let mut container = GmmMessage::new(body.clone()).encode().unwrap();
    let keys = ue.keys.as_ref().unwrap();
    keys.ciphering
        .apply(&keys.k_nas_enc, ue.ul_count, 1, Direction::Uplink, &mut container)
        .unwrap();
    let mut outer = GmmMessage::new(body);
    outer.ies.set(iei::NAS_MESSAGE_CONTAINER, container).unwrap();
    ue.protect(header_type::INTEGRITY_PROTECTED, &outer)
}

fn s_tmsi(accept: &GmmMessage) -> STmsi {
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!("no 5G-GUTI")
    };
    STmsi {
        amf_set_id: guti.amf_set_id,
        amf_pointer: guti.amf_pointer,
        tmsi: guti.tmsi,
    }
}

/// Registered, then released by the gNB: in CM-IDLE.
async fn idle(gnb: &mut Gnb, ue: &mut Ue) -> GmmMessage {
    let (amf_id, accept) = register(gnb, ue).await;
    gnb.ue_context_release_request(amf_id, RAN_ID).await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    accept
}

async fn expect_paging(gnb: &mut Gnb) {
    match gnb.recv().await {
        NGAP_PDU::InitiatingMessage(InitiatingMessage {
            value: InitiatingMessageValue::Id_Paging(_),
            ..
        }) => {}
        other => panic!("expected PAGING, got {other:?}"),
    }
}

#[tokio::test]
async fn a_connected_ue_is_reachable_at_once() {
    let core = Core::start_with_amf_tweak(Box::new(|c| c.ims_voice_over_ps = true)).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    register(&mut gnb, &mut ue).await;

    let (status, body) = enable_reachability(&core).await;
    assert_eq!(status, http::StatusCode::OK, "{body}");
    assert_eq!(body, json!({ "reachability": "REACHABLE" }));

    let path = format!("/namf-mt/v1/ue-contexts/{SUPI}?info-class=TADS");
    let (status, info) = ask(&core, http::Method::GET, &path, None).await;
    assert_eq!(status, http::StatusCode::OK, "{info}");
    assert_eq!(info["supportVoPS"], true);
    assert_eq!(info["accessType"], "3GPP_ACCESS");
    assert_eq!(info["ratType"], "NR");
    assert!(info.get("lastActTime").is_none(), "connected: {info}");
}

#[tokio::test]
async fn an_idle_ue_is_paged_until_it_answers() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let accept = idle(&mut gnb, &mut ue).await;

    // Idle: when it was last active.
    let (status, info) = ask(
        &core,
        http::Method::GET,
        &format!("/namf-mt/v1/ue-contexts/{SUPI}"),
        None,
    )
    .await;
    assert_eq!(status, http::StatusCode::OK, "{info}");
    assert_eq!(info["supportVoPS"], false);
    let last: chrono::DateTime<chrono::Utc> = info["lastActTime"].as_str().unwrap().parse().unwrap();
    assert!(chrono::Utc::now() - last < chrono::TimeDelta::seconds(10));

    let amf = core.amf.clone();
    let reached = tokio::spawn(async move {
        let (status, _, body) = SbiClient::new()
            .unwrap()
            .send_raw(
                http::Method::PUT,
                &format!("{}{}", amf.sbi_api_root(), reachind()),
                Some((
                    "application/json",
                    serde_json::to_vec(&json!({ "reachability": "REACHABLE" })).unwrap(),
                )),
                &[],
            )
            .await
            .unwrap();
        (status, serde_json::from_slice::<Value>(&body).unwrap())
    });
    expect_paging(&mut gnb).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!reached.is_finished(), "no answer before the UE is back");

    let nas = service_request(&mut ue, s_tmsi(&accept));
    gnb.initial_ue_message(RAN_ID + 1, nas).await;
    let setup = gnb.downlink().await;
    assert!(setup.kgnb.is_some(), "an initial context setup");
    assert_eq!(ue.read(&setup.nas).body, GmmBody::ServiceAccept);
    gnb.initial_context_setup_response(setup.amf_ue_ngap_id, RAN_ID + 1)
        .await;

    let (status, body) = tokio::time::timeout(Duration::from_secs(5), reached)
        .await
        .expect("an answer once connected")
        .unwrap();
    assert_eq!(status, http::StatusCode::OK, "{body}");
    assert_eq!(body["reachability"], "REACHABLE");
}

#[tokio::test]
async fn an_idle_ue_that_does_not_answer_is_not_reachable() {
    let core = Core::start_with_amf_tweak(Box::new(|c| c.timers.t3513 = 1)).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    idle(&mut gnb, &mut ue).await;

    let (status, body) = enable_reachability(&core).await;
    assert_eq!(status, http::StatusCode::GATEWAY_TIMEOUT, "{body}");
    assert_eq!(body["cause"], "UE_NOT_REACHABLE");
}

#[tokio::test]
async fn an_unknown_ue_has_no_context() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let (status, body) = enable_reachability(&core).await;
    assert_eq!(status, http::StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["cause"], "CONTEXT_NOT_FOUND");
    let path = format!("/namf-mt/v1/ue-contexts/{SUPI}?info-class=OTHER");
    let (status, _) = ask(&core, http::Method::GET, &path, None).await;
    assert_eq!(status, http::StatusCode::BAD_REQUEST);
}
