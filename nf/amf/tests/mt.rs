//! Namf_MT (TS 29.518 §5.4): EnableUEReachability pages a UE in CM-IDLE
//! and answers once it is connected, or that it is not reachable; and
//! ProvideDomainSelectionInfo tells whether IMS voice over PS is supported
//! and when an idle UE was last active.

mod common;

use std::time::Duration;

use common::*;
use http::Method;
use serde_json::{Value, json};

fn reachind() -> String {
    format!("/namf-mt/v1/ue-contexts/{SUPI}/ue-reachind")
}

fn reachable() -> Option<Value> {
    Some(json!({ "reachability": "REACHABLE" }))
}

#[tokio::test]
async fn a_connected_ue_is_reachable_at_once() {
    let core = Core::start_with_amf_tweak(Box::new(|c| c.ims_voice_over_ps = true)).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    register(&mut gnb, &mut ue).await;

    let (status, body) = ask_amf(&core, Method::PUT, &reachind(), reachable()).await;
    assert_eq!(status, http::StatusCode::OK, "{body}");
    assert_eq!(body, json!({ "reachability": "REACHABLE" }));

    let path = format!("/namf-mt/v1/ue-contexts/{SUPI}?info-class=TADS");
    let (status, info) = ask_amf(&core, Method::GET, &path, None).await;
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
    let accept = register_then_idle(&mut gnb, &mut ue).await;

    // Idle: when it was last active.
    let path = format!("/namf-mt/v1/ue-contexts/{SUPI}");
    let (status, info) = ask_amf(&core, Method::GET, &path, None).await;
    assert_eq!(status, http::StatusCode::OK, "{info}");
    assert_eq!(info["supportVoPS"], false);
    let last: chrono::DateTime<chrono::Utc> = info["lastActTime"].as_str().unwrap().parse().unwrap();
    assert!(chrono::Utc::now() - last < chrono::TimeDelta::seconds(10));

    let root = core.amf.sbi_api_root();
    let reached = tokio::spawn(async move { ask_at(root, Method::PUT, &reachind(), reachable()).await });
    expect_paging(&mut gnb).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!reached.is_finished(), "no answer before the UE is back");

    answer_paging(&mut gnb, &mut ue, &accept).await;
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
    register_then_idle(&mut gnb, &mut ue).await;

    let (status, body) = ask_amf(&core, Method::PUT, &reachind(), reachable()).await;
    assert_eq!(status, http::StatusCode::GATEWAY_TIMEOUT, "{body}");
    assert_eq!(body["cause"], "UE_NOT_REACHABLE");
}

#[tokio::test]
async fn an_unknown_ue_has_no_context() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let (status, body) = ask_amf(&core, Method::PUT, &reachind(), reachable()).await;
    assert_eq!(status, http::StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["cause"], "CONTEXT_NOT_FOUND");
    let path = format!("/namf-mt/v1/ue-contexts/{SUPI}?info-class=OTHER");
    let (status, _) = ask_amf(&core, Method::GET, &path, None).await;
    assert_eq!(status, http::StatusCode::BAD_REQUEST);
}
