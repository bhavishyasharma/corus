//! Namf_Location (TS 29.518 §5.5): the UE's last known or current
//! location (ProvideLocationInfo), its position from an LMF
//! (ProvidePositioningInfo, with a stand-in LMF: corus has none), and the
//! cancellation of a deferred request at its LMF (CancelLocation).

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use http::{Method, StatusCode};
use serde_json::{Value, json};

/// An LMF that puts every UE at one point, and accepts deferred requests.
#[derive(Clone, Default)]
struct FakeLmf {
    root: String,
    /// The `InputData`s it got.
    asked: Arc<Mutex<Vec<Value>>>,
    /// The `CancelLocData`s it got.
    cancelled: Arc<Mutex<Vec<Value>>>,
}

impl FakeLmf {
    async fn start() -> Self {
        use axum::response::IntoResponse;
        use axum::routing::post;
        let (l, root) = listener().await;
        let lmf = FakeLmf {
            root,
            ..Default::default()
        };
        let (asked, cancelled) = (lmf.asked.clone(), lmf.cancelled.clone());
        let app = axum::Router::new()
            .route(
                "/nlmf-loc/v1/determine-location",
                post(move |axum::Json(input): axum::Json<Value>| async move {
                    asked.lock().unwrap().push(input.clone());
                    if input.get("ldrType").is_some() {
                        return StatusCode::NO_CONTENT.into_response();
                    }
                    axum::Json(json!({
                        "locationEstimate": {
                            "shape": "POINT",
                            "point": { "lat": 12.97, "lon": 77.59 },
                        },
                        "ageOfLocationEstimate": 0,
                        "ncgi": input["ncgi"],
                        // Not a ProvidePosInfo member.
                        "nrppaPeriodicInd": false,
                    }))
                    .into_response()
                }),
            )
            .route(
                "/nlmf-loc/v1/cancel-location",
                post(move |axum::Json(data): axum::Json<Value>| async move {
                    cancelled.lock().unwrap().push(data);
                    StatusCode::NO_CONTENT
                }),
            );
        tokio::spawn(async move { axum::serve(l, app).await });
        lmf
    }
}

fn loc_info() -> String {
    format!("/namf-loc/v1/{SUPI}/provide-loc-info")
}

fn pos_info() -> String {
    format!("/namf-loc/v1/{SUPI}/provide-pos-info")
}

fn positioning(lcs_location: &str) -> Option<Value> {
    Some(json!({
        "lcsClientType": "VALUE_ADDED_SERVICES",
        "lcsLocation": lcs_location,
        "lcsQoS": { "hAccuracy": 50.0, "responseTime": "LOW_DELAY" },
        "priority": "NORMAL_PRIORITY",
    }))
}

#[tokio::test]
async fn the_last_known_location() {
    let core = Core::start_with_amf_tweak(Box::new(|c| c.time_zone = Some("+05:30".into()))).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    register(&mut gnb, &mut ue).await;

    let request = json!({ "req5gsLoc": true, "reqRatType": true, "reqTimeZone": true });
    let (status, info) = ask_amf(&core, Method::POST, &loc_info(), Some(request)).await;
    assert_eq!(status, StatusCode::OK, "{info}");
    let nr = &info["location"]["nrLocation"];
    assert_eq!(nr["tai"]["tac"], "000001");
    assert_eq!(nr["tai"]["plmnId"], json!({ "mcc": "001", "mnc": "01" }));
    assert_eq!(nr["ageOfLocationInformation"], 0);
    assert!(nr["ueLocationTimestamp"].is_string());
    assert_eq!(info["currentLoc"], false);
    assert_eq!(info["ratType"], "NR");
    assert_eq!(info["timezone"], "+05:30");
    assert_eq!(gnb.location_reporting, None, "the gNB was not asked");
}

#[tokio::test]
async fn a_connected_ues_current_location_comes_from_its_gnb() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;

    let root = core.amf.sbi_api_root();
    let asked =
        tokio::spawn(
            async move { ask_at(root, Method::POST, &loc_info(), Some(json!({ "reqCurrentLoc": true }))).await },
        );
    // A direct report is asked for.
    let asking = async {
        while gnb.location_reporting != Some(corus_ngap::EventType::DIRECT) {
            let _ = tokio::time::timeout(Duration::from_millis(50), gnb.recv()).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), asking)
        .await
        .expect("a direct location report asked of the gNB");
    assert!(!asked.is_finished(), "no answer before the gNB reports");
    gnb.location_report(amf_id, RAN_ID, 1, 0x123).await;

    let (status, info) = tokio::time::timeout(Duration::from_secs(5), asked)
        .await
        .expect("an answer once the gNB reported")
        .unwrap();
    assert_eq!(status, StatusCode::OK, "{info}");
    assert_eq!(info["currentLoc"], true);
    assert_eq!(info["location"]["nrLocation"]["ncgi"]["nrCellId"], "000000123");
}

#[tokio::test]
async fn an_idle_ues_current_location_comes_from_paging() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let accept = register_then_idle(&mut gnb, &mut ue).await;

    let root = core.amf.sbi_api_root();
    let asked = tokio::spawn(async move {
        let request = json!({ "reqCurrentLoc": true, "req5gsLoc": true });
        ask_at(root, Method::POST, &loc_info(), Some(request)).await
    });
    expect_paging(&mut gnb).await;
    answer_paging(&mut gnb, &mut ue, &accept).await;

    let (status, info) = tokio::time::timeout(Duration::from_secs(5), asked)
        .await
        .expect("an answer once connected")
        .unwrap();
    assert_eq!(status, StatusCode::OK, "{info}");
    assert_eq!(info["currentLoc"], true);
    assert_eq!(info["location"]["nrLocation"]["tai"]["tac"], "000001");
}

#[tokio::test]
async fn an_unreachable_ue_has_only_its_last_known_location() {
    let core = Core::start_with_amf_tweak(Box::new(|c| c.timers.t3513 = 1)).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    register_then_idle(&mut gnb, &mut ue).await;

    let request = json!({ "reqCurrentLoc": true });
    let (status, info) = ask_amf(&core, Method::POST, &loc_info(), Some(request)).await;
    assert_eq!(status, StatusCode::OK, "{info}");
    assert_eq!(info["currentLoc"], false);
    assert_eq!(info["location"]["nrLocation"]["tai"]["tac"], "000001");
}

#[tokio::test]
async fn the_lmf_positions_the_ue() {
    let lmf = FakeLmf::start().await;
    let root = lmf.root.clone();
    let core = Core::start_with_amf_tweak(Box::new(move |c| c.lmf.api_root = Some(root))).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    register(&mut gnb, &mut ue).await;

    let (status, info) = ask_amf(&core, Method::POST, &pos_info(), positioning("CURRENT_LOCATION")).await;
    assert_eq!(status, StatusCode::OK, "{info}");
    assert_eq!(info["locationEstimate"]["shape"], "POINT");
    assert_eq!(info["locationEstimate"]["point"]["lat"], 12.97);
    assert!(info["ncgi"]["nrCellId"].is_string(), "{info}");
    assert!(
        info.get("nrppaPeriodicInd").is_none(),
        "only ProvidePosInfo members: {info}"
    );

    let input = lmf.asked.lock().unwrap()[0].clone();
    assert_eq!(input["supi"], SUPI);
    assert_eq!(input["externalClientType"], "VALUE_ADDED_SERVICES");
    assert_eq!(input["locationQoS"]["hAccuracy"], 50.0);
    assert_eq!(input["priority"], "NORMAL_PRIORITY");
    assert_eq!(input["amfId"], core.amf.nf_instance_id.to_string());
    assert!(input["correlationID"].is_string());
    assert_eq!(input["ncgi"]["plmnId"], json!({ "mcc": "001", "mnc": "01" }));
    assert!(input.get("lcsLocation").is_none(), "not an InputData member");
}

#[tokio::test]
async fn an_idle_ue_is_paged_to_be_positioned() {
    let lmf = FakeLmf::start().await;
    let root = lmf.root.clone();
    let core = Core::start_with_amf_tweak(Box::new(move |c| c.lmf.api_root = Some(root))).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let accept = register_then_idle(&mut gnb, &mut ue).await;

    let root = core.amf.sbi_api_root();
    let asked =
        tokio::spawn(async move { ask_at(root, Method::POST, &pos_info(), positioning("CURRENT_LOCATION")).await });
    expect_paging(&mut gnb).await;
    assert!(lmf.asked.lock().unwrap().is_empty(), "the LMF waits for the UE");
    answer_paging(&mut gnb, &mut ue, &accept).await;

    let (status, info) = tokio::time::timeout(Duration::from_secs(5), asked)
        .await
        .expect("an answer once connected")
        .unwrap();
    assert_eq!(status, StatusCode::OK, "{info}");
    assert_eq!(info["locationEstimate"]["shape"], "POINT");
}

#[tokio::test]
async fn an_unreachable_ue_is_not_positioned() {
    let lmf = FakeLmf::start().await;
    let root = lmf.root.clone();
    let core = Core::start_with_amf_tweak(Box::new(move |c| {
        c.lmf.api_root = Some(root);
        c.timers.t3513 = 1;
    }))
    .await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    register_then_idle(&mut gnb, &mut ue).await;

    let (status, body) = ask_amf(&core, Method::POST, &pos_info(), positioning("CURRENT_LOCATION")).await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT, "{body}");
    assert_eq!(body["cause"], "UE_NOT_REACHABLE");
    // Or its last known cell, if that will do.
    let (status, info) = ask_amf(
        &core,
        Method::POST,
        &pos_info(),
        positioning("CURRENT_OR_LAST_KNOWN_LOCATION"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{info}");
    assert!(info["ncgi"]["nrCellId"].is_string(), "{info}");
    assert!(lmf.asked.lock().unwrap().is_empty());
}

#[tokio::test]
async fn without_an_lmf_positioning_fails() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    register(&mut gnb, &mut ue).await;

    let (status, body) = ask_amf(&core, Method::POST, &pos_info(), positioning("CURRENT_LOCATION")).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["cause"], "POSITIONING_FAILED");
}

#[tokio::test]
async fn a_deferred_request_is_cancelled_at_its_lmf() {
    let lmf = FakeLmf::start().await;
    let root = lmf.root.clone();
    let core = Core::start_with_amf_tweak(Box::new(move |c| c.lmf.api_root = Some(root))).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    register(&mut gnb, &mut ue).await;

    let mut request = positioning("CURRENT_LOCATION").unwrap();
    request["ldrType"] = json!("PERIODIC");
    request["ldrReference"] = json!("0a1b");
    request["hgmlcCallBackURI"] = json!("http://gmlc.example/events");
    request["periodicEventInfo"] = json!({ "reportingAmount": 3, "reportingInterval": 60 });
    let (status, body) = ask_amf(&core, Method::POST, &pos_info(), Some(request)).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let input = lmf.asked.lock().unwrap()[0].clone();
    assert_eq!(input["ldrReference"], "0a1b");
    assert_eq!(input["hgmlcCallBackURI"], "http://gmlc.example/events");
    assert_eq!(input["periodicEventInfo"]["reportingAmount"], 3);

    let cancel = json!({
        "supi": SUPI,
        "hgmlcCallBackURI": "http://gmlc.example/events",
        "ldrReference": "0a1b",
    });
    let path = format!("/namf-loc/v1/{SUPI}/cancel-pos-info");
    let (status, body) = ask_amf(&core, Method::POST, &path, Some(cancel)).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let cancelled = lmf.cancelled.lock().unwrap().clone();
    assert_eq!(
        cancelled,
        vec![json!({ "hgmlcCallBackURI": "http://gmlc.example/events", "ldrReference": "0a1b" })]
    );
}

#[tokio::test]
async fn deferred_location_for_ue_availability_is_refused() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut request = positioning("CURRENT_LOCATION").unwrap();
    request["ldrType"] = json!("UE_AVAILABLE");
    let (status, body) = ask_amf(&core, Method::POST, &pos_info(), Some(request)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}
