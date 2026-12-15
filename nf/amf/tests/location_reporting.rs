//! Location reporting (TS 38.413 §8.12, TS 23.502 §4.10): while an event
//! subscription follows a connected UE's location or areas of interest,
//! the gNB reports each change of its serving cell, and the subscribers
//! hear of it without a handover.

mod common;

use std::time::Duration;

use axum::routing::post;
use common::*;
use corus_sbi::client::SbiClient;
use http::StatusCode;
use serde_json::{Value, json};
use tokio::sync::mpsc;

/// An NF that collects the AMF's event notifications.
async fn notified() -> (String, mpsc::UnboundedReceiver<Value>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let app = axum::Router::new().route(
        "/notify",
        post(move |axum::Json(body): axum::Json<Value>| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(body);
                StatusCode::NO_CONTENT
            }
        }),
    );
    let (l, root) = listener().await;
    tokio::spawn(async move { axum::serve(l, app).await });
    (format!("{root}/notify"), rx)
}

async fn next(rx: &mut mpsc::UnboundedReceiver<Value>) -> Value {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("a notification in time")
        .unwrap()
}

/// Until the gNB has the location reporting `event_type` asked of it.
async fn until_reporting(gnb: &mut Gnb, event_type: u8) {
    while gnb.location_reporting != Some(event_type) {
        // The control comes alone: a short wait for anything else.
        let _ = tokio::time::timeout(Duration::from_millis(50), gnb.recv()).await;
    }
}

#[tokio::test]
async fn cell_changes_reach_the_subscribers() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    assert_eq!(gnb.location_reporting, None, "nobody follows the UE");

    let (uri, mut rx) = notified().await;
    let subscription = json!({ "subscription": {
        "eventList": [
            { "type": "LOCATION_REPORT" },
            { "type": "PRESENCE_IN_AOI_REPORT", "areaList": [{ "presenceInfo": {
                "praId": "7",
                "trackingAreaList": [{ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "000002" }],
            } }] },
        ],
        "eventNotifyUri": uri,
        "notifyCorrelationId": "c1",
        "nfId": uuid::Uuid::new_v4().to_string(),
        "supi": SUPI,
    } });
    let client = SbiClient::new().unwrap();
    let url = format!("{}/namf-evts/v1/subscriptions", core.amf.sbi_api_root());
    let created = client.post::<_, Value>(&url, &subscription).await.unwrap();
    assert_eq!(created.status, StatusCode::CREATED);
    let location = created
        .headers
        .get(http::header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    // The gNB is asked to report changes of the serving cell.
    until_reporting(&mut gnb, 1).await;

    // A new cell in the same tracking area: a location report.
    gnb.location_report(amf_id, RAN_ID, 1, 0x42).await;
    let n = next(&mut rx).await;
    let report = &n["reportList"][0];
    assert_eq!(report["type"], "LOCATION_REPORT", "{n}");
    assert_eq!(report["location"]["nrLocation"]["ncgi"]["nrCellId"], "000000042");

    // Into tracking area 2, the area of interest: both.
    gnb.location_report(amf_id, RAN_ID, 2, 0x43).await;
    let n = next(&mut rx).await;
    let types: Vec<&str> = n["reportList"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["type"].as_str().unwrap())
        .collect();
    assert_eq!(types, ["LOCATION_REPORT", "PRESENCE_IN_AOI_REPORT"], "{n}");
    let area = &n["reportList"][1]["areaList"][0]["presenceInfo"];
    assert_eq!(area["praId"], "7");
    assert_eq!(area["presenceState"], "IN_AREA");

    // Unsubscribed: the gNB stops.
    client.delete::<Value>(&location).await.unwrap();
    until_reporting(&mut gnb, 3).await;
}

/// An area of interest that is neither an LADN nor tracking areas or NR
/// cells is refused.
#[tokio::test]
async fn an_area_by_pra_id_alone_is_refused() {
    let core = Core::start("000000000000", 6).await;
    let subscription = json!({ "subscription": {
        "eventList": [{ "type": "PRESENCE_IN_AOI_REPORT", "areaList": [{ "presenceInfo": { "praId": "7" } }] }],
        "eventNotifyUri": "http://127.0.0.1:9/notify",
        "notifyCorrelationId": "c1",
        "nfId": uuid::Uuid::new_v4().to_string(),
        "anyUE": true,
    } });
    let client = SbiClient::new().unwrap();
    // Until the AMF serves its SBI (its address known once it does).
    let refused = loop {
        let url = format!("{}/namf-evts/v1/subscriptions", core.amf.sbi_api_root());
        match client.post::<_, Value>(&url, &subscription).await {
            Err(corus_sbi::client::ClientError::Transport(_)) => tokio::time::sleep(Duration::from_millis(20)).await,
            other => break other,
        }
    };
    assert!(
        matches!(&refused, Err(corus_sbi::client::ClientError::Problem(p)) if p.status == StatusCode::BAD_REQUEST),
        "{refused:?}"
    );
}
