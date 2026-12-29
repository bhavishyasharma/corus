//! Nudm_MT (TS 29.503 §5.8), end to end: the UDM asks the AMF it has
//! registered for the UE about it (Namf_MT, Namf_EventExposure,
//! Namf_Location).

mod common;

use std::time::Duration;

use common::*;
use corus_sbi::client::SbiClient;
use http::{Method, StatusCode};
use serde_json::{Value, json};

async fn udm(core: &Core) -> String {
    corus_sbi::nrf::NrfClient::new(SbiClient::new().unwrap(), &core.nrf.api_root)
        .discover_api_root("UDM", "HSS", "nudm-mt")
        .await
        .unwrap()
        .expect("the UDM")
}

async fn info(udm: &str, fields: &str) -> (StatusCode, Value) {
    let path = format!("/nudm-mt/v1/{SUPI}?fields={fields}");
    ask_at(udm.to_string(), Method::GET, &path, None).await
}

async fn locate(udm: String, request: Value) -> (StatusCode, Value) {
    let path = format!("/nudm-mt/v1/{SUPI}/loc-info/provide-loc-info");
    ask_at(udm, Method::POST, &path, Some(request)).await
}

#[tokio::test]
async fn a_connected_ue() {
    let core = Core::start_with_amf_tweak(Box::new(|c| {
        c.ims_voice_over_ps = true;
        c.time_zone = Some("+05:30".into());
    }))
    .await;
    let udm = udm(&core).await;
    let (status, state) = info(&udm, "userState").await;
    assert_eq!(
        (status, state),
        (StatusCode::OK, json!({ "userState": "DEREGISTERED" }))
    );

    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    register(&mut gnb, &mut ue).await;

    let (status, ue_info) = info(&udm, "tadsInfo,userState,5gSrvccInfo").await;
    assert_eq!(status, StatusCode::OK, "{ue_info}");
    assert_eq!(
        ue_info,
        json!({
            "tadsInfo": { "supportVoPS": true, "accessType": "3GPP_ACCESS", "ratType": "NR" },
            "userState": "CONNECTED_REACHABLE_FOR_PAGING",
            "5gSrvccInfo": { "ue5GSrvccCapability": false },
        })
    );

    let request = json!({ "req5gsLoc": true, "reqRatType": true, "reqTimeZone": true, "supportedFeatures": "1" });
    let (status, at) = locate(udm, request).await;
    assert_eq!(status, StatusCode::OK, "{at}");
    let plmn = json!({ "mcc": "001", "mnc": "01" });
    assert_eq!(at["vPlmnId"], plmn);
    assert_eq!(at["amfInstanceId"], core.amf.nf_instance_id.to_string());
    assert_eq!(at["tai"], json!({ "plmnId": plmn, "tac": "000001" }));
    assert_eq!(at["ncgi"]["plmnId"], plmn);
    assert_eq!(at["locationAge"], 0);
    assert_eq!(at["currentLoc"], false);
    assert_eq!(at["ratType"], "NR");
    assert_eq!(at["timezone"], "+05:30");
    assert_eq!(at["supportedFeatures"], "0");
}

#[tokio::test]
async fn an_idle_ue_is_paged_for_its_current_location() {
    let core = Core::start("000000000000", 6).await;
    let udm = udm(&core).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let accept = register_then_idle(&mut gnb, &mut ue).await;

    let (status, ue_info) = info(&udm, "tadsInfo,userState").await;
    assert_eq!(status, StatusCode::OK, "{ue_info}");
    assert!(ue_info["tadsInfo"]["lastActTime"].is_string(), "{ue_info}");
    assert_eq!(ue_info["userState"], "CONNECTED_REACHABLE_FOR_PAGING");

    let request = json!({ "req5gsLoc": true, "reqCurrentLoc": true });
    let located = tokio::spawn(locate(udm, request));
    expect_paging(&mut gnb).await;
    answer_paging(&mut gnb, &mut ue, &accept).await;
    let (status, at) = tokio::time::timeout(Duration::from_secs(5), located)
        .await
        .expect("an answer once the UE is found")
        .unwrap();
    assert_eq!(status, StatusCode::OK, "{at}");
    assert_eq!(at["currentLoc"], true);
    assert_eq!(at["tai"]["tac"], "000001");
}
