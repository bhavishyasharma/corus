//! The AMF's NF profile at the NRF: `amfInfo` (TS 29.510 §6.1.6.2.11),
//! by which NFs and other AMFs discover it.

mod common;

use std::time::Duration;

use common::*;
use serde_json::Value;

/// `query` percent-encoded for a URI.
fn enc(query: &str) -> String {
    query
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'=' | b'&' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// The AMFs the NRF finds with `extra` query parameters.
async fn discover(core: &Core, extra: &str) -> Vec<Value> {
    let url = format!(
        "{}/nnrf-disc/v1/nf-instances?{}",
        core.nrf.api_root,
        enc(&format!("target-nf-type=AMF&requester-nf-type=SMF{extra}"))
    );
    let result: Value = corus_sbi::client::SbiClient::new()
        .unwrap()
        .get(&url)
        .await
        .unwrap()
        .body
        .unwrap();
    result["nfInstances"].as_array().cloned().unwrap_or_default()
}

#[tokio::test]
async fn the_amf_is_discovered_by_guami_tai_and_set() {
    let core = Core::start("000000000000", 6).await;
    let mut found = Vec::new();
    for _ in 0..100 {
        found = discover(&core, "").await;
        if !found.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let profile = found
        .iter()
        .find(|p| p["nfInstanceId"] == core.amf.nf_instance_id.to_string())
        .expect("the AMF is registered");
    let info = &profile["amfInfo"];
    assert_eq!(info["amfSetId"], "001");
    assert_eq!(info["amfRegionId"], "01");
    assert_eq!(info["guamiList"][0]["amfId"], "010040");
    assert_eq!(info["taiList"][0]["tac"], "000001");
    assert_eq!(
        info["n2InterfaceAmfInfo"]["ipv4EndpointAddress"][0],
        core.amf.config.n2.bind.ip().to_string()
    );
    assert!(
        info["amfEvents"]
            .as_array()
            .unwrap()
            .contains(&"LOCATION_REPORT".into())
    );

    let is_found = |list: Vec<Value>| list.iter().any(|p| p["nfInstanceId"] == profile["nfInstanceId"]);
    let guami = r#"&guami={"plmnId":{"mcc":"001","mnc":"01"},"amfId":"010040"}"#;
    assert!(is_found(discover(&core, guami).await));
    let other = r#"&guami={"plmnId":{"mcc":"001","mnc":"01"},"amfId":"010080"}"#;
    assert!(!is_found(discover(&core, other).await));
    let tai = r#"&tai={"plmnId":{"mcc":"001","mnc":"01"},"tac":"000001"}"#;
    assert!(is_found(discover(&core, tai).await));
    let elsewhere = r#"&tai={"plmnId":{"mcc":"001","mnc":"01"},"tac":"000007"}"#;
    assert!(!is_found(discover(&core, elsewhere).await));
    assert!(is_found(discover(&core, "&amf-region-id=01&amf-set-id=001").await));
    assert!(!is_found(discover(&core, "&amf-set-id=002").await));
}

/// Its AMF Set (TS 23.003 §28.12; ADR 0024): in `nfSetIdList`, by which
/// the NRF finds it, and in `nfSetRecoveryTimeList` with the set's recovery
/// time, which the first AMF of the set kept in the set's realm of the
/// UDSF (TS 23.527 §6.2.3).
#[tokio::test]
async fn the_amf_names_its_set_and_the_sets_recovery_time() {
    let core = Core::start_with_udsf().await;
    let set = "set001-region01.amfset.5gc.mnc001.mcc001";
    let mut profile = Value::Null;
    for _ in 0..200 {
        let found = discover(&core, &format!("&target-nf-set-id={set}")).await;
        if let Some(p) = found
            .into_iter()
            .find(|p| p["nfInstanceId"] == core.amf.nf_instance_id.to_string())
            && p["nfSetRecoveryTimeList"].is_object()
        {
            profile = p;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(profile["nfSetIdList"], serde_json::json!([set]), "{profile}");
    assert!(
        discover(&core, "&target-nf-set-id=set002-region01.amfset.5gc.mnc001.mcc001")
            .await
            .is_empty()
    );

    let client = corus_sbi::client::SbiClient::new().unwrap();
    let nrf = corus_sbi::nrf::NrfClient::new(client.clone(), &core.nrf.api_root);
    let udsf = nrf.discover_api_root("UDSF", "AMF", "nudsf-dr").await.unwrap().unwrap();
    let (status, headers, body) = client
        .send_bytes(
            http::Method::GET,
            &format!("{udsf}/nudsf-dr/v1/amf-set-01-001/amf-set/records/set"),
            None,
            &[],
        )
        .await
        .unwrap();
    assert!(status.is_success(), "{status}");
    let content_type = headers[http::header::CONTENT_TYPE].to_str().unwrap();
    let parts = corus_sbi::multipart::decode_mixed(content_type, &body).unwrap();
    let block: Value = serde_json::from_slice(&parts.iter().find(|p| p.content_id == "set").unwrap().body).unwrap();
    let kept = chrono::DateTime::parse_from_rfc3339(block["recoveryTime"].as_str().unwrap()).unwrap();
    let announced =
        chrono::DateTime::parse_from_rfc3339(profile["nfSetRecoveryTimeList"][set].as_str().unwrap()).unwrap();
    assert_eq!(kept, announced);
}
