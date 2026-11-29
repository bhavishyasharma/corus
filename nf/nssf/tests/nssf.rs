//! The NSSF over HTTP/2, as the AMF uses it.

use corus_sbi::client::{ClientError, SbiClient};
use http::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const CONFIG: &str = r#"
[[slices]]
sst = 1
[[slices]]
sst = 1
sd = "000001"
tacs = [2]
"#;

async fn start() -> (String, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}", listener.local_addr().unwrap());
    let (stop, stopped) = oneshot::channel::<()>();
    let config = corus_nssf::Config::from_toml(CONFIG).unwrap();
    tokio::spawn(corus_nssf::serve(listener, config, async {
        let _ = stopped.await;
    }));
    (root, stop)
}

fn percent(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn tai(tac: &str) -> Value {
    json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": tac })
}

async fn select(root: &str, params: &[(&str, Value)]) -> Result<Value, ClientError> {
    let mut url = format!("{root}/nnssf-nsselection/v2/network-slice-information?nf-type=AMF&nf-id=amf-1");
    for (name, value) in params {
        url.push_str(&format!("&{name}={}", percent(&value.to_string())));
    }
    Ok(SbiClient::new()
        .unwrap()
        .get::<Value>(&url)
        .await?
        .body
        .unwrap_or_default())
}

#[tokio::test]
async fn selection_for_registration() {
    let (root, _stop) = start().await;
    let info = json!({
        "subscribedNssai": [
            { "subscribedSnssai": { "sst": 1 }, "defaultIndication": true },
            { "subscribedSnssai": { "sst": 1, "sd": "000001" } },
        ],
        "requestedNssai": [{ "sst": 1, "sd": "000001" }, { "sst": 2 }],
    });
    // TA 1: slice 1:000001 is not offered there; SST 2 not at all.
    let d = select(
        &root,
        &[
            ("slice-info-request-for-registration", info.clone()),
            ("tai", tai("000001")),
        ],
    )
    .await
    .unwrap();
    assert_eq!(
        d["allowedNssaiList"][0]["allowedSnssaiList"],
        json!([{ "allowedSnssai": { "sst": 1 } }]),
        "the default"
    );
    assert_eq!(d["rejectedNssaiInTa"], json!([{ "sst": 1, "sd": "000001" }]));
    assert_eq!(d["rejectedNssaiInPlmn"], json!([{ "sst": 2 }]));
    assert_eq!(d["configuredNssai"].as_array().unwrap().len(), 2);
    // TA 2.
    let d = select(
        &root,
        &[("slice-info-request-for-registration", info), ("tai", tai("000002"))],
    )
    .await
    .unwrap();
    assert_eq!(
        d["allowedNssaiList"][0]["allowedSnssaiList"],
        json!([{ "allowedSnssai": { "sst": 1, "sd": "000001" } }])
    );
}

#[tokio::test]
async fn availability_reports_and_pdu_sessions() {
    let (root, _stop) = start().await;
    let client = SbiClient::new().unwrap();
    // The AMF in TA 2 supports only SST 1 without an SD (and SST 9, which
    // the PLMN does not offer).
    let report = json!({
        "supportedNssaiAvailabilityData": [{
            "tai": tai("000002"),
            "supportedSnssaiList": [{ "sst": 1 }, { "sst": 9 }],
        }],
    });
    let url = format!("{root}/nnssf-nssaiavailability/v1/nssai-availability/amf-1");
    let authorized = client.put::<_, Value>(&url, &report).await.unwrap().body.unwrap();
    assert_eq!(
        authorized["authorizedNssaiAvailabilityData"],
        json!([{ "tai": tai("000002"), "supportedSnssaiList": [{ "sst": 1 }] }])
    );

    let session = |sd: Option<&str>| {
        let mut s = json!({ "sst": 1 });
        if let Some(sd) = sd {
            s["sd"] = json!(sd);
        }
        json!({ "sNssai": s, "roamingIndication": "NON_ROAMING" })
    };
    assert!(
        select(
            &root,
            &[
                ("slice-info-request-for-pdu-session", session(None)),
                ("tai", tai("000002"))
            ]
        )
        .await
        .is_ok()
    );
    let Err(ClientError::Problem(p)) = select(
        &root,
        &[
            ("slice-info-request-for-pdu-session", session(Some("000001"))),
            ("tai", tai("000002")),
        ],
    )
    .await
    else {
        panic!("expected 403")
    };
    assert_eq!(
        (p.status, p.cause()),
        (StatusCode::FORBIDDEN, Some("SNSSAI_NOT_SUPPORTED"))
    );

    // Without the report, the configuration alone.
    assert_eq!(
        client.delete::<Value>(&url).await.unwrap().status,
        StatusCode::NO_CONTENT
    );
    assert!(
        select(
            &root,
            &[
                ("slice-info-request-for-pdu-session", session(Some("000001"))),
                ("tai", tai("000002"))
            ]
        )
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn bad_requests() {
    let (root, _stop) = start().await;
    let client = SbiClient::new().unwrap();
    let Err(ClientError::Problem(p)) = client
        .get::<Value>(&format!(
            "{root}/nnssf-nsselection/v2/network-slice-information?nf-type=AMF"
        ))
        .await
    else {
        panic!("expected 400")
    };
    assert_eq!(p.cause(), Some("MANDATORY_QUERY_PARAM_MISSING"));
    let Err(ClientError::Problem(p)) = select(&root, &[]).await else {
        panic!("expected 400")
    };
    assert_eq!(p.cause(), Some("INVALID_QUERY_PARAM"));
}
