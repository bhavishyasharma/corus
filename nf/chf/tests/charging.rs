//! The CHF over HTTP/2, as the SMF uses it.

use std::sync::Arc;

use corus_chf::{Chf, Config};
use corus_sbi::client::{ClientError, SbiClient};
use http::{StatusCode, header};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const SUPI: &str = "imsi-001010000000001";

async fn start(config: &str) -> (String, Arc<Chf>, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}/nchf-convergedcharging/v3", listener.local_addr().unwrap());
    let (stop, stopped) = oneshot::channel::<()>();
    let (started, chf) = oneshot::channel();
    tokio::spawn(corus_chf::serve_with(
        listener,
        Config::from_toml(config).unwrap(),
        async {
            let _ = stopped.await;
        },
        move |c| {
            let _ = started.send(c);
        },
    ));
    (root, chf.await.unwrap(), stop)
}

/// A `ChargingDataRequest` with `used` octets (uplink, downlink) and, if
/// `request`, units asked for.
fn request(sequence: u64, used: Option<(u64, u64)>, ask: bool) -> Value {
    let mut unit = json!({ "ratingGroup": 1 });
    if ask {
        unit["requestedUnit"] = json!({});
    }
    if let Some((ul, dl)) = used {
        unit["usedUnitContainer"] = json!([{
            "localSequenceNumber": sequence,
            "uplinkVolume": ul,
            "downlinkVolume": dl,
            "totalVolume": ul + dl,
        }]);
    }
    json!({
        "subscriberIdentifier": SUPI,
        "nfConsumerIdentification": { "nodeFunctionality": "SMF" },
        "invocationTimeStamp": "2026-11-29T00:00:00Z",
        "invocationSequenceNumber": sequence,
        "chargingId": 7,
        "multipleUnitUsage": [unit],
        "pDUSessionChargingInformation": {
            "chargingId": 7,
            "pduSessionInformation": { "pduSessionID": 1, "dnnId": "internet" },
        },
    })
}

fn granted(response: &Value) -> Option<u64> {
    response["multipleUnitInformation"][0]["grantedUnit"]["totalVolume"].as_u64()
}

#[tokio::test]
async fn online_charging_grants_from_the_balance() {
    let (root, chf, _stop) = start("[online]\ngrant = \"10 MB\"\ndefault-balance = \"25 MB\"").await;
    let client = SbiClient::new().unwrap();
    let created = client
        .post::<_, Value>(&format!("{root}/chargingdata"), &request(0, None, true))
        .await
        .unwrap();
    assert_eq!(created.status, StatusCode::CREATED);
    let location = created.headers[header::LOCATION].to_str().unwrap().to_string();
    assert_eq!(granted(created.body.as_ref().unwrap()), Some(10_000_000));
    assert_eq!(chf.balance_of(SUPI), Some(15_000_000));

    let update = |sequence, used| {
        let (client, url) = (client.clone(), format!("{location}/update"));
        async move {
            client
                .post::<_, Value>(&url, &request(sequence, Some(used), true))
                .await
                .unwrap()
                .body
                .unwrap()
        }
    };
    // The grant used up: another 10 MB.
    assert_eq!(granted(&update(1, (2_000_000, 8_000_000)).await), Some(10_000_000));
    assert_eq!(chf.balance_of(SUPI), Some(5_000_000));
    // 4 MB of it used: the other 6 MB back, then a grant of what is left.
    assert_eq!(granted(&update(2, (0, 4_000_000)).await), Some(10_000_000));
    assert_eq!(chf.balance_of(SUPI), Some(1_000_000));
    // The grant and the rest of the balance used: nothing left to grant.
    let spent = update(3, (0, 11_000_000)).await;
    assert_eq!(granted(&spent), None);
    assert_eq!(spent["multipleUnitInformation"][0]["resultCode"], "QUOTA_LIMIT_REACHED");
    assert_eq!(
        spent["multipleUnitInformation"][0]["finalUnitIndication"]["finalUnitAction"],
        "TERMINATE"
    );
    assert_eq!(chf.balance_of(SUPI), Some(0));

    let released = client
        .post::<_, Value>(&format!("{location}/release"), &request(4, Some((0, 0)), false))
        .await
        .unwrap();
    assert_eq!(released.status, StatusCode::NO_CONTENT);
    assert_eq!(chf.session_count(), 0);
    let records = chf.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["subscriberIdentifier"], SUPI);
    assert_eq!(
        records[0]["listOfMultipleUnitUsage"][0],
        json!({ "ratingGroup": 1, "uplinkVolume": 2_000_000, "downlinkVolume": 23_000_000, "totalVolume": 25_000_000 })
    );
    let Err(ClientError::Problem(p)) = client
        .post::<_, Value>(&format!("{location}/update"), &request(5, None, true))
        .await
    else {
        panic!("expected 404")
    };
    assert_eq!(p.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn offline_charging_records_usage_to_the_cdr_file() {
    let file = std::env::temp_dir().join(format!("corus-chf-{}.jsonl", uuid_like()));
    let (root, chf, _stop) = start(&format!("cdr-file = {:?}", file.display().to_string())).await;
    let client = SbiClient::new().unwrap();
    let created = client
        .post::<_, Value>(&format!("{root}/chargingdata"), &request(0, None, true))
        .await
        .unwrap();
    let body = created.body.unwrap();
    assert_eq!(granted(&body), None);
    assert_eq!(
        body["multipleUnitInformation"][0]["resultCode"],
        "QUOTA_MANAGEMENT_NOT_APPLICABLE"
    );
    let location = created.headers[header::LOCATION].to_str().unwrap().to_string();
    client
        .post::<_, Value>(&format!("{location}/update"), &request(1, Some((100, 200)), false))
        .await
        .unwrap();
    client
        .post::<_, Value>(&format!("{location}/release"), &request(2, Some((10, 20)), false))
        .await
        .unwrap();
    assert_eq!(chf.balance_of(SUPI), None, "no balances offline");
    let text = std::fs::read_to_string(&file).unwrap();
    let _ = std::fs::remove_file(&file);
    let record: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    assert_eq!(record["recordType"], "chargingFunctionRecord");
    assert_eq!(record["listOfMultipleUnitUsage"][0]["totalVolume"], 330);
    assert_eq!(
        record["pDUSessionChargingInformation"]["pduSessionInformation"]["dnnId"],
        "internet"
    );
}

#[tokio::test]
async fn requests_need_their_mandatory_ies() {
    let (root, _chf, _stop) = start("").await;
    let mut bad = request(0, None, true);
    bad.as_object_mut().unwrap().remove("invocationSequenceNumber");
    let Err(ClientError::Problem(p)) = SbiClient::new()
        .unwrap()
        .post::<_, Value>(&format!("{root}/chargingdata"), &bad)
        .await
    else {
        panic!("expected 400")
    };
    assert_eq!(p.cause(), Some("MANDATORY_IE_MISSING"));
}

fn uuid_like() -> String {
    format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}

#[tokio::test]
async fn interim_reports_use_up_the_grant_and_release_returns_the_rest() {
    let (root, chf, _stop) = start("[online]\ngrant = \"10 MB\"\ndefault-balance = \"25 MB\"").await;
    let client = SbiClient::new().unwrap();
    let created = client
        .post::<_, Value>(&format!("{root}/chargingdata"), &request(0, None, true))
        .await
        .unwrap();
    let location = created.headers[header::LOCATION].to_str().unwrap().to_string();
    // A periodic report, no units asked for: it comes off the grant.
    client
        .post::<_, Value>(
            &format!("{location}/update"),
            &request(1, Some((1_000_000, 2_000_000)), false),
        )
        .await
        .unwrap();
    assert_eq!(chf.balance_of(SUPI), Some(15_000_000));
    // Released with 1 MB more: the 6 MB left of the grant go back.
    client
        .post::<_, Value>(&format!("{location}/release"), &request(2, Some((0, 1_000_000)), false))
        .await
        .unwrap();
    assert_eq!(chf.balance_of(SUPI), Some(21_000_000));
}
