//! NF status subscriptions and notifications (TS 29.510 §5.2.2.5–§5.2.2.7)
//! against a running NRF, with a subscriber's callback server.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use corus_nrf::Config;
use corus_sbi::client::{ClientError, SbiClient};
use http::{Method, StatusCode, header};
use serde_json::{Value, json};
use tokio::net::TcpListener;

const SMF: &str = "0b9b1f3c-6f6e-4b3a-9c51-2a7d5c3e8f10";
const UDM: &str = "33333333-3333-4333-8333-333333333333";

type Received = Arc<Mutex<Vec<Value>>>;

/// A subscriber's callback: keeps what it is sent; 404 for `/unknown`.
async fn subscriber() -> (String, Received) {
    let received: Received = Arc::default();
    async fn keep(State(r): State<Received>, axum::Json(n): axum::Json<Value>) -> StatusCode {
        r.lock().unwrap().push(n);
        StatusCode::NO_CONTENT
    }
    let router = axum::Router::new()
        .route("/notify", axum::routing::post(keep))
        .route("/unknown", axum::routing::post(|| async { StatusCode::NOT_FOUND }))
        .with_state(received.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(corus_sbi::server::serve(listener, router, std::future::pending()));
    (root, received)
}

async fn next(received: &Received, count: usize) -> Vec<Value> {
    for _ in 0..200 {
        if received.lock().unwrap().len() >= count {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    received.lock().unwrap().clone()
}

fn smf(services: &[&str]) -> Value {
    json!({
        "nfInstanceId": SMF,
        "nfType": "SMF",
        "nfStatus": "REGISTERED",
        "nfServices": services.iter().enumerate().map(|(i, s)| json!({
            "serviceInstanceId": i.to_string(),
            "serviceName": s,
            "versions": [{ "apiVersionInUri": "v1", "apiFullVersion": "1.0.0" }],
            "scheme": "http",
            "nfServiceStatus": "REGISTERED",
        })).collect::<Vec<_>>(),
    })
}

#[tokio::test]
async fn subscribers_are_notified() {
    let mut config = Config::default();
    config.nf_management.max_subscription_validity = std::num::NonZeroU64::new(3600).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nfm = format!("http://{}/nnrf-nfm/v1", listener.local_addr().unwrap());
    tokio::spawn(corus_nrf::serve(listener, config, std::future::pending()));
    let client = SbiClient::new().unwrap();
    let (callbacks, received) = subscriber().await;

    // To SMFs, from an AMF.
    let created = client
        .send::<_, Value>(
            Method::POST,
            &format!("{nfm}/subscriptions"),
            Some((
                "application/json",
                &json!({
                    "nfStatusNotificationUri": format!("{callbacks}/notify"),
                    "subscrCond": { "nfType": "SMF" },
                    "reqNfType": "AMF",
                }),
            )),
        )
        .await
        .unwrap();
    assert_eq!(created.status, StatusCode::CREATED);
    let body = created.body.unwrap();
    let id = body["subscriptionId"].as_str().unwrap().to_string();
    assert_eq!(
        created.headers[header::LOCATION].to_str().unwrap(),
        format!("{nfm}/subscriptions/{id}")
    );
    assert!(body["validityTime"].is_string());

    // Registered, heartbeat (not notified), changed, suspended by a patch,
    // deregistered; a UDM's registration is not for it.
    let url = format!("{nfm}/nf-instances/{SMF}");
    client.put::<_, Value>(&url, &smf(&["nsmf-pdusession"])).await.unwrap();
    client
        .put::<_, Value>(
            &format!("{nfm}/nf-instances/{UDM}"),
            &json!({ "nfInstanceId": UDM, "nfType": "UDM", "nfStatus": "REGISTERED" }),
        )
        .await
        .unwrap();
    client
        .patch::<_, Value>(&url, &json!([{ "op": "add", "path": "/load", "value": 10 }]))
        .await
        .unwrap();
    client
        .put::<_, Value>(&url, &smf(&["nsmf-pdusession", "nsmf-event-exposure"]))
        .await
        .unwrap();
    client.delete::<Value>(&url).await.unwrap();
    let got = next(&received, 3).await;
    let events: Vec<&str> = got.iter().map(|n| n["event"].as_str().unwrap()).collect();
    assert_eq!(
        events,
        ["NF_REGISTERED", "NF_PROFILE_CHANGED", "NF_DEREGISTERED"],
        "{got:?}"
    );
    assert_eq!(got[0]["nfInstanceUri"], format!("{nfm}/nf-instances/{SMF}"));
    assert_eq!(got[1]["nfProfile"]["nfServices"].as_array().unwrap().len(), 2);
    for n in &got {
        serde_json::from_value::<corus_sbi_models::NnrfNfManagementNotificationData>(n.clone()).unwrap();
    }

    // The validity: a shorter one as suggested (204); a longer one cut to
    // the NRF's (200, with it).
    let sub = format!("{nfm}/subscriptions/{id}");
    let soon = (chrono::Utc::now() + chrono::Duration::minutes(5)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let r = client
        .patch::<_, Value>(
            &sub,
            &json!([{ "op": "replace", "path": "/validityTime", "value": soon }]),
        )
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let later = (chrono::Utc::now() + chrono::Duration::days(7)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let r = client
        .patch::<_, Value>(
            &sub,
            &json!([{ "op": "replace", "path": "/validityTime", "value": later }]),
        )
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::OK);
    assert_ne!(r.body.unwrap()["validityTime"], later);
    // Nothing else may change.
    let status = |r: Result<_, ClientError>| match r {
        Ok(_) => StatusCode::OK,
        Err(ClientError::Problem(p)) => p.status,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(
        status(
            client
                .patch::<_, Value>(
                    &sub,
                    &json!([{ "op": "replace", "path": "/reqNfType", "value": "SMF" }])
                )
                .await
        ),
        StatusCode::BAD_REQUEST
    );

    // Removed: no more notifications, and it is gone.
    assert_eq!(status(client.delete::<Value>(&sub).await), StatusCode::OK);
    assert_eq!(status(client.delete::<Value>(&sub).await), StatusCode::NOT_FOUND);
    client.put::<_, Value>(&url, &smf(&["nsmf-pdusession"])).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(received.lock().unwrap().len(), 3);

    // A subscriber that does not know its subscription (404) loses it.
    let gone = client
        .post::<_, Value>(
            &format!("{nfm}/subscriptions"),
            &json!({ "nfStatusNotificationUri": format!("{callbacks}/unknown") }),
        )
        .await
        .unwrap()
        .body
        .unwrap();
    let gone = format!("{nfm}/subscriptions/{}", gone["subscriptionId"].as_str().unwrap());
    client.delete::<Value>(&url).await.unwrap();
    let probe = json!([{ "op": "replace", "path": "/validityTime", "value": soon }]);
    let mut removed = false;
    for _ in 0..100 {
        if status(client.patch::<_, Value>(&gone, &probe).await) == StatusCode::NOT_FOUND {
            removed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(removed, "the subscription the subscriber did not know is kept");

    // Refused: what this NRF does not support, and a validity in the past.
    for refused in [
        json!({ "nfStatusNotificationUri": format!("{callbacks}/notify"), "subscrCond": { "snssaiList": [{ "sst": 1 }] } }),
        json!({ "nfStatusNotificationUri": format!("{callbacks}/notify"), "validityTime": "2001-01-01T00:00:00Z" }),
        json!({ "nfStatusNotificationUri": "not a uri" }),
    ] {
        assert_eq!(
            status(client.post::<_, Value>(&format!("{nfm}/subscriptions"), &refused).await),
            StatusCode::BAD_REQUEST,
            "{refused}"
        );
    }
}
