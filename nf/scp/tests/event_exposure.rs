//! Nscp_EventExposure (TS 29.570): an NWDAF's subscription to the SCP's
//! signalling statistics, the reports of what the SCP forwarded, and the
//! subscription's modification and removal.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use corus_sbi::client::{ClientError, SbiClient, TARGET_API_ROOT};
use http::{HeaderName, Method, StatusCode, header};
use serde_json::{Value, json};
use tokio::net::TcpListener;

type Received = Arc<Mutex<Vec<Value>>>;

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}", l.local_addr().unwrap());
    (l, root)
}

/// A producer: 500 for paths with `fail`, else 200.
async fn producer() -> String {
    let (l, root) = listener().await;
    let router = axum::Router::new().fallback(|uri: http::Uri| async move {
        if uri.path().contains("fail") {
            (StatusCode::INTERNAL_SERVER_ERROR, "{}")
        } else {
            (StatusCode::OK, "{}")
        }
    });
    tokio::spawn(corus_sbi::server::serve_as_is(l, router, std::future::pending()));
    root
}

/// The NWDAF's callback, keeping what it is sent.
async fn subscriber() -> (String, Received) {
    let received: Received = Arc::default();
    let keep = received.clone();
    let router = axum::Router::new().route(
        "/notify",
        axum::routing::post(move |axum::Json(n): axum::Json<Value>| {
            let keep = keep.clone();
            async move {
                keep.lock().unwrap().push(n);
                StatusCode::NO_CONTENT
            }
        }),
    );
    let (l, root) = listener().await;
    tokio::spawn(corus_sbi::server::serve(l, router, std::future::pending()));
    (format!("{root}/notify"), received)
}

fn status<T>(r: Result<corus_sbi::client::SbiResponse<T>, ClientError>) -> StatusCode {
    match r {
        Ok(r) => r.status,
        Err(ClientError::Problem(p)) => p.status,
        Err(e) => panic!("{e}"),
    }
}

fn soon(minutes: i64) -> String {
    (chrono::Utc::now() + chrono::Duration::minutes(minutes)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

#[tokio::test]
async fn statistics_are_reported() {
    let (l, scp) = listener().await;
    let config = corus_scp::Config {
        event_report_period_ms: Some(100),
        ..Default::default()
    };
    tokio::spawn(corus_scp::serve(l, config, std::future::pending()));
    let client = SbiClient::new().unwrap();
    let (notify, received) = subscriber().await;
    let udm = producer().await;
    let gone = {
        let (l, root) = listener().await;
        drop(l);
        root
    };

    // Subscribed: to nudm-sdm's statistics.
    let subscriptions = format!("{scp}/nscp-ee/v1/subscriptions");
    let expiry = soon(10);
    let created = client
        .post::<_, Value>(
            &subscriptions,
            &json!({
                "eventList": [{
                    "eventType": "SERVICE_SIGNALLING_CHARACTERISTICS",
                    "filterConfigs": [{ "serviceNameList": ["nudm-sdm"] }],
                }],
                "eventNotifyUri": notify,
                "notifyCorrelationId": "nwdaf-1",
                "expiry": expiry,
            }),
        )
        .await
        .unwrap();
    assert_eq!(created.status, StatusCode::CREATED);
    let location = created.headers[header::LOCATION].to_str().unwrap().to_string();
    assert!(location.starts_with(&format!("{subscriptions}/")), "{location}");
    assert_eq!(created.body.unwrap()["expiryTime"], expiry);

    // Forwarded (Model C): two answered, one failed, one not reached; and
    // one of a service not asked for.
    let send = |path: &str, target: &str| {
        let client = client.clone();
        let url = format!("{scp}{path}");
        let headers = vec![(HeaderName::from_static(TARGET_API_ROOT), target.to_string())];
        async move { client.send_raw(Method::GET, &url, None, &headers).await.unwrap().0 }
    };
    assert_eq!(send("/nudm-sdm/v2/imsi-1/am-data", &udm).await, StatusCode::OK);
    assert_eq!(send("/nudm-sdm/v2/imsi-2/am-data", &udm).await, StatusCode::OK);
    assert_eq!(send("/nudm-sdm/v2/fail", &udm).await, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        send("/nudm-sdm/v2/imsi-3/am-data", &gone).await,
        StatusCode::GATEWAY_TIMEOUT
    );
    assert_eq!(send("/nudm-uecm/v1/imsi-1/registrations", &udm).await, StatusCode::OK);

    // Reported, over however many periods it took.
    let mut sum = json!({ "sent": 0, "ok": 0, "failed": 0, "scp": 0 });
    for _ in 0..100 {
        sum = json!({ "sent": 0, "ok": 0, "failed": 0, "scp": 0 });
        for n in received.lock().unwrap().iter() {
            assert_eq!(n["notifyCorrelationId"], "nwdaf-1");
            for info in n["reportList"][0]["scpSignallingInfoList"].as_array().unwrap() {
                assert_eq!(info["serviceName"], "nudm-sdm", "{info}");
                assert_eq!(info["nfType"], "UDM");
                for (k, field) in [
                    ("sent", "sentRequestCount"),
                    ("ok", "successfulResponseCount"),
                    ("failed", "failureResponseCount"),
                    ("scp", "scpFailureCount"),
                ] {
                    sum[k] = json!(sum[k].as_u64().unwrap() + info[field].as_u64().unwrap_or(0));
                }
            }
        }
        if sum["sent"] == 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(sum, json!({ "sent": 4, "ok": 2, "failed": 1, "scp": 1 }));
    let first = received.lock().unwrap()[0].clone();
    assert_eq!(
        first["reportList"][0]["eventType"],
        "SERVICE_SIGNALLING_CHARACTERISTICS"
    );
    assert!(first["reportList"][0]["timeStamp"].is_string());

    // Quiet periods are not reported.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let count = received.lock().unwrap().len();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(received.lock().unwrap().len(), count);

    // The expiry: as asked (204), or cut to a day (200, with it).
    let patch = |value: Value| json!([{ "op": "replace", "path": "/expiry", "value": value }]);
    let r = client
        .patch::<_, Value>(&location, &patch(json!(soon(5))))
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = client
        .patch::<_, Value>(&location, &patch(json!(soon(3 * 24 * 60))))
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.unwrap()["expiryTime"].is_string());
    assert_eq!(
        status(
            client
                .patch::<_, Value>(
                    &location,
                    &json!([{ "op": "replace", "path": "/eventNotifyUri", "value": "not a uri" }])
                )
                .await
        ),
        StatusCode::BAD_REQUEST
    );

    // A request to the service for another SCP is forwarded, not served.
    assert_eq!(send("/nscp-ee/v1/subscriptions", &udm).await, StatusCode::OK);

    // Removed, and gone.
    assert_eq!(status(client.delete::<Value>(&location).await), StatusCode::NO_CONTENT);
    assert_eq!(status(client.delete::<Value>(&location).await), StatusCode::NOT_FOUND);

    // What the SCP does not support.
    for refused in [
        json!({ "eventList": [{ "eventType": "SERVICE_SIGNALLING_CHARACTERISTICS", "timeWindow": {} }],
                "eventNotifyUri": notify, "notifyCorrelationId": "x" }),
        json!({ "eventList": [{ "eventType": "SERVICE_SIGNALLING_CHARACTERISTICS" }], "eventNotifyUri": notify }),
        json!({ "eventList": [{ "eventType": "SERVICE_SIGNALLING_CHARACTERISTICS" }],
                "eventNotifyUri": notify, "notifyCorrelationId": "x", "expiry": "2001-01-01T00:00:00Z" }),
    ] {
        assert_eq!(
            status(client.post::<_, Value>(&subscriptions, &refused).await),
            StatusCode::BAD_REQUEST,
            "{refused}"
        );
    }
}
