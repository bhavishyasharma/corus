//! Provisioned data (TS 29.504 §5.2, TS 29.505 §5.2): trace data, and a
//! consumer that asks whether what it has still holds.

use std::time::Duration;

use corus_udr::provision::{self, Profile};
use corus_udr::{Options, SubscriberStore};
use http::{StatusCode, header};
use serde_json::{Value, json};
use tokio::net::TcpListener;

#[tokio::test]
async fn trace_data_and_conditional_get() {
    let store = SubscriberStore::memory();
    let supi = "imsi-001010000000001";
    let profile = Profile {
        msisdn: Some("15550000001".into()),
        ..Default::default()
    };
    provision::set_profile(&store, supi, &profile).await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!(
        "http://{}/nudr-dr/v2/subscription-data/{supi}",
        listener.local_addr().unwrap()
    );
    let options = Options {
        cache_max_age: Duration::from_secs(20),
        ..Default::default()
    };
    tokio::spawn(corus_udr::serve_with(
        listener,
        store.clone(),
        options,
        std::future::pending(),
    ));
    corus_sbi::tls::crypto_provider();
    let client = reqwest::Client::builder().http2_prior_knowledge().build().unwrap();
    let get = async |path: &str, tag: Option<&str>| {
        let mut request = client.get(format!("{root}/{path}"));
        if let Some(tag) = tag {
            request = request.header(header::IF_NONE_MATCH, tag);
        }
        request.send().await.unwrap()
    };
    let tag = |r: &reqwest::Response| r.headers()[header::ETAG].to_str().unwrap().to_string();

    let trace_data = "00101/provisioned-data/trace-data";
    let am_data = "00101/provisioned-data/am-data";
    assert_eq!(get(trace_data, None).await.status(), StatusCode::NOT_FOUND);
    let am = get(am_data, None).await;
    assert_eq!(am.headers()[header::CACHE_CONTROL], "max-age=20");
    let before = tag(&am);
    for path in [am_data, "identity-data"] {
        let etag = tag(&get(path, None).await);
        assert_eq!(
            get(path, Some(&etag)).await.status(),
            StatusCode::NOT_MODIFIED,
            "{path}"
        );
    }

    // The same trace data in the access and mobility data, which changes.
    let trace = json!({
        "traceRef": "00101-000001", "traceDepth": "MINIMUM", "neTypeList": "00",
        "eventList": "00",
    });
    provision::set_trace(&store, supi, Some(trace.clone())).await.unwrap();
    assert_eq!(get(trace_data, None).await.json::<Value>().await.unwrap(), trace);
    let am = get(am_data, Some(&before)).await;
    assert_eq!(am.status(), StatusCode::OK);
    assert_ne!(tag(&am), before);
    assert_eq!(am.json::<Value>().await.unwrap()["traceData"], trace);

    provision::set_trace(&store, supi, None).await.unwrap();
    assert_eq!(get(trace_data, None).await.status(), StatusCode::NOT_FOUND);
    assert_eq!(get(am_data, Some(&before)).await.status(), StatusCode::NOT_MODIFIED);
}
