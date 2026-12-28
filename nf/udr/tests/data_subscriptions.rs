//! Subscriptions to subscription data changes (TS 29.505
//! `subscription-data/subs-to-notify`): their modification, expiry and
//! removal by UE and NF. The UDM's tests cover the notifications.

use std::time::Duration;

use corus_sbi::client::{ClientError, SbiClient};
use corus_udr::SubscriberStore;
use serde_json::{Value, json};
use tokio::net::TcpListener;

fn status(e: ClientError) -> u16 {
    match e {
        ClientError::Problem(p) => p.status.as_u16(),
        other => panic!("expected a problem, got {other:?}"),
    }
}

#[tokio::test]
async fn subscriptions_are_modified_expire_and_are_removed() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/nudr-dr/v2/subscription-data", l.local_addr().unwrap());
    tokio::spawn(corus_udr::serve(l, SubscriberStore::memory(), std::future::pending()));
    let client = SbiClient::new().unwrap();
    let all = format!("{base}/subs-to-notify");
    let (a, b) = (
        "5f8e7c1a-0000-4000-8000-00000000000a",
        "5f8e7c1a-0000-4000-8000-00000000000b",
    );
    let create = |ue: &'static str, sdm: Option<(&'static str, bool)>| {
        let (client, all, base) = (client.clone(), all.clone(), base.clone());
        async move {
            let uri = format!("{base}/{ue}/00101/provisioned-data/am-data");
            let mut body = json!({
                "ueId": ue, "callbackReference": "http://127.0.0.1:1/n", "monitoredResourceUris": [uri],
            });
            if let Some((nf, implicit)) = sdm {
                body["sdmSubscription"] = json!({
                    "nfInstanceId": nf, "implicitUnsubscribe": implicit,
                    "callbackReference": "http://127.0.0.1:1/n", "monitoredResourceUris": [uri],
                });
            }
            let r = client.post::<_, Value>(&all, &body).await.unwrap();
            r.headers["location"].to_str().unwrap().to_string()
        }
    };
    let there = |uri: &str| {
        let (client, uri) = (client.clone(), uri.to_string());
        async move { client.get::<Value>(&uri).await.is_ok() }
    };
    let ue = "imsi-001010000000001";

    // A JSON Patch: applied as a whole, or not at all; the ID stays.
    let first = create(ue, None).await;
    let ops = json!([
        { "op": "add", "path": "/expiry", "value": "2099-01-01T00:00:00Z" },
        { "op": "add", "path": "/subscriptionId", "value": "mine" },
    ]);
    client.patch::<_, Value>(&first, &ops).await.unwrap();
    let body = client.get::<Value>(&first).await.unwrap().body.unwrap();
    assert_eq!(body["expiry"], "2099-01-01T00:00:00Z");
    assert!(first.ends_with(body["subscriptionId"].as_str().unwrap()));
    let bad = json!([
        { "op": "remove", "path": "/expiry" },
        { "op": "replace", "path": "/monitoredResourceUris", "value": [] },
    ]);
    let e = client.patch::<_, Value>(&first, &bad).await.unwrap_err();
    assert_eq!(status(e), 400);
    assert_eq!(client.get::<Value>(&first).await.unwrap().body.unwrap(), body);
    let e = client
        .patch::<_, Value>(&format!("{all}/none"), &ops)
        .await
        .unwrap_err();
    assert_eq!(status(e), 404);

    // Expired.
    let soon = (chrono::Utc::now() + chrono::Duration::milliseconds(200)).to_rfc3339();
    let ops = json!([{ "op": "replace", "path": "/expiry", "value": soon }]);
    client.patch::<_, Value>(&first, &ops).await.unwrap();
    assert!(there(&first).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!there(&first).await);

    // An NF's implicit ones, then all of the NF's, then the UE's.
    let other_ue = create("imsi-001010000000002", Some((a, true))).await;
    let plain = create(ue, None).await;
    let explicit = create(ue, Some((a, false))).await;
    let implicit = create(ue, Some((a, true))).await;
    let of_b = create(ue, Some((b, true))).await;
    let remove = |query: String| {
        let (client, url) = (client.clone(), format!("{all}?{query}"));
        async move { client.delete::<Value>(&url).await }
    };
    assert_eq!(status(remove(format!("nf-instance-id={a}")).await.unwrap_err()), 400);
    remove(format!(
        "ue-id={ue}&nf-instance-id={a}&implicit-unsubscribe-indication=true"
    ))
    .await
    .unwrap();
    assert!(!there(&implicit).await);
    assert!(there(&explicit).await && there(&of_b).await && there(&plain).await);
    remove(format!("ue-id={ue}&nf-instance-id={a}")).await.unwrap();
    assert!(!there(&explicit).await);
    assert!(there(&of_b).await && there(&plain).await);
    remove(format!("ue-id={ue}")).await.unwrap();
    assert!(!there(&of_b).await && !there(&plain).await);
    assert!(there(&other_ue).await);
}
