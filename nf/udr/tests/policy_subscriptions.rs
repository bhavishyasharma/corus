//! Subscriptions to policy data changes (TS 29.519
//! `policy-data/subs-to-notify`): the UDR notifies a change however it is
//! made, here by writing the store directly as provisioning does.
//!
//! Runs against the in-memory store, and also against PostgreSQL when
//! `CORUS_TEST_DATABASE_URL` is set.

use std::time::Duration;

use axum::Router;
use axum::routing::post;
use corus_sbi::client::{ClientError, SbiClient};
use corus_udr::SubscriberStore;
use corus_udr::store::Key;
use http::{StatusCode, header};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

async fn stores() -> Vec<(&'static str, SubscriberStore)> {
    let mut stores = vec![("memory", SubscriberStore::memory())];
    match std::env::var("CORUS_TEST_DATABASE_URL") {
        Ok(url) => stores.push(("postgres", SubscriberStore::postgres(&url, 4).await.unwrap())),
        Err(_) => eprintln!("CORUS_TEST_DATABASE_URL is not set; testing the in-memory store only"),
    }
    stores
}

/// A notification endpoint: what it receives comes out of the channel.
async fn listener() -> (String, mpsc::UnboundedReceiver<Value>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let app = Router::new().route(
        "/notify",
        post(move |axum::Json(body): axum::Json<Value>| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(body);
                StatusCode::NO_CONTENT
            }
        }),
    );
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("http://{}/notify", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await });
    (uri, rx)
}

async fn next(rx: &mut mpsc::UnboundedReceiver<Value>) -> Value {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("a notification")
        .unwrap()
}

fn supi() -> String {
    let n = uuid::Uuid::new_v4().as_u128() % 10_000_000_000;
    format!("imsi-00101{n:010}")
}

#[tokio::test]
async fn changes_are_notified() {
    for (name, store) in stores().await {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let root = format!("http://{}/nudr-dr/v2/policy-data", l.local_addr().unwrap());
        let (_stop, stopped) = oneshot::channel::<()>();
        tokio::spawn(corus_udr::serve(l, store.clone(), async {
            let _ = stopped.await;
        }));
        let client = SbiClient::new().unwrap();
        let (notify, mut notifications) = listener().await;
        let (ue, other) = (supi(), supi());
        let am = format!("{root}/ues/{ue}/am-data");
        let created = client
            .post::<_, Value>(
                &format!("{root}/subs-to-notify"),
                &json!({
                    "notificationUri": notify,
                    "monitoredResourceUris": [am, format!("{root}/ues/{other}")],
                    "notifId": "n1",
                }),
            )
            .await
            .unwrap();
        assert_eq!(created.status, StatusCode::CREATED, "{name}");
        let location = created.headers[header::LOCATION].to_str().unwrap().to_string();
        assert!(location.starts_with(&format!("{root}/subs-to-notify/")), "{location}");

        // Provisioning writes the store directly.
        corus_udr::provision::set_policy(&store, &ue, &["1".into()], &["internet".into()], &["gold".into()])
            .await
            .unwrap();
        let n = next(&mut notifications).await;
        assert_eq!(
            n,
            json!([{ "ueId": ue, "notifId": "n1", "amPolicyData": { "subscCats": ["gold"] } }]),
            "{name}: only am-data is monitored for this UE"
        );
        // All of the other UE's policy data is monitored.
        store
            .put(
                &Key::new(other.clone(), "policy-sm-data"),
                json!({ "smPolicySnssaiData": {} }),
            )
            .await
            .unwrap();
        let n = next(&mut notifications).await;
        assert_eq!(n[0]["smPolicyData"], json!({ "smPolicySnssaiData": {} }), "{name}");
        // Deleted.
        store.delete(&Key::new(ue.clone(), "policy-am-data")).await.unwrap();
        let n = next(&mut notifications).await;
        assert_eq!(n[0]["delResources"], json!([am]), "{name}");

        let deleted = client.delete::<Value>(&location).await.unwrap();
        assert_eq!(deleted.status, StatusCode::NO_CONTENT);
        store
            .put(&Key::new(ue.clone(), "policy-am-data"), json!({}))
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(300), notifications.recv())
                .await
                .is_err(),
            "{name}: no notification after unsubscribing"
        );
        let Err(ClientError::Problem(p)) = client.get::<Value>(&location).await else {
            panic!("expected 404")
        };
        assert_eq!(p.status, StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn subscriptions_need_monitored_resources() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}/nudr-dr/v2/policy-data", l.local_addr().unwrap());
    tokio::spawn(corus_udr::serve(l, SubscriberStore::memory(), std::future::pending()));
    let client = SbiClient::new().unwrap();
    for body in [
        json!({ "notificationUri": "http://127.0.0.1:1/n" }),
        json!({ "notificationUri": "http://127.0.0.1:1/n", "monitoredResourceUris": [] }),
    ] {
        let Err(ClientError::Problem(p)) = client.post::<_, Value>(&format!("{root}/subs-to-notify"), &body).await
        else {
            panic!("expected 400")
        };
        assert_eq!(p.status, StatusCode::BAD_REQUEST);
    }
}
