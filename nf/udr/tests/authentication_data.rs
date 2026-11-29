//! Authentication data over HTTP/2, against each subscriber store.
//!
//! Every test runs against the in-memory store, and also against PostgreSQL
//! when `CORUS_TEST_DATABASE_URL` is set (for example
//! `postgres://corus:corus@127.0.0.1:55432/corus`). Each test uses its own
//! UE IDs, so tests can share one database.

use std::sync::Arc;

use corus_sbi::client::{ClientError, SbiClient};
use corus_udr::SubscriberStore;
use corus_udr::store::Key;
use http::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

async fn stores() -> Vec<(&'static str, SubscriberStore)> {
    let mut stores = vec![("memory", SubscriberStore::memory())];
    match std::env::var("CORUS_TEST_DATABASE_URL") {
        Ok(url) => stores.push(("postgres", SubscriberStore::postgres(&url, 4).await.unwrap())),
        Err(_) => eprintln!("CORUS_TEST_DATABASE_URL is not set; testing the in-memory store only"),
    }
    stores
}

struct Udr {
    base: String,
    client: SbiClient,
    store: SubscriberStore,
    _stop: oneshot::Sender<()>,
}

impl Udr {
    async fn start(store: SubscriberStore) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/nudr-dr/v2/subscription-data", listener.local_addr().unwrap());
        let (stop, stopped) = oneshot::channel();
        tokio::spawn(corus_udr::serve(listener, store.clone(), async {
            let _ = stopped.await;
        }));
        Udr {
            base,
            client: SbiClient::new().unwrap(),
            store,
            _stop: stop,
        }
    }

    fn url(&self, ue_id: &str, path: &str) -> String {
        format!("{}/{ue_id}/authentication-data/{path}", self.base)
    }

    async fn get(&self, ue_id: &str, path: &str) -> Result<Value, ClientError> {
        Ok(self.client.get::<Value>(&self.url(ue_id, path)).await?.body.unwrap())
    }
}

/// A SUPI no other test uses.
fn supi() -> String {
    let n = uuid::Uuid::new_v4().as_u128() % 10_000_000_000;
    format!("imsi-00101{n:010}")
}

/// TS 35.208 test set 1 credentials.
fn auth_subscription() -> Value {
    json!({
        "authenticationMethod": "5G_AKA",
        "encPermanentKey": "465b5ce8b199b49faa5f0a2ee238a6bc",
        "encOpcKey": "cd63cb71954a9f4e48a5994e37a02baf",
        "authenticationManagementField": "8000",
        "algorithmId": "milenage",
        "sequenceNumber": { "sqnScheme": "NON_TIME_BASED", "sqn": "000000000020" },
    })
}

fn auth_event(serving_network_name: &str) -> Value {
    json!({
        "nfInstanceId": "4947a69a-f61b-4bc1-b9da-47c9c5d14b64",
        "success": true,
        "timeStamp": "2026-11-27T10:00:00Z",
        "authType": "5G_AKA",
        "servingNetworkName": serving_network_name,
    })
}

fn status(err: ClientError) -> StatusCode {
    match err {
        ClientError::Problem(problem) => problem.status,
        other => panic!("expected a problem, got {other}"),
    }
}

#[tokio::test]
async fn authentication_subscription_read_and_sqn_update() {
    for (name, store) in stores().await {
        let udr = Udr::start(store).await;
        let ue = supi();
        udr.store
            .put(&Key::new(&ue, "authentication-subscription"), auth_subscription())
            .await
            .unwrap();

        let sub = udr.get(&ue, "authentication-subscription").await.unwrap();
        assert_eq!(sub["sequenceNumber"]["sqn"], "000000000020", "{name}");

        let response = udr
            .client
            .patch::<_, Value>(
                &udr.url(&ue, "authentication-subscription"),
                &json!([{ "op": "replace", "path": "/sequenceNumber/sqn", "value": "000000000040" }]),
            )
            .await
            .unwrap();
        assert_eq!(response.status, StatusCode::NO_CONTENT, "{name}");
        let sub = udr.get(&ue, "authentication-subscription").await.unwrap();
        assert_eq!(sub["sequenceNumber"]["sqn"], "000000000040", "{name}");
        assert_eq!(sub["encPermanentKey"], "465b5ce8b199b49faa5f0a2ee238a6bc", "{name}");

        // A patch that breaks the model is rejected and not applied.
        let err = udr
            .client
            .patch::<_, Value>(
                &udr.url(&ue, "authentication-subscription"),
                &json!([{ "op": "replace", "path": "/sequenceNumber/sqn", "value": "not hex" }]),
            )
            .await
            .unwrap_err();
        assert_eq!(status(err), StatusCode::BAD_REQUEST, "{name}");
        let sub = udr.get(&ue, "authentication-subscription").await.unwrap();
        assert_eq!(sub["sequenceNumber"]["sqn"], "000000000040", "{name}");

        let err = udr.get(&supi(), "authentication-subscription").await.unwrap_err();
        assert_eq!(status(err), StatusCode::NOT_FOUND, "{name}");
    }
}

#[tokio::test]
async fn authentication_status() {
    for (name, store) in stores().await {
        let udr = Udr::start(store).await;
        let ue = supi();
        let sn = "5G:mnc001.mcc001.3gppnetwork.org";

        let put = udr
            .client
            .put::<_, Value>(&udr.url(&ue, "authentication-status"), &auth_event(sn))
            .await
            .unwrap();
        assert_eq!(put.status, StatusCode::NO_CONTENT, "{name}");
        assert_eq!(udr.get(&ue, "authentication-status").await.unwrap()["success"], true);

        // Per serving network, kept apart from the UE-wide status.
        let per_sn = format!("authentication-status/{sn}");
        let err = udr.get(&ue, &per_sn).await.unwrap_err();
        assert_eq!(status(err), StatusCode::NOT_FOUND, "{name}");
        udr.client
            .put::<_, Value>(&udr.url(&ue, &per_sn), &auth_event(sn))
            .await
            .unwrap();
        assert_eq!(udr.get(&ue, &per_sn).await.unwrap()["servingNetworkName"], sn);

        let deleted = udr
            .client
            .delete::<Value>(&udr.url(&ue, "authentication-status"))
            .await
            .unwrap();
        assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{name}");
        assert!(udr.get(&ue, "authentication-status").await.is_err());
        assert!(udr.get(&ue, &per_sn).await.is_ok(), "{name}");

        // AuthEvent without the mandatory success IE.
        let mut bad = auth_event(sn);
        bad.as_object_mut().unwrap().remove("success");
        let err = udr
            .client
            .put::<_, Value>(&udr.url(&ue, "authentication-status"), &bad)
            .await
            .unwrap_err();
        assert_eq!(status(err), StatusCode::BAD_REQUEST, "{name}");
    }
}

/// Concurrent updates of one resource must not lose writes: this is what
/// keeps two UDM requests from handing out the same SQN.
#[tokio::test]
async fn concurrent_updates_are_serialised() {
    for (name, store) in stores().await {
        let key = Key::new(supi(), "counter");
        store.put(&key, json!({ "n": 0 })).await.unwrap();
        let store = Arc::new(store);
        let tasks: Vec<_> = (0..20)
            .map(|_| {
                let store = store.clone();
                let key = key.clone();
                tokio::spawn(async move {
                    store
                        .update(&key, |doc| Ok(json!({ "n": doc["n"].as_u64().unwrap() + 1 })))
                        .await
                        .unwrap()
                })
            })
            .collect();
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(store.get(&key).await.unwrap().unwrap()["n"], 20, "{name}");
        assert!(store.delete(&key).await.unwrap());
        assert!(!store.delete(&key).await.unwrap());
    }
}

/// Provisioned subscription data, as `subscriber add` writes it, through
/// the UDR's API.
#[tokio::test]
async fn provisioned_data() {
    for (name, store) in stores().await {
        let udr = Udr::start(store).await;
        let ue = supi();
        let profile = corus_udr::provision::Profile {
            slices: vec!["1".into(), "1:00000A".into()],
            dnns: vec!["internet".into(), "ims".into()],
            ..Default::default()
        };
        corus_udr::provision::set_profile(&udr.store, &ue, &profile)
            .await
            .unwrap();
        let base = udr.base.clone();
        let get = |path: &str| {
            let url = format!("{base}/{ue}/00101/provisioned-data/{path}");
            let client = udr.client.clone();
            async move { client.get::<Value>(&url).await.unwrap().body.unwrap() }
        };

        let am = get("am-data").await;
        assert_eq!(
            am["nssai"]["defaultSingleNssais"],
            json!([{ "sst": 1 }, { "sst": 1, "sd": "00000a" }]),
            "{name}"
        );
        assert_eq!(am["subscribedUeAmbr"]["downlink"], "1 Gbps");

        let selection = get("smf-selection-subscription-data").await;
        let infos = &selection["subscribedSnssaiInfos"];
        assert_eq!(
            infos["01-00000a"]["dnnInfos"][0],
            json!({ "dnn": "internet", "defaultDnnIndicator": true }),
            "{name}"
        );
        assert_eq!(infos["01"]["dnnInfos"][1]["dnn"], "ims");

        let sm = get("sm-data").await;
        assert_eq!(sm.as_array().unwrap().len(), 2, "{name}");
        let internet = &sm[0]["dnnConfigurations"]["internet"];
        assert_eq!(internet["5gQosProfile"]["5qi"], 9);
        assert_eq!(internet["sessionAmbr"]["uplink"], "1 Gbps");

        let err = udr
            .client
            .get::<Value>(&format!("{base}/{}/00101/provisioned-data/am-data", supi()))
            .await
            .unwrap_err();
        assert_eq!(status(err), StatusCode::NOT_FOUND, "{name}");
    }
}

#[tokio::test]
async fn policy_data() {
    for (name, store) in stores().await {
        let udr = Udr::start(store).await;
        let ue = supi();
        corus_udr::provision::set_policy(
            &udr.store,
            &ue,
            &["1".into(), "1:00000A".into()],
            &["internet".into(), "ims".into()],
            &["gold".into()],
        )
        .await
        .unwrap();
        let base = udr.base.replace("/subscription-data", "/policy-data/ues");
        let get = |query: &str| {
            let url = format!("{base}/{ue}/{query}");
            let client = udr.client.clone();
            async move { client.get::<Value>(&url).await.unwrap().body.unwrap() }
        };

        let am = get("am-data").await;
        assert_eq!(am, json!({ "subscCats": ["gold"] }), "{name}");
        assert_eq!(get("ue-policy-set").await, json!({ "subscCats": ["gold"] }), "{name}");

        let all = get("sm-data").await;
        assert_eq!(all["smPolicySnssaiData"].as_object().unwrap().len(), 2, "{name}");
        // One slice and one DNN; the S-NSSAI is JSON in the query.
        let one = get("sm-data?snssai=%7B%22sst%22%3A1%2C%22sd%22%3A%2200000a%22%7D&dnn=IMS").await;
        let slices = one["smPolicySnssaiData"].as_object().unwrap();
        assert_eq!(slices.len(), 1, "{name}");
        let slice = &slices["01-00000a"];
        assert_eq!(slice["snssai"], json!({ "sst": 1, "sd": "00000a" }));
        let dnns = slice["smPolicyDnnData"].as_object().unwrap();
        assert_eq!(dnns.len(), 1);
        assert_eq!(dnns["ims"]["subscCats"], json!(["gold"]));

        let err = udr
            .client
            .get::<Value>(&format!("{base}/{ue}/sm-data?snssai=sst"))
            .await
            .unwrap_err();
        assert_eq!(status(err), StatusCode::BAD_REQUEST, "{name}");
        let err = udr
            .client
            .get::<Value>(&format!("{base}/{}/am-data", supi()))
            .await
            .unwrap_err();
        assert_eq!(status(err), StatusCode::NOT_FOUND, "{name}");
    }
}
