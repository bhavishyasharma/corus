//! The provisioning MnS end to end, with a stand-in NF: what an EM does to
//! a freshly started NF, and what the NF does about it.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::routing::post;
use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, Store};
use serde_json::{Value, json};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct Cfg {
    label: String,
    sbi: std::net::SocketAddr,
    nrf: Option<String>,
    id: uuid::Uuid,
    timer: u32,
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Vs {
    timer: u32,
}

/// Records what the stand-in NF was asked to do.
#[derive(Debug, Clone, Default)]
struct Probe {
    runs: Arc<Mutex<Vec<Cfg>>>,
    updates: Arc<Mutex<Vec<Cfg>>>,
    stopped: Arc<Mutex<u32>>,
}

impl Function for Probe {
    type Config = Cfg;
    const CLASS: &'static str = "AusfFunction";
    const NF: &'static str = "ausf";

    fn derive(&self, ctx: &Context) -> Result<Cfg, MnsError> {
        let vs: Vs = corus_mns::vsdata::read(ctx.function, Self::NF)?;
        Ok(Cfg {
            label: corus_mns::attributes(ctx.function)
                .get("userLabel")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            sbi: host::sbi_sap(ctx.function)?,
            nrf: ctx.nrf_api_root.clone(),
            id: ctx.nf_instance_id,
            timer: vs.timer,
        })
    }

    fn run(&self, config: Cfg, stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>> {
        self.runs.lock().unwrap().push(config);
        let stopped = self.stopped.clone();
        Box::pin(async move {
            stop.await;
            *stopped.lock().unwrap() += 1;
            Ok(())
        })
    }

    /// The vendor timer can change live; nothing else.
    fn can_update(&self, running: &Cfg, new: &Cfg) -> Result<(), MnsError> {
        if running.sbi == new.sbi && running.nrf == new.nrf && running.id == new.id {
            Ok(())
        } else {
            Err(MnsError::not_allowed("only the timer and label change live"))
        }
    }

    fn update(&self, new: &Cfg) {
        self.updates.lock().unwrap().push(new.clone());
    }
}

async fn start(probe: Probe, store: Store) -> (String, tokio::sync::oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(host::serve(
        probe,
        host::Settings::default(),
        store,
        listener,
        None,
        None,
        async move {
            let _ = rx.await;
        },
    ));
    (format!("http://{local}/ProvMnS/v19"), tx)
}

fn ausf(sap_port: u16, timer: u32) -> Value {
    json!({
        "id": "ausf-0",
        "attributes": { "userLabel": "lab" },
        "AusfFunction": [{
            "id": "1",
            "attributes": {
                "userLabel": "ausf",
                "plmnInfoList": [{ "plmnId": { "mcc": "001", "mnc": "01" }, "snssai": { "sst": 1 } }],
                "sBIFqdn": "ausf.lab",
            },
            "ManagedNFService": [{
                "id": "ueau",
                "attributes": {
                    "nFServiceType": "OTHERS",
                    "sAP": { "host": "127.0.0.1", "port": sap_port },
                    "administrativeState": "UNLOCKED",
                },
            }],
            "VsDataContainer": [{
                "id": "corus",
                "attributes": { "vsDataType": "corus-ausf", "vsDataFormatVersion": "corus-ausf/1", "vsData": { "timer": timer } },
            }],
        }],
    })
}

async fn wait_for(mut f: impl FnMut() -> bool) {
    for _ in 0..100 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out");
}

#[tokio::test]
async fn an_em_configures_a_fresh_nf() {
    let probe = Probe::default();
    let store = Store::memory();
    let (base, stop) = start(probe.clone(), store.clone()).await;
    corus_sbi::tls::crypto_provider();
    let http = reqwest::Client::new();

    // A fresh NF: an empty NRM root, and nothing running.
    let r = http.get(&base).send().await.unwrap();
    assert_eq!(r.status(), 204);
    assert!(probe.runs.lock().unwrap().is_empty());

    // The EM creates the ManagedElement, subscribes, and creates the function.
    let (ntf_url, ntfs) = receiver().await;
    let r = http
        .put(format!("{base}/ManagedElement=ausf-0"))
        .json(&json!({
            "id": "ausf-0",
            "NtfSubscriptionControl": [{ "id": "em", "attributes": { "notificationRecipientAddress": ntf_url } }],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201, "{}", r.text().await.unwrap());
    let function = ausf(7778, 5)["AusfFunction"][0].clone();
    let r = http
        .put(format!("{base}/ManagedElement=ausf-0/AusfFunction=1"))
        .json(&function)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201, "{}", r.text().await.unwrap());

    // The NF runs with what the tree says, and the NRF from TS 23.003.
    wait_for(|| probe.runs.lock().unwrap().len() == 1).await;
    let cfg = probe.runs.lock().unwrap()[0].clone();
    assert_eq!(cfg.sbi.port(), 7778);
    assert_eq!(cfg.timer, 5);
    assert_eq!(cfg.nrf.as_deref(), Some("http://nrf.5gc.mnc001.mcc001.3gppnetwork.org"));

    // Its instance ID, read-only, is assigned in managedNFProfile as the
    // function is created, and notified with it.
    let f = format!("{base}/ManagedElement=ausf-0/AusfFunction=1");
    wait_for(|| {
        ntfs.lock().unwrap().iter().any(|n| {
            n["notificationType"] == "notifyMOICreation"
                && n["objectClass"] == "AusfFunction"
                && n["attributeList"]["managedNFProfile"]["nfInstanceID"] == cfg.id.to_string().as_str()
        })
    })
    .await;
    let read: Value = http.get(&f).send().await.unwrap().json().await.unwrap();
    assert_eq!(
        read["attributes"]["managedNFProfile"]["nfInstanceID"],
        cfg.id.to_string()
    );
    assert!(read.get("ManagedNFService").is_none(), "BASE_ONLY");
    let all: Value = http
        .get(format!("{f}?scopeType=BASE_ALL"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(all["ManagedNFService"][0]["id"], "ueau");

    // A change it cannot take live is refused, and nothing changes.
    let r = http
        .patch(&f)
        .header("content-type", "application/json-patch+json")
        .json(&json!([{ "op": "replace", "path": "/ManagedNFService/0/attributes/sAP/port", "value": 9999 }]))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    assert_eq!(r.headers()["content-type"], "application/vnd.3gpp.error+json");
    let r = http
        .patch(&f)
        .header("content-type", "application/merge-patch+json")
        .json(&json!({ "attributes": { "managedNFProfile": { "nfInstanceID": uuid::Uuid::new_v4() } } }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403, "the instance ID is read-only");

    // One it can take is applied live and notified.
    let r = http
        .patch(format!("{f}/VsDataContainer=corus"))
        .header("content-type", "application/merge-patch+json")
        .json(&json!({ "attributes": { "vsData": { "timer": 9 } } }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 204, "{}", r.text().await.unwrap());
    assert_eq!(probe.updates.lock().unwrap().last().unwrap().timer, 9);
    wait_for(|| {
        ntfs.lock().unwrap().iter().any(|n| {
            n["objectInstance"] == "ManagedElement=ausf-0,AusfFunction=1,VsDataContainer=corus"
                && n["attributeListValueChanges"][0]["vsData"]["timer"] == 9
        })
    })
    .await;
    let seqs: Vec<u64> = ntfs
        .lock()
        .unwrap()
        .iter()
        .map(|n| n["sequenceNo"].as_u64().unwrap())
        .collect();
    assert!(seqs.windows(2).all(|w| w[1] == w[0] + 1), "in order: {seqs:?}");

    // Nonsense is refused against the NRM.
    let r = http
        .patch(&f)
        .header("content-type", "application/merge-patch+json")
        .json(&json!({ "attributes": { "plmnInfoList": "001-01" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);

    // Restarted on the same store, the NF runs straight away.
    stop.send(()).unwrap();
    wait_for(|| *probe.stopped.lock().unwrap() == 1).await;
    let again = Probe::default();
    let (base2, _stop2) = start(again.clone(), store.clone()).await;
    wait_for(|| again.runs.lock().unwrap().len() == 1).await;
    let restarted = again.runs.lock().unwrap()[0].clone();
    assert_eq!(restarted.id, cfg.id, "the same instance");
    assert_eq!(restarted.timer, 9);

    // Deleting the function stops the NF.
    let r = http
        .delete(format!("{base2}/ManagedElement=ausf-0/AusfFunction=1"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 204);
    wait_for(|| *again.stopped.lock().unwrap() == 1).await;
}

#[tokio::test(start_paused = true)]
async fn heartbeats() {
    let (base, _stop) = start(Probe::default(), Store::memory()).await;
    corus_sbi::tls::crypto_provider();
    let http = reqwest::Client::new();
    let (ntf_url, ntfs) = receiver().await;
    http.put(format!("{base}/ManagedElement=x"))
        .json(&json!({ "id": "x" }))
        .send()
        .await
        .unwrap();
    let r = http
        .post(format!("{base}/ManagedElement=x"))
        .json(&json!({
            "objectClass": "NtfSubscriptionControl",
            "attributes": { "notificationRecipientAddress": ntf_url, "notificationTypes": ["notifyHeartbeat"] },
            "HeartbeatControl": { "id": "1", "attributes": { "heartbeatNtfPeriod": 30 } },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let location = r.headers()["location"].to_str().unwrap().to_string();
    assert!(location.starts_with("/ProvMnS/v19/ManagedElement=x/NtfSubscriptionControl="));
    for n in 1..=2 {
        tokio::time::sleep(Duration::from_secs(31)).await;
        wait_for(|| {
            ntfs.lock()
                .unwrap()
                .iter()
                .filter(|n| n["notificationType"] == "notifyHeartbeat")
                .count()
                >= n
        })
        .await;
    }
    let beat = ntfs.lock().unwrap()[0].clone();
    assert_eq!(beat["heartbeatNtfPeriod"], 30);
    assert_eq!(beat["systemDN"], "ManagedElement=x");
}

type Seen = Arc<Mutex<Vec<Value>>>;

async fn receiver() -> (String, Seen) {
    let seen: Seen = Arc::default();
    let app = Router::new()
        .route(
            "/ntf",
            post(|State(seen): State<Seen>, body: axum::Json<Value>| async move {
                seen.lock().unwrap().push(body.0);
                http::StatusCode::NO_CONTENT
            }),
        )
        .with_state(seen.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/ntf", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    (url, seen)
}

/// The PostgreSQL store keeps a tree per key across reopening (needs
/// `CORUS_TEST_DATABASE_URL`; skipped without it).
#[tokio::test]
async fn postgres_store() {
    let Ok(url) = std::env::var("CORUS_TEST_DATABASE_URL") else {
        eprintln!("CORUS_TEST_DATABASE_URL is not set: skipped");
        return;
    };
    let config = corus_mns::StoreConfig::Postgres { url };
    let key = format!("test-{}", uuid::Uuid::new_v4());
    let store = Store::open(&config, &key).await.unwrap();
    assert_eq!(store.load().await.unwrap(), None);
    let tree = json!({ "ManagedElement": [{ "id": "a" }] });
    store.save(&tree).await.unwrap();
    store.save(&json!({ "ManagedElement": [{ "id": "b" }] })).await.unwrap();
    let again = Store::open(&config, &key).await.unwrap();
    assert_eq!(
        again.load().await.unwrap(),
        Some(json!({ "ManagedElement": [{ "id": "b" }] }))
    );
    let other = Store::open(&config, &format!("{key}-other")).await.unwrap();
    assert_eq!(other.load().await.unwrap(), None);
}

/// Two workers of one NF on one PostgreSQL store (needs
/// `CORUS_TEST_DATABASE_URL`; skipped without it): each applies what the
/// other commits, both run as the same NF instance, a consumer gets one
/// notification per change in sequence whichever worker made it, and
/// concurrent writes through both are all kept.
#[tokio::test]
async fn workers_share_a_store() {
    let Ok(url) = std::env::var("CORUS_TEST_DATABASE_URL") else {
        eprintln!("CORUS_TEST_DATABASE_URL is not set: skipped");
        return;
    };
    let config = corus_mns::StoreConfig::Postgres { url };
    let key = format!("test-{}", uuid::Uuid::new_v4());
    let (a, b) = (Probe::default(), Probe::default());
    let (base_a, _stop_a) = start(a.clone(), Store::open(&config, &key).await.unwrap()).await;
    let (base_b, _stop_b) = start(b.clone(), Store::open(&config, &key).await.unwrap()).await;
    corus_sbi::tls::crypto_provider();
    let http = reqwest::Client::new();

    // Created through one worker, the function runs on both, as one NF instance.
    let r = http
        .put(format!("{base_a}/ManagedElement=ausf-0"))
        .json(&ausf(7000, 1))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    wait_for(|| a.runs.lock().unwrap().len() == 1 && b.runs.lock().unwrap().len() == 1).await;
    let id = a.runs.lock().unwrap()[0].id;
    assert_eq!(b.runs.lock().unwrap()[0].id, id);

    // A consumer subscribes through one worker; changes come through both.
    let (ntf_url, ntfs) = receiver().await;
    let r = http
        .post(format!("{base_b}/ManagedElement=ausf-0"))
        .json(&json!({
            "objectClass": "NtfSubscriptionControl",
            "attributes": { "notificationRecipientAddress": ntf_url, "notificationTypes": ["notifyMOIAttributeValueChanges"] },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    for (n, base) in [&base_a, &base_b, &base_a].into_iter().enumerate() {
        let r = http
            .patch(format!("{base}/ManagedElement=ausf-0/AusfFunction=1"))
            .header("content-type", "application/merge-patch+json")
            .json(&json!({ "attributes": { "userLabel": format!("ausf {n}") } }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 204);
    }
    wait_for(|| ntfs.lock().unwrap().len() >= 3).await;
    // Both workers applied every change.
    wait_for(|| {
        [&a, &b]
            .iter()
            .all(|p| p.updates.lock().unwrap().last().is_some_and(|c| c.label == "ausf 2"))
    })
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let seen = ntfs.lock().unwrap().clone();
    assert_eq!(seen.len(), 3, "one notification per change: {seen:#?}");
    let labels: Vec<_> = seen
        .iter()
        .map(|n| n["attributeListValueChanges"][0]["userLabel"].clone())
        .collect();
    assert_eq!(labels, [json!("ausf 0"), json!("ausf 1"), json!("ausf 2")]);
    let seqs: Vec<_> = seen.iter().map(|n| n["sequenceNo"].as_u64().unwrap()).collect();
    assert_eq!(seqs, [0, 1, 2]);

    // Concurrent writes through both workers: none is lost.
    let writes = (0..20).map(|i| {
        let (http, base) = (http.clone(), if i % 2 == 0 { base_a.clone() } else { base_b.clone() });
        tokio::spawn(async move {
            http.put(format!("{base}/ManagedElement=m{i}"))
                .json(&json!({ "id": format!("m{i}") }))
                .send()
                .await
                .unwrap()
                .status()
        })
    });
    for w in writes.collect::<Vec<_>>() {
        assert_eq!(w.await.unwrap(), 201);
    }
    let stored = Store::open(&config, &key).await.unwrap().load().await.unwrap().unwrap();
    assert_eq!(stored["ManagedElement"].as_array().unwrap().len(), 21);
}

/// Workers on one store count each other, and one of them is the notifier
/// (needs `CORUS_TEST_DATABASE_URL`; skipped without it).
#[tokio::test]
async fn workers_count_each_other() {
    let Ok(url) = std::env::var("CORUS_TEST_DATABASE_URL") else {
        eprintln!("CORUS_TEST_DATABASE_URL is not set: skipped");
        return;
    };
    let config = corus_mns::StoreConfig::Postgres { url };
    let key = format!("test-{}", uuid::Uuid::new_v4());
    let one = Store::open(&config, &key).await.unwrap().join().await;
    let two = Store::open(&config, &key).await.unwrap().join().await;
    for _ in 0..100 {
        if one.others().await.unwrap() == 1 && two.others().await.unwrap() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(one.others().await.unwrap(), 1);
    // Exactly one notifier, and the other takes over when it leaves.
    for _ in 0..100 {
        if *one.notifier().borrow() != *two.notifier().borrow() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_ne!(*one.notifier().borrow(), *two.notifier().borrow());
    let (leader, rest) = if *one.notifier().borrow() {
        (one, two)
    } else {
        (two, one)
    };
    leader.leave();
    let mut role = rest.notifier();
    tokio::time::timeout(Duration::from_secs(10), role.wait_for(|n| *n))
        .await
        .expect("the remaining worker becomes the notifier")
        .unwrap();
    assert_eq!(rest.others().await.unwrap(), 0);
}
