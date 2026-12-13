//! The workers of one NF: slots, members, mail and records
//! (`corus_mns::peers`), in memory and on PostgreSQL.

use std::time::Duration;

use corus_mns::Store;
use corus_mns::peers::Members;
use serde_json::json;
use tokio::sync::watch;

async fn until(members: &mut watch::Receiver<Members>, slots: &[u16]) {
    let waited = tokio::time::timeout(
        Duration::from_secs(10),
        members.wait_for(|m| m.keys().copied().eq(slots.iter().copied())),
    )
    .await
    .map(|r| r.is_ok());
    assert_eq!(
        waited,
        Ok(true),
        "members never became {slots:?}: {:?}",
        members.borrow()
    );
}

async fn two_workers(a: Store, b: Store) {
    let mut first = a.peers(json!({ "n2": "10.0.0.1" }), 4).await;
    let mut second = b.peers(json!({ "n2": "10.0.0.2" }), 4).await;
    assert_ne!(first.slot(), second.slot());
    let mut slots = [first.slot(), second.slot()];
    slots.sort();

    // Each sees both, with what each published.
    let mut members = first.members();
    until(&mut members, &slots).await;
    assert_eq!(members.borrow()[&second.slot()], json!({ "n2": "10.0.0.2" }));
    until(&mut second.members(), &slots).await;

    // Mail goes to the slot it is sent to.
    let mut inbox = second.inbox().unwrap();
    first.send(second.slot(), b"hello").await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), inbox.recv())
        .await
        .unwrap();
    assert_eq!(got.as_deref(), Some(&b"hello"[..]));
    assert!(first.inbox().unwrap().try_recv().is_err());

    // Records written by one are read by the other, the latest winning.
    second.put("gnb", "10.1.1.1", &json!({ "v": 1 })).await.unwrap();
    second.put("gnb", "10.1.1.1", &json!({ "v": 2 })).await.unwrap();
    assert_eq!(first.get("gnb", "10.1.1.1").await.unwrap(), Some(json!({ "v": 2 })));
    assert_eq!(first.get("gnb", "10.1.1.2").await.unwrap(), None);
    second.put("gnb", "10.1.1.3", &json!({ "v": 3 })).await.unwrap();
    let all = first.list("gnb").await.unwrap();
    assert_eq!(all.keys().collect::<Vec<_>>(), ["10.1.1.1", "10.1.1.3"]);
    assert!(first.list("amf").await.unwrap().is_empty());
    assert!(first.remove("gnb", "10.1.1.3").await.unwrap());
    assert!(!second.remove("gnb", "10.1.1.3").await.unwrap());
    assert_eq!(second.list("gnb").await.unwrap().len(), 1);

    // One leaves; the other sees it go, and its slot is free again.
    let gone = second.slot();
    drop(second);
    until(&mut members, &[first.slot()]).await;
    let third = b.peers(json!({ "n2": "10.0.0.3" }), 4).await;
    assert_eq!(third.slot(), gone);
}

#[tokio::test]
async fn in_memory() {
    let store = Store::memory();
    two_workers(store.clone(), store).await;
}

/// Needs `CORUS_TEST_DATABASE_URL`; skipped without it.
#[tokio::test]
async fn on_postgres() {
    let Ok(url) = std::env::var("CORUS_TEST_DATABASE_URL") else {
        eprintln!("CORUS_TEST_DATABASE_URL is not set: skipped");
        return;
    };
    let config = corus_mns::StoreConfig::Postgres { url };
    let key = format!("test-{}", uuid::Uuid::new_v4());
    two_workers(
        Store::open(&config, &key).await.unwrap(),
        Store::open(&config, &key).await.unwrap(),
    )
    .await;
}
