//! Shared data (TS 29.505 `subscription-data/shared-data`).

use corus_sbi::client::{ClientError, SbiClient};
use corus_udr::SubscriberStore;
use corus_udr::provision::set_shared_data;
use serde_json::{Value, json};
use tokio::net::TcpListener;

#[tokio::test]
async fn shared_data_is_read_by_id() {
    let store = SubscriberStore::memory();
    let doc = |id: &str| json!({ "sharedDataId": id, "sharedAmData": { "rfspIndex": 3 } });
    for id in ["00101-a", "00101-b"] {
        set_shared_data(&store, doc(id)).await.unwrap();
    }
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!(
        "http://{}/nudr-dr/v2/subscription-data/shared-data",
        l.local_addr().unwrap()
    );
    tokio::spawn(corus_udr::serve(l, store, std::future::pending()));
    let client = SbiClient::new().unwrap();
    let get = |path: &str| {
        let (client, url) = (client.clone(), format!("{base}{path}"));
        async move {
            match client.get::<Value>(&url).await {
                Ok(r) => Ok(r.body.unwrap()),
                Err(ClientError::Problem(p)) => Err(p.status.as_u16()),
                Err(e) => panic!("{e}"),
            }
        }
    };
    assert_eq!(get("/00101-a").await, Ok(doc("00101-a")));
    assert_eq!(
        get("?shared-data-ids=00101-b,00101-none,00101-a").await,
        Ok(json!([doc("00101-b"), doc("00101-a")]))
    );
    assert_eq!(get("/00101-none").await, Err(404));
    assert_eq!(get("?shared-data-ids=00101-none").await, Err(404));
    assert_eq!(get("").await, Err(400));
}
