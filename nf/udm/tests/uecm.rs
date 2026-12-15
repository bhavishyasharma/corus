//! UE context management against a running UDM and UDR: the AMF's
//! registration for 3GPP access and its purge.

use corus_sbi::client::{ClientError, SbiClient};
use corus_udm::Config;
use corus_udr::SubscriberStore;
use corus_udr::provision::{Profile, set_profile};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const SUPI: &str = "imsi-001010000000001";

async fn start() -> (String, SbiClient, Vec<oneshot::Sender<()>>) {
    let store = SubscriberStore::memory();
    set_profile(&store, SUPI, &Profile::default()).await.unwrap();
    let udr_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let udr_root = format!("http://{}", udr_listener.local_addr().unwrap());
    let (udr_stop, udr_stopped) = oneshot::channel();
    tokio::spawn(corus_udr::serve(udr_listener, store, async {
        let _ = udr_stopped.await;
    }));
    let mut config = Config::default();
    config.udr.api_root = Some(udr_root);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uecm = format!("http://{}/nudm-uecm/v1", listener.local_addr().unwrap());
    let (stop, stopped) = oneshot::channel();
    tokio::spawn(corus_udm::serve(listener, config, async {
        let _ = stopped.await;
    }));
    (uecm, SbiClient::new().unwrap(), vec![udr_stop, stop])
}

fn guami(amf_id: &str) -> Value {
    json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": amf_id })
}

fn problem(e: ClientError) -> (u16, Option<String>) {
    match e {
        ClientError::Problem(p) => (p.status.as_u16(), p.cause().map(|c| c.to_string())),
        other => panic!("expected a problem, got {other:?}"),
    }
}

/// Only the registered AMF may purge the UE's context; once it has, the
/// registration carries `purgeFlag`.
#[tokio::test]
async fn the_registered_amf_purges_the_ue_context() {
    let (uecm, client, _stops) = start().await;
    let url = format!("{uecm}/{SUPI}/registrations/amf-3gpp-access");
    let purge = |amf_id: &str| json!({ "guami": guami(amf_id), "purgeFlag": true });

    // Nothing registered yet.
    let e = client
        .merge_patch::<_, Value>(&url, &purge("cafe00"))
        .await
        .unwrap_err();
    assert_eq!(problem(e), (404, Some("CONTEXT_NOT_FOUND".into())));

    let registration = json!({
        "amfInstanceId": "5f8e7c1a-0000-4000-8000-000000000001",
        "deregCallbackUri": "http://amf.invalid/namf-callback/v1/dereg-notify",
        "guami": guami("cafe00"),
        "ratType": "NR",
    });
    client.put::<_, Value>(&url, &registration).await.unwrap();

    // Another AMF's GUAMI.
    let e = client
        .merge_patch::<_, Value>(&url, &purge("beef00"))
        .await
        .unwrap_err();
    assert_eq!(problem(e), (403, Some("INVALID_GUAMI".into())));
    // No GUAMI at all.
    let e = client
        .merge_patch::<_, Value>(&url, &json!({ "purgeFlag": true }))
        .await
        .unwrap_err();
    assert_eq!(problem(e).0, 400);

    let response = client.merge_patch::<_, Value>(&url, &purge("CAFE00")).await.unwrap();
    assert_eq!(response.status.as_u16(), 204);
    let stored = client.get::<Value>(&url).await.unwrap().body.unwrap();
    assert_eq!(stored["purgeFlag"], true);
    assert_eq!(stored["deregCallbackUri"], registration["deregCallbackUri"]);
}
