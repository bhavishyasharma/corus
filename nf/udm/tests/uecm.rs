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
    let (uecm, client, stops, _, _) = start_with_store().await;
    (uecm, client, stops)
}

/// Also the store, and the UDR's apiRoot.
async fn start_with_store() -> (String, SbiClient, Vec<oneshot::Sender<()>>, SubscriberStore, String) {
    let store = SubscriberStore::memory();
    set_profile(&store, SUPI, &Profile::default()).await.unwrap();
    let udr_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let udr_root = format!("http://{}", udr_listener.local_addr().unwrap());
    let (udr_stop, udr_stopped) = oneshot::channel();
    tokio::spawn(corus_udr::serve(udr_listener, store.clone(), async {
        let _ = udr_stopped.await;
    }));
    let mut config = Config::default();
    config.udr.api_root = Some(udr_root.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uecm = format!("http://{}/nudm-uecm/v1", listener.local_addr().unwrap());
    let (stop, stopped) = oneshot::channel();
    tokio::spawn(corus_udm::serve(listener, config, async {
        let _ = stopped.await;
    }));
    (uecm, SbiClient::new().unwrap(), vec![udr_stop, stop], store, udr_root)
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

/// A server taking notifications on any path: what it was sent, by path.
async fn sink() -> (String, tokio::sync::mpsc::UnboundedReceiver<(String, Value)>) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let app = axum::Router::new().fallback(move |uri: http::Uri, axum::Json(body): axum::Json<Value>| {
        let tx = tx.clone();
        async move {
            let _ = tx.send((uri.path().to_string(), body));
            http::StatusCode::NO_CONTENT
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    (root, rx)
}

/// P-CSCF restoration (TS 29.503 §5.3.2.7, §5.3.2.8): the HSS's trigger
/// reaches the SMFs registered with a callback for it, else the AMF; with
/// neither, 404 CONTEXT_NOT_FOUND.
#[tokio::test]
async fn p_cscf_restoration_reaches_the_registered_nfs() {
    let (uecm, client, _stops) = start().await;
    let (nf, mut notified) = sink().await;
    let restore = format!("{uecm}/restore-pcscf");
    let trigger = json!({ "supi": SUPI, "failedPcscf": { "ipv4Addrs": ["10.1.0.5"] } });

    let e = client.post::<_, Value>(&restore, &trigger).await.unwrap_err();
    assert_eq!(problem(e), (404, Some("CONTEXT_NOT_FOUND".into())), "nobody registered");

    // The AMF, with a callback.
    client
        .put::<_, Value>(
            &format!("{uecm}/{SUPI}/registrations/amf-3gpp-access"),
            &json!({
                "amfInstanceId": "5f8e7c1a-0000-4000-8000-000000000001",
                "deregCallbackUri": format!("{nf}/amf/dereg"),
                "pcscfRestorationCallbackUri": format!("{nf}/amf/pcscf"),
                "guami": guami("cafe00"),
                "ratType": "NR",
            }),
        )
        .await
        .unwrap();
    let response = client.post::<_, Value>(&restore, &trigger).await.unwrap();
    assert_eq!(response.status.as_u16(), 204);
    let (path, body) = notified.recv().await.unwrap();
    assert_eq!(path, "/amf/pcscf", "the AMF, as no SMF has a callback");
    assert_eq!(
        body,
        json!({ "supi": SUPI, "failedPcscf": { "ipv4Addrs": ["10.1.0.5"] } })
    );

    // Two PDU sessions; the IMS one's SMF gave a callback.
    for (psi, callback) in [(1, None), (2, Some(format!("{nf}/smf/pcscf/2")))] {
        let mut registration = json!({
            "smfInstanceId": "5f8e7c1a-0000-4000-8000-000000000002",
            "pduSessionId": psi,
            "singleNssai": { "sst": 1 },
            "dnn": if psi == 1 { "internet" } else { "ims" },
            "plmnId": { "mcc": "001", "mnc": "01" },
        });
        if let Some(callback) = callback {
            registration["pcscfRestorationCallbackUri"] = json!(callback);
        }
        client
            .put::<_, Value>(
                &format!("{uecm}/{SUPI}/registrations/smf-registrations/{psi}"),
                &registration,
            )
            .await
            .unwrap();
    }
    let response = client
        .post::<_, Value>(&restore, &json!({ "supi": SUPI }))
        .await
        .unwrap();
    assert_eq!(response.status.as_u16(), 204);
    let (path, body) = notified.recv().await.unwrap();
    assert_eq!(path, "/smf/pcscf/2", "the IMS session's SMF, not the AMF");
    assert_eq!(body, json!({ "supi": SUPI }));
    assert!(notified.try_recv().is_err(), "no one else");

    let e = client
        .post::<_, Value>(&restore, &json!({ "failedPcscf": {} }))
        .await
        .unwrap_err();
    assert_eq!(problem(e).0, 400, "no SUPI");
}

/// Subscription withdrawal (TS 23.502 §4.2.2.3.3; UDM D5): when the UE's
/// `am-data` goes, alone or with the whole subscriber, the registered AMF,
/// and only the latest, is told SUBSCRIPTION_WITHDRAWN and its
/// registration is purged; a purged registration is no longer watched.
#[tokio::test]
async fn subscription_withdrawal_reaches_the_registered_amf() {
    let (uecm, client, _stops, store, udr_root) = start_with_store().await;
    let (nf, mut notified) = sink().await;
    let url = format!("{uecm}/{SUPI}/registrations/amf-3gpp-access");
    let register = |amf: &'static str| {
        let (client, url) = (client.clone(), url.clone());
        let body = json!({
            "amfInstanceId": "5f8e7c1a-0000-4000-8000-000000000001",
            "deregCallbackUri": format!("{nf}/{amf}/dereg"),
            "guami": guami("cafe00"),
            "ratType": "NR",
        });
        async move { client.put::<_, Value>(&url, &body).await.unwrap() }
    };
    let watched = || {
        let client = client.clone();
        let url = format!("{udr_root}/nudr-dr/v2/subscription-data/subs-to-notify?ue-id={SUPI}");
        async move { client.get::<Value>(&url).await.unwrap().body.unwrap() }
    };
    let withdrawn = json!({ "deregReason": "SUBSCRIPTION_WITHDRAWN", "accessType": "3GPP_ACCESS" });
    let am_data = corus_udr::store::Key::new(SUPI, "am-data");

    // The UE moves to AMF b: only b is watched for.
    register("a").await;
    register("b").await;
    let subs = watched().await;
    assert_eq!(subs.as_array().unwrap().len(), 1, "{subs}");
    assert_eq!(subs[0]["originalCallbackReference"], format!("{nf}/b/dereg"));
    // The AMF and its AMF Set, for another AMF of the set should it go.
    let callback = subs[0]["callbackReference"].as_str().unwrap();
    assert!(
        callback.contains("/5f8e7c1a-0000-4000-8000-000000000001/") && callback.ends_with(".amfset.5gc.mnc001.mcc001"),
        "{callback}"
    );

    // A change is no withdrawal; a removal is.
    let doc = store.get(&am_data).await.unwrap().unwrap();
    store.put(&am_data, doc.clone()).await.unwrap();
    store.delete(&am_data).await.unwrap();
    let (path, body) = notified.recv().await.unwrap();
    assert_eq!((path.as_str(), &body), ("/b/dereg", &withdrawn));
    let mut purged = false;
    for _ in 0..100 {
        if client.get::<Value>(&url).await.unwrap().body.unwrap()["purgeFlag"] == true {
            purged = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(purged, "the registration is purged");
    assert_eq!(watched().await, json!([]));

    // Purged by the AMF: nothing to withdraw.
    store.put(&am_data, doc).await.unwrap();
    register("c").await;
    client
        .merge_patch::<_, Value>(&url, &json!({ "guami": guami("cafe00"), "purgeFlag": true }))
        .await
        .unwrap();
    assert_eq!(watched().await, json!([]));

    // The whole subscriber goes.
    register("d").await;
    corus_udr::provision::delete(&store, SUPI).await.unwrap();
    let (path, body) = notified.recv().await.unwrap();
    assert_eq!((path.as_str(), &body), ("/d/dereg", &withdrawn));
    // Nothing else was sent.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(notified.try_recv().is_err());
}
