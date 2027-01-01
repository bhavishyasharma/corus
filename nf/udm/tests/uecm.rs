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
    start_with(Config::default()).await
}

/// With `config` (its UDR set here).
async fn start_with(mut config: Config) -> (String, SbiClient, Vec<oneshot::Sender<()>>, SubscriberStore, String) {
    let store = SubscriberStore::memory();
    set_profile(&store, SUPI, &Profile::default()).await.unwrap();
    let udr_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let udr_root = format!("http://{}", udr_listener.local_addr().unwrap());
    let (udr_stop, udr_stopped) = oneshot::channel();
    tokio::spawn(corus_udr::serve(udr_listener, store.clone(), async {
        let _ = udr_stopped.await;
    }));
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

/// The AMF registration's checks (TS 29.503 §5.3.2.2.2 step 2c; UDM D6):
/// 403 with the subscription's restrictions, and with the operator's
/// roaming partners and authentication policy when it sets them.
#[tokio::test]
async fn registrations_the_subscription_does_not_allow() {
    let register = |client: SbiClient, url: String, mcc: &str, mnc: &str, rat: &str| {
        let body = json!({
            "amfInstanceId": "5f8e7c1a-0000-4000-8000-000000000001",
            "deregCallbackUri": "http://amf.invalid/dereg",
            "guami": { "plmnId": { "mcc": mcc, "mnc": mnc }, "amfId": "cafe00" },
            "ratType": rat,
        });
        async move {
            client
                .put::<_, Value>(&url, &body)
                .await
                .map(|r| r.status.as_u16())
                .map_err(problem)
        }
    };
    let forbidden = |cause: &str| Err((403, Some(cause.to_string())));
    let problem_of = |r: Result<u16, (u16, Option<String>)>| r.unwrap_err();
    let am_data = corus_udr::store::Key::new(SUPI, "am-data");

    let (uecm, client, _stops, store, _) = start_with_store().await;
    let url = format!("{uecm}/{SUPI}/registrations/amf-3gpp-access");
    let reg = |rat: &'static str| register(client.clone(), url.clone(), "001", "01", rat);
    let am = store.get(&am_data).await.unwrap().unwrap();
    let restrict = |field: &str, values: Value| {
        let mut am = am.clone();
        am[field] = values;
        am
    };
    store
        .put(&am_data, restrict("ratRestrictions", json!(["NR"])))
        .await
        .unwrap();
    assert_eq!(reg("NR").await, forbidden("RAT_NOT_ALLOWED"));
    assert_eq!(reg("EUTRA").await, Ok(201));
    store
        .put(&am_data, restrict("coreNetworkTypeRestrictions", json!(["EPC"])))
        .await
        .unwrap();
    assert_eq!(reg("NR").await, Ok(200));
    store
        .put(&am_data, restrict("coreNetworkTypeRestrictions", json!(["5GC"])))
        .await
        .unwrap();
    assert_eq!(reg("NR").await, forbidden("ACCESS_NOT_ALLOWED"));
    store.delete(&am_data).await.unwrap();
    assert_eq!(
        problem_of(reg("NR").await),
        (404, Some("USER_NOT_FOUND".into())),
        "no subscriber"
    );
    let credentials = corus_udr::provision::Credentials {
        supi: SUPI.into(),
        k: "465b5ce8b199b49faa5f0a2ee238a6bc".into(),
        opc: "cd63cb71954a9f4e48a5994e37a02baf".into(),
        amf: "8000".into(),
        sqn: "000000000000".into(),
        eap_aka_prime: false,
        akma: false,
    };
    corus_udr::provision::add(&store, &credentials).await.unwrap();
    store.delete(&am_data).await.unwrap();
    assert_eq!(
        reg("NR").await,
        forbidden("UNKNOWN_5GS_SUBSCRIPTION"),
        "no 5GS subscription"
    );

    let mut config = Config::default();
    config.uecm.roaming_partners = Some(vec![corus_udm::config::Plmn {
        mcc: "002".into(),
        mnc: "02".into(),
        nid: None,
    }]);
    config.uecm.require_authentication = true;
    let (uecm, client, _stops, store, _) = start_with(config).await;
    let url = format!("{uecm}/{SUPI}/registrations/amf-3gpp-access");
    let reg = |mcc: &'static str, mnc: &'static str| register(client.clone(), url.clone(), mcc, mnc, "NR");
    assert_eq!(reg("003", "03").await, forbidden("ROAMING_NOT_ALLOWED"));
    assert_eq!(
        reg("001", "01").await,
        forbidden("REAUTHENTICATION_REQUIRED"),
        "never authenticated"
    );
    let status = corus_udr::store::Key::new(SUPI, "authentication-status");
    let authenticated = |success: bool, network: &str| {
        json!({
            "nfInstanceId": "4947a69a-f61b-4bc1-b9da-47c9c5d14b64",
            "success": success,
            "timeStamp": "2026-12-25T10:00:00Z",
            "authType": "5G_AKA",
            "servingNetworkName": network,
        })
    };
    store
        .put(&status, authenticated(false, "5G:mnc001.mcc001.3gppnetwork.org"))
        .await
        .unwrap();
    assert_eq!(reg("001", "01").await, forbidden("REAUTHENTICATION_REQUIRED"), "failed");
    store
        .put(&status, authenticated(true, "5G:mnc001.mcc001.3gppnetwork.org"))
        .await
        .unwrap();
    assert_eq!(reg("001", "01").await, Ok(201));
    assert_eq!(
        reg("002", "02").await,
        forbidden("REAUTHENTICATION_REQUIRED"),
        "another network"
    );
    store
        .put(&status, authenticated(true, "5G:mnc002.mcc002.3gppnetwork.org"))
        .await
        .unwrap();
    assert_eq!(reg("002", "02").await, Ok(200), "a roaming partner");

    // An NAI is at home in the PLMN that its realm names, if any.
    for (supi, home) in [
        ("nai-a@5gc.mnc001.mcc001.3gppnetwork.org", true),
        ("nai-a@example.com", false),
        ("nai-a@xmnc001.mcc001.3gppnetwork.org", false),
    ] {
        let key = |resource: &'static str| corus_udr::store::Key::new(supi, resource);
        store.put(&key("am-data"), am.clone()).await.unwrap();
        store
            .put(
                &key("authentication-status"),
                authenticated(true, "5G:mnc001.mcc001.3gppnetwork.org"),
            )
            .await
            .unwrap();
        let url = format!("{uecm}/{supi}/registrations/amf-3gpp-access");
        let expected = if home {
            Ok(201)
        } else {
            forbidden("ROAMING_NOT_ALLOWED")
        };
        assert_eq!(
            register(client.clone(), url, "001", "01", "NR").await,
            expected,
            "{supi}"
        );
    }
}

/// An SNPN is not the PLMN with its PLMN ID (ADR 0027): to register an AMF
/// there, it is to be named, and the UE to have authenticated there.
#[tokio::test]
async fn the_amf_of_an_snpn() {
    const NID: &str = "000007ed9d5";
    let snpn = |nid: &str| corus_udm::config::Plmn {
        mcc: "001".into(),
        mnc: "01".into(),
        nid: Some(nid.into()),
    };
    let status = corus_udr::store::Key::new(SUPI, "authentication-status");
    let authenticated = |network: &str| {
        json!({
            "nfInstanceId": "4947a69a-f61b-4bc1-b9da-47c9c5d14b64",
            "success": true,
            "timeStamp": "2026-12-25T10:00:00Z",
            "authType": "5G_AKA",
            "servingNetworkName": network,
        })
    };
    // Of the PLMN, with the SNPN as a partner or not; and of the SNPN.
    for (nid, partners, in_plmn, in_snpn) in [
        (None, vec![], true, false),
        (None, vec![snpn(NID)], true, true),
        (None, vec![snpn("000007ed9d6")], true, false),
        (Some(NID), vec![], false, true),
    ] {
        let mut config = Config {
            nid: nid.map(str::to_string),
            ..Default::default()
        };
        config.uecm.roaming_partners = Some(partners);
        config.uecm.require_authentication = true;
        let (uecm, client, _stops, store, _) = start_with(config).await;
        let url = format!("{uecm}/{SUPI}/registrations/amf-3gpp-access");
        let register = async |nid: Option<&str>| {
            let mut plmn = json!({ "mcc": "001", "mnc": "01" });
            if let Some(nid) = nid {
                plmn["nid"] = json!(nid);
            }
            let registration = json!({
                "amfInstanceId": "4947a69a-f61b-4bc1-b9da-47c9c5d14b64",
                "deregCallbackUri": "http://127.0.0.1:1/dereg",
                "guami": { "plmnId": plmn, "amfId": "010040" },
                "ratType": "NR",
            });
            match client.put::<_, Value>(&url, &registration).await {
                Ok(_) => "registered".to_string(),
                Err(corus_sbi::client::ClientError::Problem(p)) => p.cause().unwrap_or_default().to_string(),
                Err(e) => panic!("{e}"),
            }
        };
        let plmns_name = "5G:mnc001.mcc001.3gppnetwork.org";
        let snpns_name = format!("{plmns_name}:{}", NID.to_ascii_uppercase());
        for (network, name, other, home) in [
            (None, plmns_name, snpns_name.as_str(), in_plmn),
            (Some(NID), snpns_name.as_str(), plmns_name, in_snpn),
        ] {
            store.put(&status, authenticated(other)).await.unwrap();
            let refused = if home {
                "REAUTHENTICATION_REQUIRED"
            } else {
                "ROAMING_NOT_ALLOWED"
            };
            assert_eq!(register(network).await, refused, "{nid:?} {network:?}");
            store.put(&status, authenticated(name)).await.unwrap();
            let expected = if home { "registered" } else { "ROAMING_NOT_ALLOWED" };
            assert_eq!(register(network).await, expected, "{nid:?} {network:?}");
        }
    }
}

/// The UE context in SMF data (TS 29.503 §5.2.2.2.7): the PDU sessions of
/// the SMF registrations, read and monitored through Nudm_SDM; an SDM
/// subscription to it is notified as SMFs register and deregister.
#[tokio::test]
async fn the_ue_context_in_smf_data_follows_the_smf_registrations() {
    let (uecm, client, _stops) = start().await;
    let sdm = uecm.replace("/nudm-uecm/v1", "/nudm-sdm/v2");
    let (amf, mut notified) = sink().await;
    let context = format!("{sdm}/{SUPI}/ue-context-in-smf-data");
    let smf = "5f8e7c1a-0000-4000-8000-000000000002";
    let plmn = json!({ "mcc": "001", "mnc": "01" });

    let body = client.get::<Value>(&context).await.unwrap().body.unwrap();
    assert_eq!(body, json!({}), "no PDU session yet");
    let e = client
        .get::<Value>(&format!("{sdm}/imsi-001019999999999/ue-context-in-smf-data"))
        .await
        .unwrap_err();
    assert_eq!(problem(e), (404, Some("USER_NOT_FOUND".into())));

    let subscription = json!({
        "nfInstanceId": "5f8e7c1a-0000-4000-8000-000000000001",
        "callbackReference": format!("{amf}/amf/sdm-change"),
        "monitoredResourceUris": [format!("{sdm}/{SUPI}/ue-context-in-smf-data")],
    });
    let created = client
        .post::<_, Value>(&format!("{sdm}/{SUPI}/sdm-subscriptions"), &subscription)
        .await
        .unwrap();
    assert_eq!(created.status.as_u16(), 201);

    let registration = json!({
        "smfInstanceId": smf,
        "pduSessionId": 5,
        "singleNssai": { "sst": 1 },
        "dnn": "internet",
        "plmnId": plmn,
    });
    let session = format!("{uecm}/{SUPI}/registrations/smf-registrations/5");
    client.put::<_, Value>(&session, &registration).await.unwrap();
    let expected = json!({ "pduSessions": { "5": {
        "dnn": "internet", "smfInstanceId": smf, "plmnId": plmn, "singleNssai": { "sst": 1 },
    }}});
    let body = client.get::<Value>(&context).await.unwrap().body.unwrap();
    assert_eq!(body, expected);
    let (path, body) = notified.recv().await.unwrap();
    assert_eq!(path, "/amf/sdm-change");
    assert_eq!(
        body["notifyItems"][0]["resourceId"],
        json!(format!("{sdm}/{SUPI}/ue-context-in-smf-data"))
    );
    assert_eq!(
        body["notifyItems"][0]["changes"],
        json!([{ "op": "REPLACE", "path": "", "newValue": expected }])
    );

    client.delete::<Value>(&session).await.unwrap();
    let (_, body) = notified.recv().await.unwrap();
    assert_eq!(
        body["notifyItems"][0]["changes"][0]["newValue"],
        json!({}),
        "the session is gone"
    );
}

/// The old SMF of a PDU session is told that another registered for it
/// (TS 29.503 §5.3.2.3.2; UDM D7), but not itself or one of its SMF Set;
/// and does not delete or modify the other's registration.
#[tokio::test]
async fn the_old_smf_of_a_pdu_session_is_deregistered() {
    let (uecm, client, _stops) = start().await;
    let (nf, mut notified) = sink().await;
    let session = format!("{uecm}/{SUPI}/registrations/smf-registrations/5");
    let id = |n: u8| format!("5f8e7c1a-0000-4000-8000-0000000000{n:02}");
    let set = "set1.smfset.5gc.mnc001.mcc001";
    let register = |n: u8, more: Value| {
        let mut body = json!({
            "smfInstanceId": id(n),
            "pduSessionId": 5,
            "singleNssai": { "sst": 1 },
            "dnn": "internet",
            "plmnId": { "mcc": "001", "mnc": "01" },
            "deregCallbackUri": format!("{nf}/smf/{n}"),
        });
        for (k, v) in more.as_object().unwrap() {
            body[k] = v.clone();
        }
        let (client, session) = (client.clone(), session.clone());
        async move { client.put::<_, Value>(&session, &body).await.unwrap().status.as_u16() }
    };
    let told = |reason: &str, new: u8| json!({ "deregReason": reason, "pduSessionId": 5, "newSmfInstanceId": id(new) });

    assert_eq!(register(1, json!({})).await, 201);
    assert_eq!(register(1, json!({})).await, 200, "the same SMF");
    assert_eq!(register(2, json!({})).await, 200);
    let expected = ("/smf/1".to_string(), told("DUPLICATE_PDU_SESSION", 2));
    assert_eq!(notified.recv().await.unwrap(), expected);
    let transferred = json!({ "registrationReason": "SMF_CONTEXT_TRANSFERRED", "smfSetId": set });
    register(3, transferred).await;
    let expected = ("/smf/2".to_string(), told("SMF_CONTEXT_TRANSFERRED", 3));
    assert_eq!(notified.recv().await.unwrap(), expected);
    // Of the same set: not told. The next one is, so nothing was sent.
    register(4, json!({ "smfSetId": set.to_uppercase() })).await;
    register(5, json!({ "epdgInd": true })).await;
    let expected = ("/smf/4".to_string(), told("DUPLICATE_PDU_SESSION_EPDG", 5));
    assert_eq!(notified.recv().await.unwrap(), expected);
    register(
        6,
        json!({ "smfSetId": set, "deregCallbackUri": "http://127.0.0.1:1/gone" }),
    )
    .await;
    assert_eq!(notified.recv().await.unwrap().0, "/smf/5");

    let registered = || async {
        let body = client.get::<Value>(&session).await.unwrap().body.unwrap();
        (body["smfInstanceId"].clone(), body["pgwFqdn"].clone())
    };
    let refused = (422, Some("UNPROCESSABLE_REQUEST".to_string()));
    let patch = |body: Value| {
        let (client, session) = (client.clone(), session.clone());
        async move {
            let answer = client.patch::<_, Value>(&session, &body).await;
            answer.map(|r| r.status.as_u16()).map_err(problem)
        }
    };
    // By the instance, or by the set, whose other instance then has it.
    assert_eq!(
        patch(json!({ "smfInstanceId": id(5), "pgwFqdn": "a.example.com" })).await,
        Err(refused.clone())
    );
    assert_eq!(
        patch(json!({ "smfInstanceId": id(6), "smfSetId": "set2.smfset.5gc.mnc001.mcc001" })).await,
        Err(refused.clone())
    );
    assert_eq!(patch(json!({ "pgwFqdn": "a.example.com" })).await.unwrap_err().0, 400);
    assert_eq!(registered().await, (json!(id(6)), Value::Null));
    assert_eq!(
        patch(json!({ "smfInstanceId": id(6), "pgwFqdn": "a.example.com", "dnn": "ims" })).await,
        Ok(204)
    );
    assert_eq!(registered().await, (json!(id(6)), json!("a.example.com")));
    assert_eq!(
        patch(json!({ "smfInstanceId": id(7), "smfSetId": set, "pgwFqdn": null })).await,
        Ok(204)
    );
    assert_eq!(registered().await, (json!(id(7)), Value::Null));

    // Late deregistrations of others.
    for query in [
        format!("smf-instance-id={}", id(1)),
        "smf-set-id=set2.smfset.5gc.mnc001.mcc001".into(),
    ] {
        let e = client.delete::<Value>(&format!("{session}?{query}")).await.unwrap_err();
        assert_eq!(problem(e), refused);
    }
    let own = format!("{session}?smf-instance-id={}", id(7));
    assert_eq!(client.delete::<Value>(&own).await.unwrap().status.as_u16(), 204);
    assert_eq!(patch(json!({ "smfInstanceId": id(7) })).await.unwrap_err().0, 404);
    assert!(notified.try_recv().is_err(), "no one else was told");
}

/// The old AMF of a UE is told that another registered for it (TS 29.503
/// §5.3.2.3.2; UDM D4), also one of its AMF Set, once the new one is
/// registered; but not itself, nor an AMF that purged the UE.
#[tokio::test]
async fn the_old_amf_of_a_ue_is_deregistered() {
    let (uecm, client, _stops) = start().await;
    let (nf, mut notified) = sink().await;
    let url = format!("{uecm}/{SUPI}/registrations/amf-3gpp-access");
    let register = |n: u8, amf_id: &str, initial: Option<bool>| {
        let mut body = json!({
            "amfInstanceId": format!("5f8e7c1a-0000-4000-8000-0000000000{n:02}"),
            "deregCallbackUri": format!("{nf}/amf/{n}"),
            "guami": guami(amf_id),
            "ratType": "NR",
        });
        if let Some(initial) = initial {
            body["initialRegistrationInd"] = json!(initial);
        }
        let (client, url) = (client.clone(), url.clone());
        async move { client.put::<_, Value>(&url, &body).await.unwrap().status.as_u16() }
    };
    let told = |n: u8, reason: &str| {
        (
            format!("/amf/{n}"),
            json!({ "deregReason": reason, "accessType": "3GPP_ACCESS" }),
        )
    };

    assert_eq!(register(1, "cafe00", Some(true)).await, 201);
    assert_eq!(
        register(1, "cafe01", Some(true)).await,
        200,
        "the same AMF, another GUAMI"
    );
    // Of the same set, then of another.
    assert_eq!(register(2, "cafe02", None).await, 200);
    assert_eq!(notified.recv().await.unwrap(), told(1, "UE_REGISTRATION_AREA_CHANGE"));
    register(3, "caf000", Some(false)).await;
    assert_eq!(notified.recv().await.unwrap(), told(2, "UE_REGISTRATION_AREA_CHANGE"));
    register(4, "cafe00", Some(true)).await;
    assert_eq!(notified.recv().await.unwrap(), told(3, "UE_INITIAL_REGISTRATION"));

    let purge = json!({ "guami": guami("cafe00"), "purgeFlag": true });
    client.merge_patch::<_, Value>(&url, &purge).await.unwrap();
    register(5, "caf000", Some(true)).await;
    register(6, "cafe00", Some(true)).await;
    assert_eq!(
        notified.recv().await.unwrap(),
        told(5, "UE_INITIAL_REGISTRATION"),
        "not AMF 4, which purged the UE"
    );
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(notified.try_recv().is_err(), "nothing else was sent");
}

/// The AMF updates the PEI of its registration; the HSS has the UDM
/// deregister the AMF, which is notified with the reason given and purged;
/// all the UE's registrations are read at once, by SUPI or GPSI.
#[tokio::test]
async fn pei_update_dereg_amf_and_all_registrations() {
    let (uecm, client, _stops, store, _) = start_with_store().await;
    let profile = Profile {
        msisdn: Some("15550000001".into()),
        ..Default::default()
    };
    set_profile(&store, SUPI, &profile).await.unwrap();
    let (nf, mut notified) = sink().await;
    let amf = format!("{uecm}/{SUPI}/registrations/amf-3gpp-access");
    let pei = json!({ "pei": "imei-490154203237518" });
    let dereg = json!({ "deregReason": "UE_INITIAL_REGISTRATION" });
    let names = "registration-dataset-names=AMF_3GPP,SMF_PDU_SESSIONS";

    // Nothing registered.
    let e = client
        .post::<_, Value>(&format!("{amf}/pei-update"), &pei)
        .await
        .unwrap_err();
    assert_eq!(problem(e), (404, Some("CONTEXT_NOT_FOUND".into())));
    let e = client
        .post::<_, Value>(&format!("{amf}/dereg-amf"), &dereg)
        .await
        .unwrap_err();
    assert_eq!(problem(e), (404, Some("CONTEXT_NOT_FOUND".into())));
    let e = client
        .get::<Value>(&format!("{uecm}/{SUPI}/registrations?{names}"))
        .await
        .unwrap_err();
    assert_eq!(problem(e), (404, Some("CONTEXT_NOT_FOUND".into())));

    let registration = json!({
        "amfInstanceId": "5f8e7c1a-0000-4000-8000-000000000001",
        "deregCallbackUri": format!("{nf}/amf/dereg"),
        "guami": guami("cafe00"),
        "ratType": "NR",
    });
    client.put::<_, Value>(&amf, &registration).await.unwrap();
    for (psi, dnn) in [(1, "internet"), (2, "ims")] {
        let smf = json!({
            "smfInstanceId": "5f8e7c1a-0000-4000-8000-000000000002",
            "pduSessionId": psi,
            "singleNssai": { "sst": 1 },
            "dnn": dnn,
            "plmnId": { "mcc": "001", "mnc": "01" },
        });
        client
            .put::<_, Value>(&format!("{uecm}/{SUPI}/registrations/smf-registrations/{psi}"), &smf)
            .await
            .unwrap();
    }

    let response = client
        .post::<_, Value>(&format!("{amf}/pei-update"), &pei)
        .await
        .unwrap();
    assert_eq!(response.status.as_u16(), 204);
    let e = client
        .post::<_, Value>(&format!("{amf}/pei-update"), &json!({}))
        .await
        .unwrap_err();
    assert_eq!(problem(e), (400, Some("MANDATORY_IE_MISSING".into())));

    // By GPSI, the IMS session only.
    let sets = client
        .get::<Value>(&format!("{uecm}/msisdn-15550000001/registrations?{names}&dnn=IMS"))
        .await
        .unwrap()
        .body
        .unwrap();
    assert_eq!(sets["amf3Gpp"]["pei"], "imei-490154203237518");
    let list = sets["smfRegistration"]["smfRegistrationList"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["pduSessionId"], 2);
    for query in ["", "?registration-dataset-names=AMF_3GPP"] {
        let e = client
            .get::<Value>(&format!("{uecm}/{SUPI}/registrations{query}"))
            .await
            .unwrap_err();
        assert_eq!(problem(e).0, 400, "{query}");
    }
    let e = client
        .get::<Value>(&format!("{uecm}/msisdn-19999999999/registrations?{names}"))
        .await
        .unwrap_err();
    assert_eq!(problem(e), (404, Some("USER_NOT_FOUND".into())));

    let response = client
        .post::<_, Value>(&format!("{amf}/dereg-amf"), &dereg)
        .await
        .unwrap();
    assert_eq!(response.status.as_u16(), 204);
    let (path, body) = notified.recv().await.unwrap();
    assert_eq!(path, "/amf/dereg");
    assert_eq!(
        body,
        json!({ "deregReason": "UE_INITIAL_REGISTRATION", "accessType": "3GPP_ACCESS" })
    );
    let stored = client.get::<Value>(&amf).await.unwrap().body.unwrap();
    assert_eq!(stored["purgeFlag"], true);
    let e = client
        .post::<_, Value>(&format!("{amf}/dereg-amf"), &dereg)
        .await
        .unwrap_err();
    assert_eq!(
        problem(e),
        (404, Some("CONTEXT_NOT_FOUND".into())),
        "no longer registered"
    );
}

/// An SMSF's registration for 3GPP access: created, replaced, updated by
/// its set, read by GPSI and as the UE context in SMSF data (whose
/// subscriber is notified), and removed only by whom it still names.
#[tokio::test]
async fn the_smsf_registers_for_3gpp_access() {
    let (uecm, client, _stops, store, _) = start_with_store().await;
    let profile = Profile {
        msisdn: Some("15550000001".into()),
        ..Default::default()
    };
    set_profile(&store, SUPI, &profile).await.unwrap();
    let sdm = uecm.replace("/nudm-uecm/v1", "/nudm-sdm/v2");
    let (nf, mut notified) = sink().await;
    let url = format!("{uecm}/{SUPI}/registrations/smsf-3gpp-access");
    let context = format!("{sdm}/{SUPI}/ue-context-in-smsf-data");
    let plmn = json!({ "mcc": "001", "mnc": "01" });
    let (a, b) = (
        "5f8e7c1a-0000-4000-8000-00000000000a",
        "5f8e7c1a-0000-4000-8000-00000000000b",
    );
    let set = |n: u8| format!("set{n}.smsfset.5gc.mnc001.mcc001");
    let etag = |r: &corus_sbi::client::SbiResponse<Value>| r.headers["etag"].to_str().unwrap().to_string();

    let e = client.get::<Value>(&url).await.unwrap_err();
    assert_eq!(problem(e), (404, Some("CONTEXT_NOT_FOUND".into())));
    let e = client.delete::<Value>(&url).await.unwrap_err();
    assert_eq!(problem(e), (404, Some("CONTEXT_NOT_FOUND".into())));
    let body = client.get::<Value>(&context).await.unwrap().body.unwrap();
    assert_eq!(body, json!({}));
    let e = client
        .put::<_, Value>(&url, &json!({ "smsfInstanceId": a }))
        .await
        .unwrap_err();
    assert_eq!(problem(e), (400, Some("MANDATORY_IE_MISSING".into())));
    let unknown = url.replace(SUPI, "imsi-001019999999999");
    let registration = json!({ "smsfInstanceId": a, "smsfSetId": set(1), "plmnId": plmn });
    let e = client.put::<_, Value>(&unknown, &registration).await.unwrap_err();
    assert_eq!(problem(e), (404, Some("USER_NOT_FOUND".into())));

    let subscription = json!({
        "nfInstanceId": "5f8e7c1a-0000-4000-8000-000000000001",
        "callbackReference": format!("{nf}/sdm-change"),
        "monitoredResourceUris": [context],
    });
    client
        .post::<_, Value>(&format!("{sdm}/{SUPI}/sdm-subscriptions"), &subscription)
        .await
        .unwrap();

    let first = client.put::<_, Value>(&url, &registration).await.unwrap();
    assert_eq!(first.status.as_u16(), 201);
    assert!(
        first.headers["location"]
            .to_str()
            .unwrap()
            .ends_with("/smsf-3gpp-access")
    );
    let info = json!({ "smsfInfo3GppAccess": { "smsfInstanceId": a, "smsfSetId": set(1), "plmnId": plmn } });
    let (_, body) = notified.recv().await.unwrap();
    assert_eq!(body["notifyItems"][0]["resourceId"], context.as_str());
    assert_eq!(body["notifyItems"][0]["changes"][0]["newValue"], info);
    let body = client.get::<Value>(&context).await.unwrap().body.unwrap();
    assert_eq!(body, info);

    // The same SMSF again: another registration, with another ETag.
    let second = client.put::<_, Value>(&url, &registration).await.unwrap();
    assert_eq!(second.status.as_u16(), 200);
    assert_ne!(etag(&first), etag(&second));
    let stale = client.with_header(http::header::IF_MATCH, etag(&first));
    assert_eq!(problem(stale.delete::<Value>(&url).await.unwrap_err()).0, 412);

    // An update: from an SMSF of the set, not from any other.
    let patch = |set_id: String| json!({ "smsfInstanceId": b, "smsfSetId": set_id });
    let e = client.merge_patch::<_, Value>(&url, &patch(set(2))).await.unwrap_err();
    assert_eq!(problem(e).0, 422);
    client.merge_patch::<_, Value>(&url, &patch(set(1))).await.unwrap();
    let names = "registration-dataset-names=SMSF_3GPP,AMF_3GPP";
    let sets = client
        .get::<Value>(&format!("{uecm}/msisdn-15550000001/registrations?{names}"))
        .await
        .unwrap()
        .body
        .unwrap();
    assert_eq!(sets["smsf3Gpp"]["smsfInstanceId"], b);
    let by_gpsi = url.replace(SUPI, "msisdn-15550000001");
    let body = client.get::<Value>(&by_gpsi).await.unwrap().body.unwrap();
    assert_eq!(body, sets["smsf3Gpp"]);

    let third = client.put::<_, Value>(&url, &registration).await.unwrap();
    let e = client
        .delete::<Value>(&format!("{url}?smsf-set-id={}", set(2)))
        .await
        .unwrap_err();
    assert_eq!(problem(e).0, 422);
    let current = client.with_header(http::header::IF_MATCH, etag(&third));
    current.delete::<Value>(&url).await.unwrap();
    assert_eq!(problem(client.get::<Value>(&url).await.unwrap_err()).0, 404);
}

/// An AMF registers for its own PLMN only, if it comes from another; its
/// An SMF of another PLMN, of a session that breaks out there, registers
/// itself for that PLMN only.
#[tokio::test]
async fn an_smf_of_another_plmn() {
    let (uecm, client, _stops) = start().await;
    let url = format!("{uecm}/{SUPI}/registrations/smf-registrations/5");
    let registration = |mnc: &str| {
        json!({
            "smfInstanceId": "5f8e7c1a-0000-4000-8000-000000000001",
            "pduSessionId": 5,
            "singleNssai": { "sst": 1 },
            "dnn": "internet",
            "plmnId": { "mcc": "001", "mnc": mnc },
        })
    };
    let client = client.with_header(
        http::HeaderName::from_static("3gpp-sbi-originating-network-id"),
        "001-02".into(),
    );
    let e = client.put::<_, Value>(&url, &registration("01")).await.unwrap_err();
    assert_eq!(problem(e).0, 403);
    client.put::<_, Value>(&url, &registration("02")).await.unwrap();
}

/// notifications say what they are (TS 29.500 §5.2.3.2.3), for the SEPPs.
#[tokio::test]
async fn an_amf_of_another_plmn() {
    let (uecm, client, _stops) = start().await;
    let url = format!("{uecm}/{SUPI}/registrations/amf-3gpp-access");
    let (tx, mut callbacks) = tokio::sync::mpsc::unbounded_channel();
    let app = axum::Router::new().fallback(move |headers: http::HeaderMap| {
        let _ = tx.send(
            headers
                .get("3gpp-sbi-callback")
                .map(|v| v.to_str().unwrap().to_string()),
        );
        async { http::StatusCode::NO_CONTENT }
    });
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let amf = format!("http://{}/dereg", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await });
    let registration = |id: u8, mnc: &str| {
        json!({
            "amfInstanceId": format!("5f8e7c1a-0000-4000-8000-00000000000{id}"),
            "deregCallbackUri": amf,
            "guami": { "plmnId": { "mcc": "001", "mnc": mnc }, "amfId": "cafe00" },
            "ratType": "NR",
        })
    };
    let from = |origin: &str| {
        client.with_header(
            http::HeaderName::from_static("3gpp-sbi-originating-network-id"),
            origin.into(),
        )
    };
    for (origin, mnc) in [("001-03", "02"), ("001-02", "01"), ("nonsense", "02")] {
        let e = from(origin)
            .put::<_, Value>(&url, &registration(1, mnc))
            .await
            .unwrap_err();
        assert_eq!(problem(e).0, 403, "{origin}");
    }
    from("001-02")
        .put::<_, Value>(&url, &registration(1, "02"))
        .await
        .unwrap();
    // It is told of the next one.
    client.put::<_, Value>(&url, &registration(2, "01")).await.unwrap();
    let callback = tokio::time::timeout(std::time::Duration::from_secs(5), callbacks.recv())
        .await
        .expect("the old AMF is told");
    assert_eq!(
        callback.unwrap().as_deref(),
        Some("Nudm_UECM_DeregistrationNotification")
    );
}
