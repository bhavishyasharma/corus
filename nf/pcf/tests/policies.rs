//! The PCF over HTTP/2, as the SMF and AMF use it.

use std::sync::Arc;

use corus_pcf::{Config, Pcf};
use corus_sbi::client::{ClientError, SbiClient};
use http::{StatusCode, header};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

async fn start(config: &str) -> (String, Arc<Pcf>, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}", listener.local_addr().unwrap());
    let (stop, stopped) = oneshot::channel::<()>();
    let (started, pcf) = oneshot::channel();
    let config = Config::from_toml(config).unwrap();
    tokio::spawn(corus_pcf::serve_with(
        listener,
        config,
        async {
            let _ = stopped.await;
        },
        move |pcf| {
            let _ = started.send(pcf);
        },
    ));
    (root, pcf.await.unwrap(), stop)
}

const CONFIG: &str = r#"
[[sm-policies]]
dnn = "internet"
max-session-ambr-downlink = "100 Mbps"
5qi = 8

[[am-policies]]
rfsp = 3
max-ue-ambr-uplink = "50 Mbps"
"#;

fn context() -> Value {
    json!({
        "supi": "imsi-001010000000001",
        "pduSessionId": 1,
        "pduSessionType": "IPV4",
        "dnn": "internet",
        "notificationUri": "http://127.0.0.1:7782/nsmf-callback/v1/sm-policy-notify/1",
        "sliceInfo": { "sst": 1 },
        "subsSessAmbr": { "uplink": "200 Mbps", "downlink": "500 Mbps" },
        "subsDefQos": { "5qi": 9, "arp": { "priorityLevel": 8, "preemptCap": "NOT_PREEMPT", "preemptVuln": "NOT_PREEMPTABLE" } },
        "suppFeat": "0",
    })
}

#[tokio::test]
async fn sm_policy_association() {
    let (root, pcf, _stop) = start(CONFIG).await;
    let client = SbiClient::new().unwrap();
    let url = format!("{root}/npcf-smpolicycontrol/v1/sm-policies");
    let created = client.post::<_, Value>(&url, &context()).await.unwrap();
    assert_eq!(created.status, StatusCode::CREATED);
    let location = created.headers[header::LOCATION].to_str().unwrap().to_string();
    assert!(location.starts_with(&url), "{location}");
    let decision = created.body.unwrap();
    let rule = &decision["sessRules"]["session-rule-1"];
    assert_eq!(
        rule["authSessAmbr"],
        json!({ "uplink": "200 Mbps", "downlink": "100 Mbps" })
    );
    assert_eq!(rule["authDefQos"]["5qi"], 8);
    assert_eq!(rule["authDefQos"]["arp"]["priorityLevel"], 8);
    assert_eq!(decision["suppFeat"], "0");
    assert_eq!(pcf.sm_policies.count(), 1);

    let read = client.get::<Value>(&location).await.unwrap().body.unwrap();
    assert_eq!(read["context"]["supi"], "imsi-001010000000001");
    assert_eq!(read["policy"], decision);

    // A lower subscribed Session-AMBR.
    let update = json!({ "subsSessAmbr": { "uplink": "10 Mbps", "downlink": "20 Mbps" } });
    let updated = client
        .post::<_, Value>(&format!("{location}/update"), &update)
        .await
        .unwrap()
        .body
        .unwrap();
    assert_eq!(
        updated["sessRules"]["session-rule-1"]["authSessAmbr"],
        json!({ "uplink": "10 Mbps", "downlink": "20 Mbps" })
    );

    let deleted = client
        .post::<_, Value>(&format!("{location}/delete"), &json!({}))
        .await
        .unwrap();
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    assert_eq!(pcf.sm_policies.count(), 0);
    let Err(ClientError::Problem(p)) = client.get::<Value>(&location).await else {
        panic!("expected 404")
    };
    assert_eq!(p.status, StatusCode::NOT_FOUND);
}

/// For an Ethernet session the PCF asks to hear of the MAC addresses
/// behind the UE (`UE_MAC_CH`, TS 29.512 §4.2.4.2), and keeps them.
#[tokio::test]
async fn ethernet_sessions_report_their_mac_addresses() {
    let (root, pcf, _stop) = start(CONFIG).await;
    let client = SbiClient::new().unwrap();
    let url = format!("{root}/npcf-smpolicycontrol/v1/sm-policies");
    let ip = client.post::<_, Value>(&url, &context()).await.unwrap().body.unwrap();
    assert!(ip.get("policyCtrlReqTriggers").is_none());

    let mut ethernet = context();
    ethernet["pduSessionId"] = json!(2);
    ethernet["pduSessionType"] = json!("ETHERNET");
    let created = client.post::<_, Value>(&url, &ethernet).await.unwrap();
    let location = created.headers[header::LOCATION].to_str().unwrap().to_string();
    let id = location.rsplit('/').next().unwrap().to_string();
    assert_eq!(created.body.unwrap()["policyCtrlReqTriggers"], json!(["UE_MAC_CH"]));

    let update = |field: &str, mac: &str| json!({ "repPolicyCtrlReqTriggers": ["UE_MAC_CH"], field: mac });
    for mac in ["02-00-00-00-00-0A", "02-00-00-00-00-0b"] {
        let r = client
            .post::<_, Value>(&format!("{location}/update"), &update("ueMac", mac))
            .await
            .unwrap();
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body.unwrap()["policyCtrlReqTriggers"], json!(["UE_MAC_CH"]));
    }
    client
        .post::<_, Value>(&format!("{location}/update"), &update("relUeMac", "02-00-00-00-00-0a"))
        .await
        .unwrap();
    assert_eq!(
        pcf.sm_policies.ue_macs(&id),
        Some(vec!["02-00-00-00-00-0b".to_string()])
    );
}

#[tokio::test]
async fn sm_policy_needs_its_mandatory_ies() {
    let (root, _pcf, _stop) = start("").await;
    let client = SbiClient::new().unwrap();
    let mut body = context();
    body.as_object_mut().unwrap().remove("sliceInfo");
    let Err(ClientError::Problem(p)) = client
        .post::<_, Value>(&format!("{root}/npcf-smpolicycontrol/v1/sm-policies"), &body)
        .await
    else {
        panic!("expected an error")
    };
    assert_eq!(p.status, StatusCode::BAD_REQUEST);
    assert_eq!(p.cause(), Some("MANDATORY_IE_MISSING"));
}

#[tokio::test]
async fn am_policy_association() {
    let (root, pcf, _stop) = start(CONFIG).await;
    let client = SbiClient::new().unwrap();
    let request = json!({
        "notificationUri": "http://127.0.0.1:7781/namf-callback/v1/am-policy/1",
        "supi": "imsi-001010000000001",
        "accessType": "3GPP_ACCESS",
        "ueAmbr": { "uplink": "100 Mbps", "downlink": "1 Gbps" },
        "suppFeat": "",
    });
    let url = format!("{root}/npcf-am-policy-control/v1/policies");
    let created = client.post::<_, Value>(&url, &request).await.unwrap();
    assert_eq!(created.status, StatusCode::CREATED);
    let location = created.headers[header::LOCATION].to_str().unwrap().to_string();
    let policy = created.body.unwrap();
    assert_eq!(policy["rfsp"], 3);
    assert_eq!(policy["ueAmbr"], json!({ "uplink": "50 Mbps", "downlink": "1 Gbps" }));
    assert_eq!(policy["request"]["supi"], "imsi-001010000000001");
    assert_eq!(pcf.am_policies.count(), 1);

    let read = client.get::<Value>(&location).await.unwrap().body.unwrap();
    assert_eq!(read["rfsp"], 3);

    let update = json!({ "ueAmbr": { "uplink": "10 Mbps", "downlink": "10 Mbps" } });
    let updated = client
        .post::<_, Value>(&format!("{location}/update"), &update)
        .await
        .unwrap()
        .body
        .unwrap();
    assert_eq!(updated["ueAmbr"], json!({ "uplink": "10 Mbps", "downlink": "10 Mbps" }));

    let deleted = client.delete::<Value>(&location).await.unwrap();
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    assert_eq!(pcf.am_policies.count(), 0);
}

/// A UDR with policy data for one UE: subscriber category "gold" for
/// slice 1 and DNN internet.
async fn udr() -> (String, oneshot::Sender<()>) {
    let (root, stop, _) = udr_with_store().await;
    (root, stop)
}

async fn udr_with_store() -> (String, oneshot::Sender<()>, corus_udr::SubscriberStore) {
    let store = corus_udr::SubscriberStore::memory();
    corus_udr::provision::set_policy(
        &store,
        "imsi-001010000000001",
        &["1".into()],
        &["internet".into()],
        &["gold".into()],
    )
    .await
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}", listener.local_addr().unwrap());
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(corus_udr::serve(listener, store.clone(), async {
        let _ = stopped.await;
    }));
    (root, stop, store)
}

#[tokio::test]
async fn rules_match_subscriber_categories_from_the_udr() {
    let (udr, _udr_stop) = udr().await;
    let config = format!(
        r#"
        [udr]
        api-root = "{udr}"
        [[sm-policies]]
        subscriber-category = "gold"
        5qi = 6
        [[sm-policies]]
        5qi = 8
        [[am-policies]]
        subscriber-category = "gold"
        rfsp = 1
        [[am-policies]]
        rfsp = 5
        "#
    );
    let (root, _pcf, _stop) = start(&config).await;
    let client = SbiClient::new().unwrap();
    let sm = |context: Value| {
        let client = client.clone();
        let url = format!("{root}/npcf-smpolicycontrol/v1/sm-policies");
        async move { client.post::<_, Value>(&url, &context).await.unwrap().body.unwrap() }
    };
    let five_qi = |d: &Value| d["sessRules"]["session-rule-1"]["authDefQos"]["5qi"].clone();
    assert_eq!(five_qi(&sm(context()).await), 6, "gold for internet in slice 1");
    let mut other_dnn = context();
    other_dnn["dnn"] = json!("ims");
    assert_eq!(five_qi(&sm(other_dnn).await), 8, "no category for ims");
    let mut other_ue = context();
    other_ue["supi"] = json!("imsi-001010000000002");
    assert_eq!(five_qi(&sm(other_ue).await), 8, "no policy data");

    let am = |supi: &str| {
        let client = client.clone();
        let url = format!("{root}/npcf-am-policy-control/v1/policies");
        let request = json!({
            "notificationUri": "http://127.0.0.1:7781/namf-callback/v1/am-policy/1",
            "supi": supi,
            "suppFeat": "",
        });
        async move { client.post::<_, Value>(&url, &request).await.unwrap().body.unwrap() }
    };
    assert_eq!(am("imsi-001010000000001").await["rfsp"], 1);
    assert_eq!(am("imsi-001010000000002").await["rfsp"], 5);
}

#[tokio::test]
async fn an_unreachable_udr_leaves_the_rules_without_categories() {
    let config = r#"
        [udr]
        api-root = "http://127.0.0.1:1"
        [[am-policies]]
        subscriber-category = "gold"
        rfsp = 1
        [[am-policies]]
        rfsp = 5
        "#;
    let (root, _pcf, _stop) = start(config).await;
    let request = json!({
        "notificationUri": "http://127.0.0.1:7781/namf-callback/v1/am-policy/1",
        "supi": "imsi-001010000000001",
        "suppFeat": "",
    });
    let created = SbiClient::new()
        .unwrap()
        .post::<_, Value>(&format!("{root}/npcf-am-policy-control/v1/policies"), &request)
        .await
        .unwrap();
    assert_eq!(created.status, StatusCode::CREATED);
    assert_eq!(created.body.unwrap()["rfsp"], 5);
}

/// A notification endpoint: the path and body of each request.
async fn notifications() -> (String, tokio::sync::mpsc::UnboundedReceiver<(String, Value)>) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let app = axum::Router::new().fallback(move |uri: http::Uri, axum::Json(body): axum::Json<Value>| {
        let tx = tx.clone();
        async move {
            let _ = tx.send((uri.path().to_string(), body));
            StatusCode::NO_CONTENT
        }
    });
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await });
    (root, rx)
}

async fn next(rx: &mut tokio::sync::mpsc::UnboundedReceiver<(String, Value)>) -> (String, Value) {
    tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
        .await
        .expect("a notification")
        .unwrap()
}

#[tokio::test]
async fn policy_data_changes_are_notified() {
    let (udr, _udr_stop, store) = udr_with_store().await;
    let config = format!(
        r#"
        [udr]
        api-root = "{udr}"
        [[sm-policies]]
        subscriber-category = "gold"
        max-session-ambr-downlink = "100 Mbps"
        [[am-policies]]
        subscriber-category = "gold"
        rfsp = 1
        [[am-policies]]
        rfsp = 5
        "#
    );
    let (root, pcf, _stop) = start(&config).await;
    let (consumer, mut notified) = notifications().await;
    let client = SbiClient::new().unwrap();

    let mut sm = context();
    sm["notificationUri"] = json!(format!("{consumer}/smf/1"));
    let created = client
        .post::<_, Value>(&format!("{root}/npcf-smpolicycontrol/v1/sm-policies"), &sm)
        .await
        .unwrap();
    let sm_location = created.headers[header::LOCATION].to_str().unwrap().to_string();
    let rule = &created.body.unwrap()["sessRules"]["session-rule-1"];
    assert_eq!(rule["authSessAmbr"]["downlink"], "100 Mbps", "gold");
    let am = json!({
        "notificationUri": format!("{consumer}/amf/1"),
        "supi": "imsi-001010000000001",
        "suppFeat": "",
    });
    let created = client
        .post::<_, Value>(&format!("{root}/npcf-am-policy-control/v1/policies"), &am)
        .await
        .unwrap();
    let am_location = created.headers[header::LOCATION].to_str().unwrap().to_string();
    assert_eq!(created.body.unwrap()["rfsp"], 1);

    // The operator moves the UE from gold to silver.
    corus_udr::provision::set_policy(
        &store,
        "imsi-001010000000001",
        &["1".into()],
        &["internet".into()],
        &["silver".into()],
    )
    .await
    .unwrap();
    let mut got = [next(&mut notified).await, next(&mut notified).await];
    got.sort_by(|a, b| a.0.cmp(&b.0));
    let (path, update) = &got[0];
    assert_eq!(path, "/amf/1/update");
    assert_eq!(update["resourceUri"], json!(am_location));
    assert_eq!(update["rfsp"], 5);
    let (path, notification) = &got[1];
    assert_eq!(path, "/smf/1/update");
    assert_eq!(notification["resourceUri"], json!(sm_location));
    assert_eq!(
        notification["smPolicyDecision"]["sessRules"]["session-rule-1"]["authSessAmbr"],
        json!({ "uplink": "200 Mbps", "downlink": "500 Mbps" }),
        "the subscription, no longer limited"
    );
    let read = client.get::<Value>(&am_location).await.unwrap().body.unwrap();
    assert_eq!(read["rfsp"], 5);

    // Nothing that alters a decision: no notification.
    corus_udr::provision::set_policy(
        &store,
        "imsi-001010000000001",
        &["1".into()],
        &["internet".into()],
        &["bronze".into()],
    )
    .await
    .unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(300), notified.recv())
            .await
            .is_err()
    );

    // Once the associations end, so do their subscriptions.
    client.delete::<Value>(&am_location).await.unwrap();
    client
        .post::<_, Value>(&format!("{sm_location}/delete"), &json!({}))
        .await
        .unwrap();
    assert_eq!((pcf.am_policies.count(), pcf.sm_policies.count()), (0, 0));
    corus_udr::provision::set_policy(
        &store,
        "imsi-001010000000001",
        &["1".into()],
        &["internet".into()],
        &["gold".into()],
    )
    .await
    .unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(300), notified.recv())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn pcc_rules_in_decisions_and_their_removal() {
    let (udr, _udr_stop, store) = udr_with_store().await;
    let config = format!(
        r#"
        [udr]
        api-root = "{udr}"
        [[pcc-rules]]
        id = "voice"
        subscriber-category = "gold"
        precedence = 10
        flows = ["permit out 17 from 10.201.0.2 5000 to assigned"]
        5qi = 1
        arp-priority = 2
        max-bitrate-uplink = "128 Kbps"
        max-bitrate-downlink = "128 Kbps"
        guaranteed-bitrate-uplink = "64 Kbps"
        guaranteed-bitrate-downlink = "64 Kbps"
        [[pcc-rules]]
        id = "web"
        precedence = 20
        flows = ["permit out 6 from any 443 to assigned"]
        flow-direction = "DOWNLINK"
        5qi = 6
        "#
    );
    let (root, _pcf, _stop) = start(&config).await;
    let (consumer, mut notified) = notifications().await;
    let mut sm = context();
    sm["notificationUri"] = json!(format!("{consumer}/smf/1"));
    let decision = SbiClient::new()
        .unwrap()
        .post::<_, Value>(&format!("{root}/npcf-smpolicycontrol/v1/sm-policies"), &sm)
        .await
        .unwrap()
        .body
        .unwrap();
    assert_eq!(
        decision["pccRules"]["voice"],
        json!({
            "pccRuleId": "voice",
            "flowInfos": [{ "flowDescription": "permit out 17 from 10.201.0.2 5000 to assigned", "flowDirection": "BIDIRECTIONAL" }],
            "precedence": 10,
            "refQosData": ["qos-voice"],
        })
    );
    assert_eq!(
        decision["qosDecs"]["qos-voice"],
        json!({
            "qosId": "qos-voice",
            "5qi": 1,
            "arp": { "priorityLevel": 2, "preemptCap": "NOT_PREEMPT", "preemptVuln": "NOT_PREEMPTABLE" },
            "maxbrUl": "128 Kbps",
            "maxbrDl": "128 Kbps",
            "gbrUl": "64 Kbps",
            "gbrDl": "64 Kbps",
        })
    );
    assert_eq!(decision["pccRules"]["web"]["flowInfos"][0]["flowDirection"], "DOWNLINK");
    assert!(decision["qosDecs"]["qos-web"].get("maxbrUl").is_none(), "non-GBR");

    // No longer gold: the voice rule is removed, the web one stays.
    corus_udr::provision::set_policy(
        &store,
        "imsi-001010000000001",
        &["1".into()],
        &["internet".into()],
        &["silver".into()],
    )
    .await
    .unwrap();
    let (path, notification) = next(&mut notified).await;
    assert_eq!(path, "/smf/1/update");
    let changes = &notification["smPolicyDecision"];
    assert_eq!(changes["pccRules"]["voice"], Value::Null);
    assert!(changes["pccRules"].as_object().unwrap().contains_key("voice"));
    assert_eq!(changes["qosDecs"]["qos-voice"], Value::Null);
    assert_eq!(changes["pccRules"]["web"]["pccRuleId"], "web");
}

#[tokio::test]
async fn ue_policy_association_needs_its_mandatory_ies() {
    let (root, pcf, _stop) = start("").await;
    let client = SbiClient::new().unwrap();
    let url = format!("{root}/npcf-ue-policy-control/v1/policies");
    let Err(ClientError::Problem(p)) = client
        .post::<_, Value>(
            &url,
            &json!({ "notificationUri": "http://127.0.0.1:1/n", "suppFeat": "0" }),
        )
        .await
    else {
        panic!("expected an error")
    };
    assert_eq!(p.status, StatusCode::BAD_REQUEST);
    assert_eq!(p.cause(), Some("MANDATORY_IE_MISSING"));
    // Without a UDR, an AMF or URSP rules there is nothing to send, but the
    // association is made.
    let request = json!({
        "notificationUri": "http://127.0.0.1:1/n",
        "suppFeat": "0",
        "supi": "imsi-001010000000001",
        "servingPlmn": { "mcc": "001", "mnc": "01" },
    });
    let created = client.post::<_, Value>(&url, &request).await.unwrap();
    assert_eq!(created.status, StatusCode::CREATED);
    assert_eq!(created.body.unwrap()["suppFeat"], "0");
    assert_eq!(pcf.ue_policies.count(), 1);
    let location = created.headers[header::LOCATION].to_str().unwrap().to_string();
    assert_eq!(
        client.delete::<Value>(&location).await.unwrap().status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(pcf.ue_policies.count(), 0);
}

/// An AF's media without a QoS reference (TS 29.513 §7.3.3), as a P-CSCF
/// gives it for a voice call: a GBR rule with 5QI 1 from the requested
/// bandwidths, its flows turned into PCC flows, gated by the flow status;
/// the SMF asked to report the allocation, and the AF told of it and of a
/// failure. A removed component has no rule.
#[tokio::test]
async fn media_without_a_qos_reference() {
    let (root, pcf, _stop) = start(CONFIG).await;
    let (consumer, mut notified) = notifications().await;
    let client = SbiClient::new().unwrap();
    let mut sm = context();
    sm["ipv4Address"] = json!("10.45.0.2");
    sm["notificationUri"] = json!(format!("{consumer}/smf/1"));
    let created = client
        .post::<_, Value>(&format!("{root}/npcf-smpolicycontrol/v1/sm-policies"), &sm)
        .await
        .unwrap();
    let sm_policy = created.headers[header::LOCATION].to_str().unwrap().to_string();

    let voice = json!({
        "medCompN": 1, "medType": "AUDIO", "fStatus": "ENABLED-UPLINK",
        "marBwUl": "38000 bps", "marBwDl": "41000 bps",
        "medSubComps": {
            "1": { "fNum": 1, "fDescs": [
                "permit in 17 from 10.45.0.2 to 10.45.0.3 5000",
                "permit out 17 from 10.45.0.3 to 10.45.0.2 4000",
            ] },
            "2": { "fNum": 2, "flowUsage": "RTCP", "fDescs": [
                "permit in 17 from 10.45.0.2 to 10.45.0.3 5001",
                "permit out 17 from 10.45.0.3 to 10.45.0.2 4001",
            ] },
        },
    });
    let removed = json!({ "medCompN": 2, "medType": "VIDEO", "fStatus": "REMOVED" });
    let context = json!({ "ascReqData": {
        "notifUri": format!("{consumer}/af"),
        "ueIpv4": "10.45.0.2",
        "dnn": "internet",
        "suppFeat": "0",
        "evSubsc": {
            "events": [{ "event": "SUCCESSFUL_RESOURCES_ALLOCATION" }, { "event": "FAILED_RESOURCES_ALLOCATION" }],
            "notifUri": format!("{consumer}/af-events"),
        },
        "medComponents": { "1": voice, "2": removed },
    } });
    let app = client
        .post::<_, Value>(&format!("{root}/npcf-policyauthorization/v1/app-sessions"), &context)
        .await
        .unwrap();
    assert_eq!(app.status, StatusCode::CREATED);
    let app_session = app.headers[header::LOCATION].to_str().unwrap().to_string();

    let (path, notification) = next(&mut notified).await;
    assert_eq!(path, "/smf/1/update");
    let decision = &notification["smPolicyDecision"];
    let rules = decision["pccRules"].as_object().unwrap();
    assert_eq!(rules.len(), 1, "none for the removed component: {rules:?}");
    let (id, rule) = rules.iter().next().unwrap();
    assert!(id.starts_with("af-") && id.ends_with("-1"), "{id}");
    assert_eq!(
        rule["flowInfos"],
        json!([
            { "flowDescription": "permit out 17 from 10.45.0.3 5000 to 10.45.0.2", "flowDirection": "UPLINK" },
            { "flowDescription": "permit out 17 from 10.45.0.3 to 10.45.0.2", "flowDirection": "DOWNLINK" },
            { "flowDescription": "permit out 17 from 10.45.0.3 5001 to 10.45.0.2", "flowDirection": "UPLINK" },
        ])
    );
    let qos = &decision["qosDecs"][rule["refQosData"][0].as_str().unwrap()];
    assert_eq!(qos["5qi"], 1);
    // RTP and RTCP's 5%.
    assert_eq!(
        (qos["maxbrUl"].as_str(), qos["maxbrDl"].as_str()),
        (Some("39900 bps"), Some("43050 bps"))
    );
    assert_eq!(
        (qos["gbrUl"].as_str(), qos["gbrDl"].as_str()),
        (Some("39900 bps"), Some("43050 bps"))
    );
    let tc = rule["refTcData"][0].as_str().unwrap();
    assert_eq!(decision["traffContDecs"][tc]["flowStatus"], "ENABLED-UPLINK");
    assert_eq!(decision["policyCtrlReqTriggers"], json!(["SUCC_RES_ALLO"]));
    assert_eq!(
        decision["lastReqRuleData"],
        json!([{ "refPccRuleIds": [id], "reqData": ["SUCC_RES_ALLO"] }])
    );

    // The SMF reports the rule allocated, then not enforced.
    for (report, event, field, status) in [
        (
            json!({ "repPolicyCtrlReqTriggers": ["SUCC_RES_ALLO"], "ruleReports": [{ "pccRuleIds": [id], "ruleStatus": "ACTIVE" }] }),
            "SUCCESSFUL_RESOURCES_ALLOCATION",
            "succResourcAllocReports",
            "ACTIVE",
        ),
        (
            json!({ "ruleReports": [{ "pccRuleIds": [id], "ruleStatus": "INACTIVE", "failureCode": "RES_ALLO_FAIL" }] }),
            "FAILED_RESOURCES_ALLOCATION",
            "failedResourcAllocReports",
            "INACTIVE",
        ),
    ] {
        client
            .post::<_, Value>(&format!("{sm_policy}/update"), &report)
            .await
            .unwrap();
        let (path, notification) = next(&mut notified).await;
        assert_eq!(path, "/af-events/notify");
        assert_eq!(notification["evSubsUri"], format!("{app_session}/events-subscription"));
        assert_eq!(notification["evNotifs"], json!([{ "event": event }]));
        assert_eq!(
            notification[field],
            json!([{ "mcResourcStatus": status, "flows": [{ "medCompN": 1 }] }])
        );
    }

    // Deleted: the rule, its gate and the trigger go.
    client
        .post::<_, Value>(&format!("{app_session}/delete"), &json!({}))
        .await
        .unwrap();
    let (path, notification) = next(&mut notified).await;
    assert_eq!(path, "/smf/1/update");
    let changes = &notification["smPolicyDecision"];
    assert_eq!(changes["pccRules"][id.as_str()], Value::Null);
    assert!(changes["traffContDecs"].as_object().unwrap().contains_key(tc));
    assert!(changes.as_object().unwrap().contains_key("policyCtrlReqTriggers"));
    assert_eq!(changes["policyCtrlReqTriggers"], Value::Null);
    assert_eq!(pcf.app_sessions.count(), 0);
}

#[tokio::test]
async fn p_cscf_restoration_reaches_the_smf() {
    let (root, _pcf, _stop) = start(CONFIG).await;
    let (consumer, mut notified) = notifications().await;
    let client = SbiClient::new().unwrap();
    let mut sm = context();
    sm["ipv4Address"] = json!("10.45.0.2");
    sm["notificationUri"] = json!(format!("{consumer}/smf/1"));
    client
        .post::<_, Value>(&format!("{root}/npcf-smpolicycontrol/v1/sm-policies"), &sm)
        .await
        .unwrap();
    let url = format!("{root}/npcf-policyauthorization/v1/app-sessions/pcscf-restoration");

    // Another SUPI, DNN or address: no such PDU session.
    for wrong in [
        json!({ "ueIpv4": "10.45.0.2", "supi": "imsi-001010000000002" }),
        json!({ "ueIpv4": "10.45.0.2", "dnn": "ims" }),
        json!({ "ueIpv4": "10.45.0.9" }),
    ] {
        let err = client.post::<_, Value>(&url, &wrong).await.unwrap_err();
        let ClientError::Problem(p) = err else {
            panic!("{err:?}")
        };
        assert_eq!(p.status, StatusCode::NOT_FOUND, "{wrong}");
    }
    let err = client
        .post::<_, Value>(&url, &json!({ "dnn": "internet" }))
        .await
        .unwrap_err();
    let ClientError::Problem(p) = err else {
        panic!("{err:?}")
    };
    assert_eq!(p.status, StatusCode::BAD_REQUEST);

    let done = client
        .post::<_, Value>(
            &url,
            &json!({ "ueIpv4": "10.45.0.2", "dnn": "internet", "supi": "imsi-001010000000001" }),
        )
        .await
        .unwrap();
    assert_eq!(done.status, StatusCode::NO_CONTENT);
    let (path, notification) = next(&mut notified).await;
    assert_eq!(path, "/smf/1/update");
    assert_eq!(notification["smPolicyDecision"], json!({ "pcscfRestIndication": true }));
}
