//! QoS for an AF's flows: the AF asks the NEF (T8 AsSessionWithQoS), the
//! NEF finds the session's PCF at the BSF and creates an application
//! session context there (Npcf_PolicyAuthorization), and the PCF gives the
//! SMF a PCC rule with the QoS reference's QoS. When the PDU session ends,
//! the AF is told.

use std::time::Duration;

use axum::routing::post;
use corus_sbi::client::{ClientError, SbiClient};
use http::{StatusCode, header};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

const UE: &str = "10.45.0.2";
const FLOW: &str = "permit out 17 from 10.201.0.2 5000 to 10.45.0.2";

/// A server whose POSTs come out of the channel: (path, body).
async fn collector() -> (String, mpsc::UnboundedReceiver<(String, Value)>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let app = axum::Router::new().fallback(post(move |uri: http::Uri, axum::Json(body): axum::Json<Value>| {
        let tx = tx.clone();
        async move {
            let _ = tx.send((uri.path().to_string(), body));
            StatusCode::NO_CONTENT
        }
    }));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await });
    (root, rx)
}

async fn next(rx: &mut mpsc::UnboundedReceiver<(String, Value)>) -> (String, Value) {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("a request in time")
        .unwrap()
}

fn stopper(stops: &mut Vec<oneshot::Sender<()>>) -> impl Future<Output = ()> + Send + 'static {
    let (tx, rx) = oneshot::channel();
    stops.push(tx);
    async move {
        let _ = rx.await;
    }
}

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}", l.local_addr().unwrap());
    (l, root)
}

fn problem<T: std::fmt::Debug>(r: Result<T, ClientError>) -> (StatusCode, String) {
    match r {
        Err(ClientError::Problem(p)) => (p.status, p.cause().unwrap_or_default().to_string()),
        other => panic!("expected a problem, got {other:?}"),
    }
}

#[tokio::test]
async fn qos_for_an_af() {
    let mut stops = Vec::new();
    let (l, bsf) = listener().await;
    tokio::spawn(corus_bsf::serve(l, corus_bsf::Config::default(), stopper(&mut stops)));
    let (l, pcf) = listener().await;
    let config = corus_pcf::Config::from_toml(&format!(
        "[bsf]\napi-root = \"{bsf}\"\n\n[[qos-references]]\nname = \"video\"\n5qi = 2\n\
         precedence = 7\n\
         max-bitrate-uplink = \"1 Mbps\"\nmax-bitrate-downlink = \"10 Mbps\"\n\
         guaranteed-bitrate-uplink = \"1 Mbps\"\nguaranteed-bitrate-downlink = \"5 Mbps\"\n\n\
         [[qos-references]]\nname = \"bulk\"\n5qi = 9"
    ))
    .unwrap();
    let (started, state) = oneshot::channel();
    tokio::spawn(corus_pcf::serve_with(l, config, stopper(&mut stops), move |p| {
        let _ = started.send(p);
    }));
    let pcf_state = state.await.unwrap();
    let (l, nef) = listener().await;
    let mut config = corus_nef::Config::default();
    config.bsf.api_root = Some(bsf.clone());
    let (started, state) = oneshot::channel();
    tokio::spawn(corus_nef::serve_with(l, config, stopper(&mut stops), move |n| {
        let _ = started.send(n);
    }));
    let nef_state = state.await.unwrap();
    let (smf, mut smf_rx) = collector().await;
    let (af, mut af_rx) = collector().await;
    let c = SbiClient::new().unwrap();

    // The SMF's PDU session, with its SM policy at the PCF.
    let context = json!({
        "supi": "imsi-001010000000001",
        "pduSessionId": 1,
        "pduSessionType": "IPV4",
        "dnn": "internet",
        "notificationUri": format!("{smf}/sm-policy/1"),
        "sliceInfo": { "sst": 1 },
        "ipv4Address": UE,
    });
    let sm_policy = |c: SbiClient| {
        let context = context.clone();
        let pcf = pcf.clone();
        async move {
            let created = c
                .post::<_, Value>(&format!("{pcf}/npcf-smpolicycontrol/v1/sm-policies"), &context)
                .await
                .unwrap();
            created.headers[header::LOCATION].to_str().unwrap().to_string()
        }
    };
    let association = sm_policy(c.clone()).await;

    let subscriptions = format!("{nef}/3gpp-as-session-with-qos/v1/af1/subscriptions");
    let request = json!({
        "notificationDestination": format!("{af}/af/notify"),
        "ueIpv4Addr": UE,
        "qosReference": "video",
        "flowInfo": [{ "flowId": 1, "flowDescriptions": [FLOW] }],
    });

    // What the PCF does not know, or cannot do, is refused.
    let mut unknown = request.clone();
    unknown["qosReference"] = json!("gold-plated");
    assert_eq!(
        problem(c.post::<_, Value>(&subscriptions, &unknown).await),
        (StatusCode::FORBIDDEN, "REQUESTED_SERVICE_NOT_AUTHORIZED".into())
    );
    let mut elsewhere = request.clone();
    elsewhere["ueIpv4Addr"] = json!("10.45.0.99");
    assert_eq!(
        problem(c.post::<_, Value>(&subscriptions, &elsewhere).await),
        (StatusCode::INTERNAL_SERVER_ERROR, "PDU_SESSION_NOT_AVAILABLE".into())
    );
    let mut ranged = request.clone();
    ranged["flowInfo"][0]["flowDescriptions"] = json!(["permit out 17 from 10.201.0.2 5000-6000 to 10.45.0.2"]);
    assert_eq!(
        problem(c.post::<_, Value>(&subscriptions, &ranged).await).0,
        StatusCode::BAD_REQUEST
    );

    // Granted: the SMF gets a PCC rule for the flow, with the QoS.
    let created = c.post::<_, Value>(&subscriptions, &request).await.unwrap();
    assert_eq!(created.status, StatusCode::CREATED);
    let link = created.headers[header::LOCATION].to_str().unwrap().to_string();
    assert_eq!(created.body.unwrap()["self"], link.as_str());
    assert_eq!(pcf_state.app_sessions.count(), 1);
    let (path, update) = next(&mut smf_rx).await;
    assert_eq!(path, "/sm-policy/1/update");
    let decision = &update["smPolicyDecision"];
    let (rule_id, rule) = decision["pccRules"].as_object().unwrap().iter().next().unwrap();
    assert!(rule_id.starts_with("af-"), "{rule_id}");
    assert_eq!(rule["flowInfos"][0]["flowDescription"], FLOW);
    let qos = &decision["qosDecs"][rule["refQosData"][0].as_str().unwrap()];
    assert_eq!(qos["5qi"], 2);
    assert_eq!(qos["gbrDl"], "5 Mbps");
    let rule_id = rule_id.clone();

    // The AF changes it: another QoS reference and another flow (merge
    // patch), then back (PUT). The PCF changes the rule in place.
    const OTHER: &str = "permit out 6 from 10.201.0.2 443 to 10.45.0.2";
    let patch = json!({ "qosReference": "bulk", "flowInfo": [{ "flowId": 2, "flowDescriptions": [OTHER] }] });
    let changed = c.merge_patch::<_, Value>(&link, &patch).await.unwrap();
    assert_eq!(changed.status, StatusCode::OK);
    assert_eq!(changed.body.unwrap()["qosReference"], "bulk");
    let (_, update) = next(&mut smf_rx).await;
    let decision = &update["smPolicyDecision"];
    let rule = &decision["pccRules"][&rule_id];
    // `permit out` is a downlink flow (TS 29.214 §5.4.2).
    assert_eq!(
        rule["flowInfos"],
        json!([{ "flowDescription": OTHER, "flowDirection": "DOWNLINK" }])
    );
    assert_eq!(decision["qosDecs"][rule["refQosData"][0].as_str().unwrap()]["5qi"], 9);
    // Not to a QoS reference the PCF does not know, nor another UE.
    assert_eq!(
        problem(
            c.merge_patch::<_, Value>(&link, &json!({ "qosReference": "gold-plated" }))
                .await
        )
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        c.get::<Value>(&link).await.unwrap().body.unwrap()["qosReference"],
        "bulk"
    );
    assert_eq!(
        problem(c.put::<_, Value>(&link, &elsewhere).await).0,
        StatusCode::BAD_REQUEST
    );
    let put = c.put::<_, Value>(&link, &request).await.unwrap();
    assert_eq!(put.body.unwrap()["self"], link.as_str());
    let (_, update) = next(&mut smf_rx).await;
    let rule = &update["smPolicyDecision"]["pccRules"][&rule_id];
    assert_eq!(rule["flowInfos"][0]["flowDescription"], FLOW);

    // The AF reads and ends it: the rule goes.
    let read = c.get::<Value>(&link).await.unwrap().body.unwrap();
    assert_eq!(read["qosReference"], "video");
    assert_eq!(c.delete::<Value>(&link).await.unwrap().status, StatusCode::NO_CONTENT);
    let (_, update) = next(&mut smf_rx).await;
    assert!(update["smPolicyDecision"]["pccRules"][&rule_id].is_null());
    assert_eq!(pcf_state.app_sessions.count(), 0);
    assert_eq!(nef_state.as_session_count(), 0);

    // Again, and then the PDU session ends: the AF is told.
    c.post::<_, Value>(&subscriptions, &request).await.unwrap();
    next(&mut smf_rx).await;
    c.post::<_, Value>(&format!("{association}/delete"), &json!({}))
        .await
        .unwrap();
    let (path, notification) = next(&mut af_rx).await;
    assert_eq!(path, "/af/notify");
    assert_eq!(notification["eventReports"][0]["event"], "SESSION_TERMINATION");
    assert!(
        notification["transaction"]
            .as_str()
            .unwrap()
            .starts_with(&subscriptions)
    );
    assert_eq!(nef_state.as_session_count(), 0);
    assert_eq!(pcf_state.app_sessions.count(), 0);
}
