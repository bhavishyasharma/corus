//! Two SEPPs that agree on PRINS (ADR 0026): their keys and contexts.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{Network, Running, Scratch, network, plmn, until};
use corus_sbi::client::SbiClient;
use corus_sbi::tls::Tls;
use corus_sepp::config::Config;
use corus_sepp::handshake::{EXCHANGE_CAPABILITY, EXCHANGE_PARAMS, N32F_ERROR, N32F_TERMINATE, context, renew};
use corus_sepp::prins::{Kind, N32fContext, Suite};
use http::Method;
use serde_json::{Value, json};

fn config(of: &Network, partner: &Network) -> Config {
    let mut config = of.config(partner);
    config.peers[0].prins = true;
    config
}

fn keys(sepp: &Running) -> Option<Arc<N32fContext>> {
    sepp.peer().context()?.prins.as_ref()?.current()
}

/// Whether the SEPPs use the same context.
fn agree(a: &Running, b: &Running) -> bool {
    match (keys(a), keys(b)) {
        (Some(a), Some(b)) => a.our_id == b.their_id && a.their_id == b.our_id && a.suite == b.suite,
        _ => false,
    }
}

/// Messages each way, each opened by the other.
fn exchange(a: &N32fContext, b: &N32fContext) {
    for (from, to) in [(a, b), (b, a)] {
        for kind in [Kind::Request, Kind::Response] {
            let sealed = from.seal(kind, b"clear", b"secret").unwrap();
            assert_eq!(to.open(kind, b"clear", sealed).unwrap(), b"secret");
        }
    }
}

/// `by`'s SEPP, sending whatever it is told to `to`'s.
struct Raw {
    client: SbiClient,
    root: String,
}

impl Raw {
    fn new(by: &Network, to: &Network) -> Raw {
        corus_sbi::client::learn(&to.fqdn(), "127.0.0.1".parse().unwrap());
        let ca = to.ca.certificate();
        let anchors = [(vec![plmn(to.mnc).domain().unwrap()], ca.as_str())];
        let anchors = corus_sbi::interconnect::PlmnAnchors::new(&anchors).unwrap();
        let tls = Tls::load_by_plmn(by.tls.clone(), Arc::new(anchors)).unwrap();
        Raw {
            client: SbiClient::with_tls(Duration::from_secs(5), Some(&tls)).unwrap(),
            root: format!("https://{}:{}", to.fqdn(), to.n32_port),
        }
    }

    async fn post(&self, path: &str, body: &Value) -> (u16, Value) {
        let body = Some(("application/json", body.to_string().into_bytes()));
        let url = format!("{}{path}", self.root);
        let (status, _, body) = self.client.send_raw(Method::POST, &url, body, &[]).await.unwrap();
        (status.as_u16(), serde_json::from_slice(&body).unwrap_or_default())
    }

    async fn refusal(&self, path: &str, body: &Value) -> (u16, String) {
        let (status, body) = self.post(path, body).await;
        (status, body["cause"].as_str().unwrap_or_default().to_string())
    }
}

#[tokio::test]
async fn keys_are_agreed_on_and_renewed() {
    let scratch = Scratch::new();
    let (mut a, mut b) = (network("110", &scratch).await, network("120", &scratch).await);
    let (ca, cb) = (config(&a, &b), config(&b, &a));
    // Both start at once.
    let (sepp_a, sepp_b) = tokio::join!(a.start(ca), b.start(cb));
    until("a context", || agree(&sepp_a, &sepp_b)).await;
    let (old_a, old_b) = (keys(&sepp_a).unwrap(), keys(&sepp_b).unwrap());
    assert_eq!(old_a.suite, Suite::A256Gcm);
    exchange(&old_a, &old_b);

    // Renewed by either, and by both at once.
    let late = old_a.seal(Kind::Request, b"", b"late").unwrap();
    renew(&sepp_a.sepp, sepp_a.peer()).await;
    assert!(agree(&sepp_a, &sepp_b));
    let new = keys(&sepp_b).unwrap();
    assert_ne!(new.our_id, old_b.our_id);
    exchange(&keys(&sepp_a).unwrap(), &new);
    // A message sent before is still taken.
    let context_b = sepp_b.peer().context().unwrap();
    let before = context_b.prins.as_ref().unwrap().named(&old_a.their_id).unwrap();
    assert_eq!(before.open(Kind::Request, b"", late).unwrap(), b"late");
    renew(&sepp_b.sepp, sepp_b.peer()).await;
    assert!(agree(&sepp_a, &sepp_b));
    for _ in 0..100 {
        tokio::join!(renew(&sepp_a.sepp, sepp_a.peer()), renew(&sepp_b.sepp, sepp_b.peer()));
        assert!(agree(&sepp_a, &sepp_b));
        exchange(&keys(&sepp_a).unwrap(), &keys(&sepp_b).unwrap());
    }

    // A SEPP that stops ends the context.
    sepp_b.stop().await;
    assert!(sepp_a.peer().context().is_none());
}

#[tokio::test]
async fn tls_is_not_taken_for_prins() {
    let scratch = Scratch::new();
    for (one, other, a_starts) in [("210", "220", true), ("230", "240", false)] {
        let (mut a, mut b) = (network(one, &scratch).await, network(other, &scratch).await);
        let (mut ca, mut cb) = (config(&a, &b), b.config(&a));
        (ca.peers[0].initiate, cb.peers[0].initiate) = (a_starts, !a_starts);
        let (sepp_a, sepp_b) = tokio::join!(a.start(ca), b.start(cb));
        for sepp in [&sepp_a, &sepp_b] {
            assert!(context(&sepp.sepp, sepp.peer()).await.is_err());
            assert!(sepp.peer().context().is_none());
        }
    }
}

#[tokio::test]
async fn a_lost_context_is_found_out() {
    let scratch = Scratch::new();
    let (mut a, mut b) = (network("310", &scratch).await, network("320", &scratch).await);
    let (ca, mut cb) = (config(&a, &b), config(&b, &a));
    cb.peers[0].initiate = false;
    let sepp_a = a.start(ca).await;
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let sepp_b = b.start_on(runtime.handle(), cb.clone()).await;
    context(&sepp_a.sepp, sepp_a.peer()).await.unwrap();
    assert!(agree(&sepp_a, &sepp_b));
    // Without a word to A.
    runtime.shutdown_background();
    assert!(sepp_b.task.await.is_err());
    let sepp_b = b.start(cb).await;
    renew(&sepp_a.sepp, sepp_a.peer()).await;
    assert!(sepp_a.peer().context().is_none());
    context(&sepp_a.sepp, sepp_a.peer()).await.unwrap();
    assert!(agree(&sepp_a, &sepp_b));
}

#[tokio::test]
async fn what_the_responding_sepp_refuses() {
    let scratch = Scratch::new();
    let (mut a, b) = (network("410", &scratch).await, network("420", &scratch).await);
    let mut ca = config(&a, &b);
    ca.peers[0].initiate = false;
    let sepp = a.start(ca).await;
    let raw = Raw::new(&b, &a);
    let refused = |status: u16, cause: &str| (status, cause.to_string());

    let params = json!({
        "n32fContextId": "0600AD1855BD6007",
        "jweCipherSuiteList": ["A128GCM"],
        "jwsCipherSuiteList": ["ES256"],
    });
    let changed = |change: Value| corus_sbi::apply_merge_patch(&params, &change).unwrap();
    // PRINS is agreed on first, and TLS instead never.
    let not_allowed = refused(403, "NEGOTIATION_NOT_ALLOWED");
    assert_eq!(raw.refusal(EXCHANGE_PARAMS, &params).await, not_allowed);
    let capability = |offered: &[&str]| {
        json!({
            "sender": b.fqdn(),
            "supportedSecCapabilityList": offered,
            "3GppSbiTargetApiRootSupported": true,
            "plmnIdList": [plmn("420")],
            "supportedFeatures": "4",
        })
    };
    let mut old = capability(&["PRINS"]);
    old["supportedFeatures"] = json!("9");
    assert_eq!(raw.refusal(EXCHANGE_CAPABILITY, &old).await, not_allowed);
    assert_eq!(
        raw.refusal(EXCHANGE_CAPABILITY, &capability(&["TLS"])).await,
        not_allowed
    );
    let (status, answer) = raw.post(EXCHANGE_CAPABILITY, &capability(&["TLS", "PRINS"])).await;
    assert_eq!((status, &answer["selectedSecCapability"]), (200, &json!("PRINS")));
    assert!(sepp.peer().context().is_none());

    let mismatch = refused(409, "REQUESTED_PARAM_MISMATCH");
    for change in [
        json!({ "jweCipherSuiteList": ["A128CBC-HS256"] }),
        json!({ "jweCipherSuiteList": null }),
        json!({ "jwsCipherSuiteList": ["ES384"] }),
        json!({ "protectionPolicyInfo": { "apiIeMappingList": [], "dataTypeEncPolicy": ["LOCATION"] } }),
    ] {
        assert_eq!(raw.refusal(EXCHANGE_PARAMS, &changed(change)).await, mismatch);
    }
    let other = changed(json!({ "sender": a.fqdn() }));
    assert_eq!(raw.refusal(EXCHANGE_PARAMS, &other).await, not_allowed);
    assert!(sepp.peer().context().is_none());

    let (status, answer) = raw.post(EXCHANGE_PARAMS, &params).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["selectedJweCipherSuite"], "A128GCM");
    assert_eq!(answer["selectedJwsCipherSuite"], "ES256");
    assert_eq!(answer["sender"], a.fqdn());
    let first = keys(&sepp).unwrap();
    assert_eq!(answer["n32fContextId"], first.our_id);
    assert_eq!(first.their_id, "0600AD1855BD6007");
    // The policies may be exchanged by themselves.
    let mut policies = json!({ "protectionPolicyInfo": { "apiIeMappingList": [] } });
    policies["n32fContextId"] = params["n32fContextId"].clone();
    let (status, answer) = raw.post(EXCHANGE_PARAMS, &policies).await;
    assert_eq!((status, &answer["n32fContextId"]), (200, &json!(first.our_id)));
    let policy = &answer["selProtectionPolicyInfo"];
    assert_eq!(policy["dataTypeEncPolicy"].as_array().unwrap().len(), 6);
    assert!(!policy["apiIeMappingList"].as_array().unwrap().is_empty());
    policies["n32fContextId"] = json!("0000000000000000");
    assert_eq!(raw.refusal(EXCHANGE_PARAMS, &policies).await, not_allowed);

    // N32-f over TLS is not what was agreed on.
    assert_eq!(
        raw.refusal("/nausf-auth/v1/x", &json!({})).await,
        refused(403, "CONTEXT_NOT_FOUND")
    );

    let error = json!({ "n32fMessageId": "1", "n32fErrorType": "INTEGRITY_CHECK_FAILED" });
    assert_eq!(raw.post(N32F_ERROR, &error).await.0, 204);

    // New keys; then the old context ends, and the new one.
    let (_, answer) = raw
        .post(
            EXCHANGE_PARAMS,
            &changed(json!({ "n32fContextId": "0600AD1855BD6008" })),
        )
        .await;
    let id = |id: &Value| json!({ "n32fContextId": id });
    assert_eq!(
        raw.refusal(N32F_TERMINATE, &id(&json!("0000000000000000"))).await,
        refused(403, "CONTEXT_NOT_FOUND")
    );
    let ended = raw.post(N32F_TERMINATE, &id(&json!(first.our_id))).await;
    assert_eq!(ended, (200, id(&json!("0600AD1855BD6007"))));
    assert_eq!(answer["n32fContextId"], keys(&sepp).unwrap().our_id);
    let ended = raw.post(N32F_TERMINATE, &id(&answer["n32fContextId"])).await;
    assert_eq!(ended, (200, id(&json!("0600AD1855BD6008"))));
    assert!(sepp.peer().context().is_none());
}

/// The peer, whose name comes first, sends its own request before it
/// answers this SEPP's: both are taken. The peer cannot tell which one this
/// SEPP goes by, nor this SEPP the peer; so this one exchanges again.
#[tokio::test]
async fn requests_that_cross_leave_one_context() {
    let scratch = Scratch::new();
    let (mut a, mut b) = (network("520", &scratch).await, network("510", &scratch).await);
    let ca = config(&a, &b);
    let raw = Arc::new(Raw::new(&b, &a));
    let asked = Arc::new(Mutex::new(Vec::new()));
    let capability = json!({
        "sender": b.fqdn(), "selectedSecCapability": "PRINS", "plmnIdList": [plmn("510")],
        "supportedFeatures": "4",
    });
    let params = {
        let asked = asked.clone();
        async move |axum::Json(request): axum::Json<Value>| {
            let nth = {
                let mut asked = asked.lock().unwrap();
                asked.push(request["n32fContextId"].clone());
                asked.len()
            };
            let ours = |id: String| {
                json!({
                    "n32fContextId": id,
                    "jweCipherSuiteList": ["A256GCM"], "jwsCipherSuiteList": ["ES256"],
                    "selectedJweCipherSuite": "A256GCM", "selectedJwsCipherSuite": "ES256",
                })
            };
            // The first exchange is alone; the renewal crosses.
            if nth == 2 {
                let (status, answer) = raw.post(EXCHANGE_PARAMS, &ours("00000000000000FF".into())).await;
                assert_eq!(status, 200, "{answer}");
            }
            axum::Json(ours(format!("{nth:016X}")))
        }
    };
    let router = axum::Router::new()
        .route(
            EXCHANGE_CAPABILITY,
            axum::routing::post(async move || axum::Json(capability)),
        )
        .route(EXCHANGE_PARAMS, axum::routing::post(params));
    let ca_a = a.ca.certificate();
    let anchors = [(vec![plmn(a.mnc).domain().unwrap()], ca_a.as_str())];
    let anchors = corus_sbi::interconnect::PlmnAnchors::new(&anchors).unwrap();
    let tls = Tls::load_by_plmn(b.tls.clone(), Arc::new(anchors)).unwrap();
    let n32 = b.n32.take().unwrap();
    tokio::spawn(corus_sbi::server::serve_with(
        n32,
        router,
        Some(tls),
        std::future::pending(),
    ));

    let sepp = a.start(ca).await;
    context(&sepp.sepp, sepp.peer()).await.unwrap();
    assert_eq!(keys(&sepp).unwrap().their_id, "0000000000000001");
    renew(&sepp.sepp, sepp.peer()).await;
    let asked = asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 3);
    let last = keys(&sepp).unwrap();
    assert_eq!(
        (&last.their_id[..], json!(last.our_id)),
        ("0000000000000003", asked[2].clone())
    );
}
