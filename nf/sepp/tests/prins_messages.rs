//! Requests between two PLMNs' NFs over PRINS (ADR 0026), and a partner's
//! SEPP that does not do as it should.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{Network, Running, Scratch, network, plmn, until};
use corus_sbi::client::SbiClient;
use corus_sbi::multipart::{self, Part};
use corus_sbi::server::{ConnectionKey, Exported};
use corus_sbi::tls::Tls;
use corus_sepp::config::{Config, Mismatch};
use corus_sepp::handshake::{EXCHANGE_CAPABILITY, EXCHANGE_PARAMS, N32F_ERROR, context, renew};
use corus_sepp::jwe::{self, Received};
use corus_sepp::n32f::PROCESS;
use corus_sepp::placement::{Placement, Policy};
use corus_sepp::prins::{EXPORTER, Kind, N32fContext, Role, Suite};
use corus_sepp::reformat::{self, Line, Message, MetaData};
use http::{HeaderMap, HeaderName, Method, StatusCode};
use serde_json::{Value, json};

const SUPI: &str = "imsi-999700000000001";

fn config(of: &Network, partner: &Network) -> Config {
    let mut config = of.config(partner);
    config.peers[0].prins = true;
    config
}

/// An NF of `from`'s, whose requests are for `to`'s.
struct Nf {
    client: SbiClient,
    root: String,
    target: String,
}

impl Nf {
    fn new(from: &Network, to: &Network) -> Nf {
        Nf {
            client: SbiClient::with_tls(Duration::from_secs(5), None).unwrap(),
            root: from.sbi_root.clone(),
            target: to.nf.clone(),
        }
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        headers: &[(&'static str, &str)],
        body: Option<(&str, Vec<u8>)>,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut all = vec![(HeaderName::from_static("3gpp-sbi-target-apiroot"), self.target.clone())];
        all.extend(headers.iter().map(|(n, v)| (HeaderName::from_static(n), v.to_string())));
        let url = format!("{}{path}", self.root);
        let (status, headers, body) = self.client.send_raw(method, &url, body, &all).await.unwrap();
        (status, headers, serde_json::from_slice(&body).unwrap_or_default())
    }

    async fn get(&self, path: &str) -> (StatusCode, Value) {
        let (status, _, body) = self.send(Method::GET, path, &[], None).await;
        (status, body)
    }
}

fn am_data() -> String {
    format!("/nudm-sdm/v2/{SUPI}/am-data?plmn-id=%7B%22mcc%22%3A%22999%22%7D")
}

#[tokio::test]
async fn requests_and_answers_are_as_they_were() {
    let scratch = Scratch::new();
    let (mut a, mut b) = (network("110", &scratch).await, network("120", &scratch).await);
    let (ca, cb) = (config(&a, &b), config(&b, &a));
    let (_a, _b) = tokio::join!(a.start(ca), b.start(cb));
    for (from, to) in [(&a, &b), (&b, &a)] {
        let nf = Nf::new(from, to);
        let headers = [("authorization", "Bearer a.e30.c"), ("3gpp-sbi-message-priority", "3")];
        let (status, headers, echoed) = nf.send(Method::GET, &am_data(), &headers, None).await;
        assert_eq!(status, StatusCode::OK, "{echoed}");
        assert_eq!(echoed["uri"], am_data());
        assert_eq!(echoed["headers"]["authorization"], "Bearer a.e30.c");
        assert_eq!(echoed["headers"]["3gpp-sbi-message-priority"], "3");
        assert_eq!(
            echoed["headers"]["3gpp-sbi-originating-network-id"],
            format!("999-{}", from.mnc)
        );
        // Both SEPPs, each way.
        let via = headers.get_all("via").iter().map(|v| v.to_str().unwrap().to_string());
        let via = via.collect::<Vec<_>>().join(", ");
        for text in [&via, echoed["headers"]["via"].as_str().unwrap()] {
            assert!(text.contains(&from.fqdn()) && text.contains(&to.fqdn()), "{text}");
        }

        let body = json!({ "supiOrSuci": SUPI, "servingNetworkName": "5G:mnc070.mcc999.3gppnetwork.org" });
        let sent = Some(("application/json", body.to_string().into_bytes()));
        let (status, _, echoed) = nf
            .send(Method::POST, "/nausf-auth/v1/ue-authentications", &[], sent)
            .await;
        assert_eq!((status, &echoed["method"]), (StatusCode::OK, &json!("POST")));
        let came: Value = serde_json::from_str(echoed["body"].as_str().unwrap()).unwrap();
        assert_eq!(came, body);

        let form = "grant_type=client_credentials&scope=nudm-sdm";
        let sent = Some(("application/x-www-form-urlencoded", form.into()));
        let (_, _, echoed) = nf.send(Method::POST, "/oauth2/token", &[], sent).await;
        assert_eq!(echoed["body"], form);

        let json =
            json!({ "n1MessageContainer": { "n1MessageClass": "SM", "n1MessageContent": { "contentId": "n1" } } });
        let part = Part::new("n1", multipart::NAS, b"\x2e nas".to_vec());
        let (content_type, body) = multipart::encode(json.to_string().as_bytes(), &[part]);
        let path = format!("/namf-comm/v1/ue-contexts/{SUPI}/n1-n2-messages");
        let sent = Some((&*content_type, body));
        let (_, _, echoed) = nf.send(Method::POST, &path, &[], sent).await;
        let (root, parts) = multipart::decode(
            echoed["headers"]["content-type"].as_str().unwrap(),
            echoed["body"].as_str().unwrap().as_bytes(),
        )
        .unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&root).unwrap(), json);
        assert_eq!((&*parts[0].content_id, &*parts[0].body), ("n1", &b"\x2e nas"[..]));

        // A callback, at the NF's own path.
        let callback = [("3gpp-sbi-callback", "Nudm_SDM_Notification; apiversion=2")];
        let sent = Some(("application/json", b"{}".to_vec()));
        let (status, _, echoed) = nf.send(Method::POST, "/callbacks/1", &callback, sent).await;
        assert_eq!((status, &echoed["uri"]), (StatusCode::OK, &json!("/callbacks/1")));
    }

    // The producer's refusal, this SEPP's, and the partner's.
    let nf = Nf::new(&a, &b);
    let sent = Some(("application/json", b"{}".to_vec()));
    let callback = [("3gpp-sbi-callback", "Nudm_SDM_Notification")];
    let (status, _, _) = nf.send(Method::POST, "/callbacks/missing", &callback, sent).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = nf.get("/callbacks/1").await;
    assert_eq!((status.as_u16(), &body["cause"]), (403, &json!("UNSPECIFIED")));
    let (status, body) = nf.get(&format!("/nudm-ee/v1/{SUPI}/ee-subscriptions")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let claims = URL_SAFE_NO_PAD.encode(r#"{"consumerPlmnId":{"mcc":"001","mnc":"01"}}"#);
    let token = [("authorization", &*format!("Bearer a.{claims}.c"))];
    let (status, _, body) = nf.send(Method::GET, &am_data(), &token, None).await;
    assert_eq!((status.as_u16(), &body["cause"]), (403, &json!("PLMNID_MISMATCH")));
}

/// No message is lost to the renewal of the keys, or to a context's loss.
#[tokio::test]
async fn messages_go_on_as_contexts_change() {
    let scratch = Scratch::new();
    let (mut a, mut b) = (network("210", &scratch).await, network("220", &scratch).await);
    let (ca, mut cb) = (config(&a, &b), config(&b, &a));
    cb.peers[0].initiate = false;
    let sepp_a = a.start(ca).await;
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let sepp_b = b.start_on(runtime.handle(), cb.clone()).await;
    context(&sepp_a.sepp, sepp_a.peer()).await.unwrap();
    let send = async |from: &Network, to: &Network| {
        let nf = Nf::new(from, to);
        for _ in 0..100 {
            let (status, body) = nf.get(&am_data()).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
    };
    let renewals = async {
        for _ in 0..20 {
            renew(&sepp_a.sepp, sepp_a.peer()).await;
            renew(&sepp_b.sepp, sepp_b.peer()).await;
        }
    };
    tokio::join!(send(&a, &b), send(&b, &a), renewals);

    runtime.shutdown_background();
    assert!(sepp_b.task.await.is_err());
    let _b = b.start(cb).await;
    let (status, body) = Nf::new(&a, &b).get(&am_data()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn policies_are_equal_or_warned_of() {
    let scratch = Scratch::new();
    for (one, other, refuses) in [("310", "320", true), ("330", "340", false)] {
        let (mut a, mut b) = (network(one, &scratch).await, network(other, &scratch).await);
        let (mut ca, mut cb) = (config(&a, &b), config(&b, &a));
        ca.peers[0].encrypt_identities = false;
        cb.peers[0].initiate = false;
        if !refuses {
            for config in [&mut ca, &mut cb] {
                config.peers[0].policy_mismatch = Mismatch::Warn;
            }
        }
        let (sepp_a, _b) = tokio::join!(a.start(ca), b.start(cb));
        assert_eq!(context(&sepp_a.sepp, sepp_a.peer()).await.is_err(), refuses);
        let (status, _) = Nf::new(&a, &b).get(&am_data()).await;
        assert_eq!(status == StatusCode::OK, !refuses);
    }
}

/// A partner's SEPP in the test's hands.
#[derive(Default)]
struct Scripted {
    keys: Mutex<Option<Arc<N32fContext>>>,
    /// What it was told on N32-c.
    errors: Mutex<Vec<Value>>,
    /// What was in the clear of the requests to it.
    clear: Mutex<Vec<String>>,
    /// What it does to its answers.
    change: Mutex<Option<Change>>,
}

/// What is wrong with an answer.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Change {
    /// It is another request's.
    MessageId,
    /// It is not authentic.
    Tag,
    /// Its status is not the one that was authenticated.
    Status,
    /// An identity is not encrypted.
    InTheClear,
    /// An intermediary changed it, though none may.
    Modified,
}

const LAX: Policy = Policy { identities: false };

impl Scripted {
    fn keys(&self) -> Arc<N32fContext> {
        self.keys.lock().unwrap().clone().unwrap()
    }

    async fn params(
        State(this): State<Arc<Scripted>>,
        ConnectionKey(master): ConnectionKey,
        Json(request): Json<Value>,
    ) -> Json<Value> {
        let master: Arc<Exported> = master.unwrap();
        let ours = "00000000000000FF";
        let theirs = request["n32fContextId"].as_str().unwrap().to_string();
        let keys = N32fContext::new(Role::Responder, Suite::A128Gcm, &master, ours.into(), theirs);
        *this.keys.lock().unwrap() = Some(Arc::new(keys));
        Json(json!({
            "n32fContextId": ours, "selectedJweCipherSuite": "A128GCM", "selectedJwsCipherSuite": "ES256",
        }))
    }

    async fn process(State(this): State<Arc<Scripted>>, Json(request): Json<Value>) -> Json<Value> {
        let keys = this.keys();
        let received = Received::parse(&serde_json::from_value(request["reformattedData"].clone()).unwrap()).unwrap();
        this.clear
            .lock()
            .unwrap()
            .push(serde_json::to_string(&received.block).unwrap());
        let (block, secret) = received.open(&keys, Kind::Request).unwrap();
        let mut meta_data = block.meta_data.clone();
        assert_eq!(meta_data.n32f_context_id, keys.our_id);
        meta_data.n32f_context_id = keys.their_id.clone();
        let (request, _) = reformat::restore(block, secret).unwrap();
        let Line::Request { method, path, .. } = request.line else {
            panic!()
        };
        let change = *this.change.lock().unwrap();
        if change == Some(Change::MessageId) {
            meta_data.message_id = "0000000000000000".into();
        }
        let placement = Placement::of(method.as_str(), path.split('?').next().unwrap(), None).unwrap();
        let answer = Message {
            line: Line::Response(StatusCode::OK),
            headers: [(http::header::CONTENT_TYPE, "application/json".parse().unwrap())]
                .into_iter()
                .collect(),
            body: json!({ "gpsis": ["msisdn-491700000001"], "rfspIndex": 1 })
                .to_string()
                .into(),
        };
        let policy = Policy {
            identities: change != Some(Change::InTheClear),
        };
        let (block, secret) = reformat::protect(&answer, &placement, policy, meta_data).unwrap();
        let mut data = jwe::seal(&keys, Kind::Response, &block, &secret).unwrap();
        match change {
            Some(Change::Tag) => data["tag"] = json!(URL_SAFE_NO_PAD.encode([0; 16])),
            Some(Change::Status) => {
                let mut block = block;
                block.status_line = Some("HTTP/2 404".into());
                data["aad"] = json!(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&block).unwrap()));
            }
            _ => {}
        }
        let mut answer = json!({ "reformattedData": data });
        if change == Some(Change::Modified) {
            answer["modificationsBlock"] = json!([{ "payload": "e30", "signature": "" }]);
        }
        Json(answer)
    }

    /// `by`'s SEPP, for `to`.
    fn start(by: &mut Network, to: &Network) -> (Arc<Scripted>, Tls) {
        let this = Arc::new(Scripted::default());
        let capability = json!({
            "sender": by.fqdn(), "selectedSecCapability": "PRINS", "plmnIdList": [plmn(by.mnc)],
            "supportedFeatures": "4",
        });
        let error = async |State(this): State<Arc<Scripted>>, Json(error): Json<Value>| {
            this.errors.lock().unwrap().push(error);
            StatusCode::NO_CONTENT
        };
        let router = Router::new()
            .route(EXCHANGE_CAPABILITY, post(async move || Json(capability)))
            .route(EXCHANGE_PARAMS, post(Scripted::params))
            .route(N32F_ERROR, post(error))
            .route(PROCESS, post(Scripted::process))
            .with_state(this.clone());
        let ca = to.ca.certificate();
        let anchors = [(vec![plmn(to.mnc).domain().unwrap()], ca.as_str())];
        let anchors = corus_sbi::interconnect::PlmnAnchors::new(&anchors).unwrap();
        let tls = Tls::load_by_plmn(by.tls.clone(), Arc::new(anchors)).unwrap();
        tokio::spawn(corus_sbi::server::serve_exporting(
            by.n32.take().unwrap(),
            router,
            tls.clone(),
            EXPORTER,
            std::future::pending(),
        ));
        (this, tls)
    }

    /// The error types it was told, once there are `n`.
    async fn told(&self, n: usize) -> Vec<String> {
        until("the error reports", || self.errors.lock().unwrap().len() >= n).await;
        let errors = self.errors.lock().unwrap();
        errors
            .iter()
            .map(|e| e["n32fErrorType"].as_str().unwrap().to_string())
            .collect()
    }
}

async fn scripted(
    mnc: &'static str,
    other: &'static str,
    scratch: &Scratch,
) -> (Network, Network, Running, Arc<Scripted>, Tls) {
    let (mut a, mut b) = (network(mnc, scratch).await, network(other, scratch).await);
    let ca = config(&a, &b);
    let (script, tls) = Scripted::start(&mut b, &a);
    let sepp = a.start(ca).await;
    context(&sepp.sepp, sepp.peer()).await.unwrap();
    (a, b, sepp, script, tls)
}

#[tokio::test]
async fn answers_that_are_not_the_partners() {
    let scratch = Scratch::new();
    let (a, b, sepp, script, _) = scripted("410", "420", &scratch).await;
    let nf = Nf::new(&a, &b);
    let token = [("authorization", "Bearer a.secret.c")];
    let (status, _, body) = nf.send(Method::GET, &am_data(), &token, None).await;
    assert_eq!((status.as_u16(), &body["rfspIndex"]), (200, &json!(1)));
    let clear = script.clear.lock().unwrap().concat();
    assert!(!clear.contains("imsi") && !clear.contains("secret"), "{clear}");
    assert!(clear.contains("am-data"));

    let mut told = Vec::new();
    for (change, error) in [
        (Change::MessageId, None),
        (Change::Tag, Some("INTEGRITY_CHECK_FAILED")),
        (Change::Status, Some("INTEGRITY_CHECK_FAILED")),
        (Change::InTheClear, Some("POLICY_MISMATCH")),
        (Change::Modified, Some("INTEGRITY_CHECK_ON_MODIFICATIONS_FAILED")),
    ] {
        *script.change.lock().unwrap() = Some(change);
        let (status, body) = nf.get(&am_data()).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{change:?}: {body}");
        assert!(!body.to_string().contains("msisdn"));
        told.extend(error);
        assert_eq!(script.told(told.len()).await, told);
        until("the report's end", || !sepp.peer().is_being_told()).await;
    }
    let errors = script.errors.lock().unwrap();
    assert_eq!(errors[0]["n32fContextId"], "00000000000000FF");
    assert_eq!(
        errors[2]["policyMismatchList"],
        json!([{ "param": "/gpsis/0", "reason": "Parameter shall be encrypted" }])
    );
}

#[tokio::test]
async fn requests_that_are_not_processed() {
    let scratch = Scratch::new();
    let (a, _b, sepp, script, tls) = scripted("510", "520", &scratch).await;
    let client = SbiClient::with_tls(Duration::from_secs(5), Some(&tls)).unwrap();
    let url = format!("https://{}:{}{PROCESS}", a.fqdn(), a.n32_port);
    corus_sbi::client::learn(&a.fqdn(), "127.0.0.1".parse().unwrap());
    let send = async |body: &Value| {
        let body = Some(("application/json", body.to_string().into_bytes()));
        let (status, _, body) = client.send_raw(Method::POST, &url, body, &[]).await.unwrap();
        (status.as_u16(), serde_json::from_slice::<Value>(&body).unwrap())
    };
    let keys = script.keys();
    let request = |policy, context_id: &str| {
        let message = Message {
            line: Line::Request {
                method: Method::GET,
                api_root: a.nf.clone(),
                path: am_data(),
            },
            headers: HeaderMap::new(),
            body: Default::default(),
        };
        let placement = Placement::of("GET", am_data().split('?').next().unwrap(), None).unwrap();
        let meta_data = MetaData {
            n32f_context_id: context_id.into(),
            message_id: "00000000000000AA".into(),
            authorized_ipx_id: "NULL".into(),
        };
        let (block, secret) = reformat::protect(&message, &placement, policy, meta_data).unwrap();
        json!({ "reformattedData": jwe::seal(&keys, Kind::Request, &block, &secret).unwrap() })
    };
    let all = Policy { identities: true };
    let good = request(all, &keys.their_id);
    let (status, answer) = send(&good).await;
    assert_eq!(status, 200, "{answer}");
    let answer = Received::parse(&serde_json::from_value(answer["reformattedData"].clone()).unwrap()).unwrap();
    assert_eq!(answer.block.meta_data.message_id, "00000000000000AA");
    assert_eq!(answer.block.meta_data.n32f_context_id, keys.our_id);
    answer.open(&keys, Kind::Response).unwrap();

    let refused = |status: u16, cause: &str| (status, json!(cause));
    let mut told = Vec::new();
    let mut tampered = request(all, &keys.their_id);
    tampered["reformattedData"]["ciphertext"] = json!("AAAA");
    let mut modified = request(all, &keys.their_id);
    modified["modificationsBlock"] = json!([{ "payload": "e30", "signature": "" }]);
    for (request, cause, error) in [
        // Once more.
        (&good, "UNSPECIFIED", Some("INTEGRITY_CHECK_FAILED")),
        (&tampered, "UNSPECIFIED", Some("INTEGRITY_CHECK_FAILED")),
        (
            &modified,
            "UNSPECIFIED",
            Some("INTEGRITY_CHECK_ON_MODIFICATIONS_FAILED"),
        ),
        (
            &request(LAX, &keys.their_id),
            "POLICY_MISMATCH",
            Some("POLICY_MISMATCH"),
        ),
        (&request(all, "0000000000000000"), "CONTEXT_NOT_FOUND", None),
    ] {
        let (status, body) = send(request).await;
        assert_eq!((status, body["cause"].clone()), refused(403, cause), "{body}");
        if cause == "POLICY_MISMATCH" {
            assert_eq!(body["invalidParams"][0]["reason"], "Parameter shall be encrypted");
        }
        told.extend(error);
        assert_eq!(script.told(told.len()).await, told);
        until("the report's end", || !sepp.peer().is_being_told()).await;
    }
    for malformed in [json!({ "reformattedData": { "ciphertext": "" } }), json!({})] {
        assert_eq!(send(&malformed).await.0, 400);
    }
    assert!(sepp.peer().context().is_some());

    let (status, headers, _) = client.send_raw(Method::OPTIONS, &url, None, &[]).await.unwrap();
    assert_eq!(
        (status.as_u16(), &headers["accept-encoding"].to_str().unwrap()),
        (204, &"identity")
    );
}
