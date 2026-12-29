//! Two SEPPs over N32 (TS 29.573), each before an NF of its PLMN: the
//! handshake, requests both ways, and what either SEPP refuses.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use corus_sbi::client::SbiClient;
use corus_sbi::tls::test_pki::TestCa;
use corus_sbi::tls::{Tls, TlsConfig};
use corus_sepp::config::{Config, N32Config, Peer, Plmn, SbiConfig, TrustAnchor};
use corus_sepp::{PeerState, Sepp};
use http::{HeaderMap, HeaderName, Method, StatusCode, Uri};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const EXCHANGE: &str = "/n32c-handshake/v1/exchange-capability";
const ROAMING: [&str; 2] = ["ROAMING", "INTER_PLMN_MOBILITY"];

/// A test's certificates, removed at its end.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        Scratch(std::env::temp_dir().join(format!("corus-sepp-{}", uuid::Uuid::new_v4())))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn plmn(mnc: &str) -> Plmn {
    Plmn {
        mcc: "999".into(),
        mnc: mnc.into(),
    }
}

fn fqdn(nf: &str, mnc: &str) -> String {
    format!("{nf}.5gc.mnc{mnc:0>3}.mcc999.3gppnetwork.org")
}

/// A PLMN: its CA, its SEPP's certificate and ports, and an NF that
/// answers with what it was sent.
struct Network {
    mnc: &'static str,
    ca: TestCa,
    tls: TlsConfig,
    sbi: Option<TcpListener>,
    n32: Option<TcpListener>,
    sbi_root: String,
    n32_port: u16,
    /// The NF's apiRoot, by its FQDN.
    nf: String,
}

async fn echo(method: Method, uri: Uri, headers: HeaderMap, body: String) -> (StatusCode, axum::Json<Value>) {
    let headers: serde_json::Map<String, Value> = headers
        .iter()
        .map(|(n, v)| (n.to_string(), json!(v.to_str().unwrap())))
        .collect();
    let status = if uri.path().ends_with("/missing") {
        StatusCode::NOT_FOUND
    } else {
        StatusCode::OK
    };
    (
        status,
        axum::Json(json!({
            "method": method.as_str(), "uri": uri.path_and_query().unwrap().as_str(),
            "headers": headers, "body": body,
        })),
    )
}

/// `mnc`s are each test's own: the addresses learned for FQDNs are the
/// process's.
async fn network(mnc: &'static str, scratch: &Scratch) -> Network {
    let listener = async || TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ca = TestCa::new(mnc);
    let tls = ca.write(&scratch.0.join(mnc), &[&fqdn("sepp", mnc)], None);
    let nf = listener().await;
    let nf_port = nf.local_addr().unwrap().port();
    corus_sbi::client::learn(&fqdn("ausf", mnc), "127.0.0.1".parse().unwrap());
    tokio::spawn(corus_sbi::server::serve_as_is(
        nf,
        Router::new().fallback(echo),
        std::future::pending(),
    ));
    let (sbi, n32) = (listener().await, listener().await);
    Network {
        mnc,
        ca,
        tls,
        sbi_root: format!("http://{}", sbi.local_addr().unwrap()),
        n32_port: n32.local_addr().unwrap().port(),
        sbi: Some(sbi),
        n32: Some(n32),
        nf: format!("http://{}:{nf_port}", fqdn("ausf", mnc)),
    }
}

impl Network {
    fn fqdn(&self) -> String {
        fqdn("sepp", self.mnc)
    }

    /// Its SEPP's configuration, with `partner`'s as its peer.
    fn config(&self, partner: &Network) -> Config {
        Config {
            fqdn: self.fqdn(),
            plmns: vec![plmn(self.mnc)],
            sbi: SbiConfig::default(),
            n32: N32Config {
                tls: Some(self.tls.clone()),
                ..Default::default()
            },
            trust_anchors: vec![TrustAnchor {
                plmns: vec![plmn(partner.mnc)],
                certificates: partner.ca.certificate(),
            }],
            peers: vec![Peer {
                fqdn: partner.fqdn(),
                port: partner.n32_port,
                address: Some("127.0.0.1".parse().unwrap()),
                plmns: vec![plmn(partner.mnc)],
                purposes: ROAMING.map(str::to_string).to_vec(),
                initiate: true,
                max_requests_per_second: None,
            }],
            services: None,
            nrf: None,
        }
    }

    /// Run its SEPP.
    async fn start(&mut self, config: Config) -> Running {
        self.start_on(&tokio::runtime::Handle::current(), config).await
    }

    async fn start_on(&mut self, runtime: &tokio::runtime::Handle, config: Config) -> Running {
        let sbi = match self.sbi.take() {
            Some(l) => l,
            None => bind_again(self.sbi_root.trim_start_matches("http://")).await,
        };
        let n32 = match self.n32.take() {
            Some(l) => l,
            None => bind_again(&format!("127.0.0.1:{}", self.n32_port)).await,
        };
        let (stop, stopped) = oneshot::channel::<()>();
        let (started, state) = oneshot::channel();
        let task = runtime.spawn(corus_sepp::serve_with(
            sbi,
            n32,
            config,
            async move {
                let _ = stopped.await;
            },
            move |s| {
                let _ = started.send(s);
            },
        ));
        Running {
            sepp: state.await.expect("the SEPP starts"),
            stop: Some(stop),
            task,
        }
    }
}

async fn bind_again(addr: &str) -> TcpListener {
    for _ in 0..100 {
        if let Ok(l) = TcpListener::bind(addr).await {
            return l;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("{addr} stays in use");
}

struct Running {
    sepp: Arc<Sepp>,
    stop: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Running {
    fn peer(&self) -> &PeerState {
        &self.sepp.peers[0]
    }

    async fn stop(mut self) {
        let _ = self.stop.take().unwrap().send(());
        tokio::time::timeout(Duration::from_secs(10), &mut self.task)
            .await
            .expect("the SEPP stops")
            .unwrap()
            .unwrap();
    }
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..250 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("not in time: {what}");
}

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Answer {
    fn refusal(&self) -> (u16, &str) {
        (self.status.as_u16(), self.body["cause"].as_str().unwrap_or_default())
    }
}

async fn send(client: &SbiClient, url: &str, headers: &[(&'static str, &str)], body: Option<&str>) -> Answer {
    let headers: Vec<_> = headers
        .iter()
        .map(|(n, v)| (HeaderName::from_static(n), v.to_string()))
        .collect();
    let method = if body.is_some() { Method::POST } else { Method::GET };
    let body = body.map(|b| ("application/json", b.as_bytes().to_vec()));
    let (status, headers, body) = client.send_raw(method, url, body, &headers).await.unwrap();
    Answer {
        status,
        headers,
        body: serde_json::from_slice(&body).unwrap_or_default(),
    }
}

/// An NF of `from` sends to `target` through its SEPP.
async fn through(
    from: &Network,
    target: &str,
    path: &str,
    more: &[(&'static str, &str)],
    body: Option<&str>,
) -> Answer {
    let client = SbiClient::with_tls(Duration::from_secs(5), None).unwrap();
    let mut headers = vec![("3gpp-sbi-target-apiroot", target)];
    headers.extend(more);
    send(&client, &format!("{}{path}", from.sbi_root), &headers, body).await
}

#[tokio::test]
async fn requests_cross_both_ways() {
    let scratch = Scratch::new();
    let (mut a, mut b) = (network("110", &scratch).await, network("120", &scratch).await);
    let (ca, cb) = (a.config(&b), b.config(&a));
    let sepp_a = a.start(ca).await;
    let sepp_b = b.start(cb).await;

    let r = through(
        &a,
        &b.nf,
        "/nausf-auth/v1/ue-authentications?x=1",
        &[],
        Some("{\"a\":1}"),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["uri"], "/nausf-auth/v1/ue-authentications?x=1");
    assert_eq!(r.body["method"], "POST");
    assert_eq!(r.body["body"], "{\"a\":1}");
    let got = &r.body["headers"];
    assert_eq!(got["content-type"], "application/json");
    // The sending SEPP says where the request is from; both are in Via.
    assert_eq!(got["3gpp-sbi-originating-network-id"], "999-110");
    let via = format!("2.0 SEPP-{}, 2.0 SEPP-{}", a.fqdn(), b.fqdn());
    assert_eq!(got["via"], via);
    // What is N32's stays there.
    assert!(got.get("3gpp-sbi-n32-handshake-id").is_none() && got.get("3gpp-sbi-target-apiroot").is_none());
    let vias: Vec<_> = r.headers.get_all("via").iter().map(|v| v.to_str().unwrap()).collect();
    assert_eq!(
        vias,
        [format!("2.0 SEPP-{}", b.fqdn()), format!("2.0 SEPP-{}", a.fqdn())]
    );

    // The other way, over what either handshake agreed on; the producer's
    // errors come as they are.
    let r = through(&b, &a.nf, "/nudm-sdm/v2/missing", &[], None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(r.body["headers"]["3gpp-sbi-originating-network-id"], "999-120");
    assert!(r.headers.get("server").is_none());

    // One context, each side with the other's ID.
    let (ctx_a, ctx_b) = (sepp_a.peer().context().unwrap(), sepp_b.peer().context().unwrap());
    assert_eq!(ctx_a.their_id.as_ref(), Some(&ctx_b.our_id));
    assert_eq!(ctx_b.their_id.as_ref(), Some(&ctx_a.our_id));
    assert_eq!(ctx_a.purposes, ROAMING);
    assert_eq!(ctx_a.certificate_plmns, ctx_a.plmns);
    sepp_a.stop().await;
    sepp_b.stop().await;
}

#[tokio::test]
async fn the_sending_sepp_refuses() {
    let scratch = Scratch::new();
    let (mut a, mut b) = (network("210", &scratch).await, network("220", &scratch).await);
    let (ca, cb) = (a.config(&b), b.config(&a));
    let _a = a.start(ca).await;
    let _b = b.start(cb).await;
    let path = "/nausf-auth/v1/x";
    let refused = async |target: &str, more: &[(&'static str, &str)], body: Option<&str>| {
        let r = through(&a, target, path, more, body).await;
        assert_eq!(r.headers["server"], format!("SEPP-{}", a.fqdn()).as_str());
        let (status, cause) = r.refusal();
        (status, cause.to_string())
    };
    let of = |status: u16, cause: &str| (status, cause.to_string());
    let elsewhere = format!("https://{}", fqdn("ausf", "299"));
    assert_eq!(
        refused(&elsewhere, &[], None).await,
        of(504, "TARGET_PLMN_NOT_REACHABLE")
    );
    assert_eq!(refused(&a.nf, &[], None).await, of(400, "MANDATORY_IE_INCORRECT"));
    assert_eq!(
        refused("http://127.0.0.1:1", &[], None).await,
        of(400, "MANDATORY_IE_INCORRECT")
    );
    assert_eq!(
        refused(&b.nf, &[("3gpp-sbi-originating-network-id", "999-220")], None).await,
        of(403, "ORIGINATING_NETWORK_ID_MISMATCH")
    );
    assert_eq!(
        refused(&b.nf, &[("3gpp-sbi-interplmn-purpose", "SMS_INTERCONNECT: x")], None).await,
        of(403, "REQUESTED_PURPOSE_NOT_ALLOWED")
    );
    assert_eq!(
        refused(&b.nf, &[], Some(r#"{"supi":{"encBlockIndex":0}}"#)).await,
        of(400, "INVALID_MSG_FORMAT")
    );
    let via = format!("2.0 SEPP-{}", a.fqdn());
    assert_eq!(
        refused(&b.nf, &[("via", &via)], None).await,
        of(400, "MSG_LOOP_DETECTED")
    );
    // And a request that names no target.
    let client = SbiClient::with_tls(Duration::from_secs(5), None).unwrap();
    let r = send(&client, &format!("{}{path}", a.sbi_root), &[], None).await;
    assert_eq!(r.refusal(), (400, "MANDATORY_IE_MISSING"));
}

/// A partner that does not keep to the rules: requests over N32 by hand.
#[tokio::test]
async fn the_receiving_sepp_refuses() {
    let scratch = Scratch::new();
    let (mut a, b) = (network("310", &scratch).await, network("320", &scratch).await);
    let mut config = a.config(&b);
    config.peers[0].initiate = false;
    let sepp = a.start(config).await;
    corus_sbi::client::learn(&a.fqdn(), "127.0.0.1".parse().unwrap());

    let trust = |by: &Network| {
        let anchors = [(vec![plmn(a.mnc).domain().unwrap()], a.ca.certificate())];
        let anchors: Vec<_> = anchors.iter().map(|(p, c)| (p.clone(), c.as_str())).collect();
        let anchors = corus_sbi::interconnect::PlmnAnchors::new(&anchors).unwrap();
        let tls = Tls::load_by_plmn(by.tls.clone(), Arc::new(anchors)).unwrap();
        SbiClient::with_tls(Duration::from_secs(5), Some(&tls)).unwrap()
    };
    let client = trust(&b);
    let n32 = format!("https://{}:{}", a.fqdn(), a.n32_port);
    let forward = async |target: &str, path: &str, more: &[(&'static str, &str)], body: Option<&str>| {
        let mut headers = vec![("3gpp-sbi-target-apiroot", target)];
        headers.extend(more);
        let r = send(&client, &format!("{n32}{path}"), &headers, body).await;
        (
            r.status.as_u16(),
            r.body["cause"].as_str().unwrap_or_default().to_string(),
        )
    };
    let of = |status: u16, cause: &str| (status, cause.to_string());
    let path = "/nausf-auth/v1/x";

    // Before a handshake.
    assert_eq!(forward(&a.nf, path, &[], None).await, of(403, "CONTEXT_NOT_FOUND"));

    // Handshakes it does not take.
    let good = json!({
        "sender": b.fqdn(),
        "supportedSecCapabilityList": ["PRINS", "TLS"],
        "3GppSbiTargetApiRootSupported": true,
        "n32HandshakeId": "0600AD1855BD6007",
        "plmnIdList": [plmn("320")],
        "targetPlmnId": plmn("310"),
        "intendedUsagePurpose": [{ "usagePurpose": "ROAMING" }, { "usagePurpose": "SMS_INTERCONNECT" }],
    });
    let exchange = async |change: Value| {
        let request = corus_sbi::apply_merge_patch(&good, &change).unwrap();
        send(&client, &format!("{n32}{EXCHANGE}"), &[], Some(&request.to_string())).await
    };
    for change in [
        json!({ "sender": fqdn("sepp", "330") }),
        json!({ "supportedSecCapabilityList": ["PRINS"] }),
        json!({ "3GppSbiTargetApiRootSupported": null }),
        json!({ "plmnIdList": [plmn("330")] }),
        json!({ "targetPlmnId": plmn("330") }),
    ] {
        let r = exchange(change.clone()).await;
        assert_eq!(r.refusal(), (403, "NEGOTIATION_NOT_ALLOWED"), "{change}");
    }
    let r = exchange(json!({ "intendedUsagePurpose": [{ "usagePurpose": "SMS_INTERCONNECT" }] })).await;
    assert_eq!(r.refusal(), (403, "REQUESTED_PURPOSE_NOT_ALLOWED"));
    assert_eq!(
        exchange(json!({ "n32HandshakeId": "x" })).await.status,
        StatusCode::BAD_REQUEST
    );
    assert!(sepp.peer().context().is_none());

    // One it does.
    let r = exchange(json!({})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["sender"], a.fqdn());
    assert_eq!(r.body["selectedSecCapability"], "TLS");
    assert_eq!(r.body["allowedUsagePurpose"], json!([{ "usagePurpose": "ROAMING" }]));
    assert_eq!(
        r.body["rejectedUsagePurpose"],
        json!([{ "usagePurpose": "SMS_INTERCONNECT" }])
    );
    assert_eq!(r.body["plmnIdList"], json!([plmn("310")]));
    let id = r.body["n32HandshakeId"].as_str().unwrap().to_string();
    let context = sepp.peer().context().unwrap();
    assert_eq!(context.their_id.as_deref(), Some("0600AD1855BD6007"));

    // Requests on it.
    assert_eq!(forward(&a.nf, path, &[], None).await.0, 200);
    assert_eq!(
        forward(&a.nf, path, &[("3gpp-sbi-n32-handshake-id", &id)], None)
            .await
            .0,
        200
    );
    assert_eq!(
        forward(&a.nf, path, &[("3gpp-sbi-n32-handshake-id", "0000000000000000")], None).await,
        of(403, "CONTEXT_NOT_FOUND")
    );
    // An NF's callback is no service.
    for path in ["/callbacks/1", "/nsmf-callback/v1/vsmf"] {
        assert_eq!(forward(&a.nf, path, &[], Some("{}")).await.0, 200, "{path}");
    }
    // Services that are not for partners, and ways around that.
    for path in [
        "/nudr-dr/v2/x",
        "//nudr-dr/v2/x",
        "/nudr%2Ddr/v2/x",
        "/x/nudr-dr/v2",
        "/nnrf-nfm/v1/x",
    ] {
        assert_eq!(forward(&a.nf, path, &[], None).await, of(403, ""), "{path}");
    }
    assert_eq!(
        forward(&format!("{}/nudr-dr", a.nf), "/v2/x", &[], None).await,
        of(400, "MANDATORY_IE_INCORRECT")
    );
    // Targets that are not this PLMN's NFs.
    let itself = format!("https://{}", a.fqdn());
    for target in [b.nf.as_str(), "http://127.0.0.1:1", &itself] {
        assert_eq!(
            forward(target, path, &[], None).await,
            of(400, "MANDATORY_IE_INCORRECT"),
            "{target}"
        );
    }
    assert_eq!(
        forward(&a.nf, path, &[("3gpp-sbi-originating-network-id", "999-310")], None).await,
        of(403, "ORIGINATING_NETWORK_ID_MISMATCH")
    );
    assert_eq!(
        forward(
            &a.nf,
            path,
            &[("3gpp-sbi-interplmn-purpose", "SMS_INTERCONNECT: x")],
            None
        )
        .await,
        of(403, "REQUESTED_PURPOSE_NOT_ALLOWED")
    );
    // consumerPlmnId 001-01.
    let token = "Bearer e30.eyJjb25zdW1lclBsbW5JZCI6eyJtY2MiOiIwMDEiLCJtbmMiOiIwMSJ9fQ.AA";
    assert_eq!(
        forward(&a.nf, path, &[("authorization", token)], None).await,
        of(403, "PLMNID_MISMATCH")
    );
    assert_eq!(
        forward(&a.nf, path, &[], Some("{")).await,
        of(400, "INVALID_MSG_FORMAT")
    );

    // It tears down: not another context, then this one.
    let none = async |id: &str| exchange(json!({ "supportedSecCapabilityList": ["NONE"], "n32HandshakeId": id })).await;
    assert_eq!(none("0000000000000000").await.status, StatusCode::OK);
    assert!(sepp.peer().context().is_some());
    assert_eq!(none(&id).await.body["selectedSecCapability"], "NONE");
    assert!(sepp.peer().context().is_none());
    assert_eq!(forward(&a.nf, path, &[], None).await, of(403, "CONTEXT_NOT_FOUND"));

    // Without a context, a request the other way has nowhere to go: this
    // SEPP only answers handshakes.
    let r = through(&a, &b.nf, path, &[], None).await;
    assert_eq!(r.refusal(), (504, "TARGET_PLMN_NOT_REACHABLE"));

    // A certificate for the partner's name from another CA is refused in
    // the TLS handshake.
    let mut forged = network("340", &scratch).await;
    forged.tls = forged.ca.write(&scratch.0.join("forged"), &[&b.fqdn()], None);
    let forged = trust(&forged);
    let result = forged.send_raw(Method::GET, &format!("{n32}{path}"), None, &[]).await;
    assert!(result.is_err(), "{result:?}");
}

#[tokio::test]
async fn a_partner_keeps_to_its_rate() {
    let scratch = Scratch::new();
    let (mut a, mut b) = (network("410", &scratch).await, network("420", &scratch).await);
    let ca = a.config(&b);
    let mut cb = b.config(&a);
    cb.peers[0].max_requests_per_second = Some(1);
    let _a = a.start(ca).await;
    let _b = b.start(cb).await;
    let refused = AtomicUsize::new(0);
    for _ in 0..5 {
        let r = through(&a, &b.nf, "/nausf-auth/v1/x", &[], None).await;
        match r.refusal() {
            (429, "NF_CONGESTION_RISK") => {
                refused.fetch_add(1, Ordering::Relaxed);
            }
            (status, _) => assert_eq!(status, 200),
        }
    }
    assert!(refused.into_inner() >= 1);
}

/// A SEPP that stops tells its peer; one that is gone without a word is
/// found out, and the request is sent again on a new context.
#[tokio::test]
async fn contexts_end_and_are_renewed() {
    let scratch = Scratch::new();
    let (mut a, mut b) = (network("510", &scratch).await, network("520", &scratch).await);
    let (ca, mut cb) = (a.config(&b), b.config(&a));
    cb.peers[0].initiate = false;
    let sepp_a = a.start(ca).await;
    let sepp_b = b.start(cb.clone()).await;
    until("a context", || {
        sepp_a.peer().context().is_some() && sepp_b.peer().context().is_some()
    })
    .await;
    let first = sepp_a.peer().context().unwrap().our_id.clone();

    // B stops: A's context goes with it.
    sepp_b.stop().await;
    assert!(sepp_a.peer().context().is_none());
    let path = "/nausf-auth/v1/x";
    let r = through(&a, &b.nf, path, &[], None).await;
    assert_eq!(r.refusal(), (504, "TARGET_PLMN_NOT_REACHABLE"));

    // B is back, and answers a new handshake. It has a runtime of its own,
    // to be killed with its connections.
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let sepp_b = b.start_on(runtime.handle(), cb.clone()).await;
    assert_eq!(through(&a, &b.nf, path, &[], None).await.status, StatusCode::OK);
    let second = sepp_a.peer().context().unwrap();
    assert_ne!(second.our_id, first);

    // B loses its context without a word to A.
    runtime.shutdown_background();
    assert!(sepp_b.task.await.is_err());
    let sepp_b = b.start(cb).await;
    assert!(sepp_b.peer().context().is_none());
    assert_eq!(through(&a, &b.nf, path, &[], None).await.status, StatusCode::OK);
    assert_ne!(sepp_a.peer().context().unwrap().our_id, second.our_id);
    assert!(sepp_b.peer().context().is_some());
}

#[tokio::test]
async fn it_registers_with_the_nrf() {
    let scratch = Scratch::new();
    let (mut a, b) = (network("610", &scratch).await, network("620", &scratch).await);
    let nrf = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_root = format!("http://{}", nrf.local_addr().unwrap());
    tokio::spawn(corus_nrf::serve(
        nrf,
        corus_nrf::Config::default(),
        std::future::pending(),
    ));
    let id = uuid::Uuid::new_v4();
    let mut config = a.config(&b);
    config.nrf = Some(corus_sbi::nrf::NrfConfig {
        api_root: api_root.clone(),
        nf_instance_id: Some(id),
        advertise: None,
        scp: None,
        fqdn: Some(a.fqdn()),
        ..Default::default()
    });
    let _a = a.start(config).await;
    let client = SbiClient::with_tls(Duration::from_secs(5), None).unwrap();
    let url = format!("{api_root}/nnrf-nfm/v1/nf-instances/{id}");
    for _ in 0..250 {
        if let Ok(r) = client.get::<Value>(&url).await {
            let profile = r.body.unwrap();
            assert_eq!(profile["nfType"], "SEPP");
            assert_eq!(profile["fqdn"], a.fqdn());
            assert_eq!(profile["seppInfo"]["remotePlmnList"], json!([plmn("620")]));
            assert_eq!(profile["seppInfo"]["n32Purposes"], json!(ROAMING));
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the SEPP does not register");
}

/// An NF of a PLMN sends to another's by its FQDN: its client finds the
/// SEPP at the NRF, and so does the SCP, for an NF that sends through it.
#[tokio::test]
async fn nfs_and_the_scp_find_the_sepp() {
    let scratch = Scratch::new();
    let (mut a, mut b) = (network("71", &scratch).await, network("720", &scratch).await);
    let nrf = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nrf_config = corus_sbi::nrf::NrfConfig {
        api_root: format!("http://{}", nrf.local_addr().unwrap()),
        plmns: vec![plmn("71")],
        ..Default::default()
    };
    tokio::spawn(corus_nrf::serve(
        nrf,
        corus_nrf::Config::default(),
        std::future::pending(),
    ));
    let (mut ca, cb) = (a.config(&b), b.config(&a));
    ca.nrf = Some(nrf_config.clone());
    let _a = a.start(ca).await;
    let _b = b.start(cb).await;
    let scp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let scp_root = format!("http://{}", scp.local_addr().unwrap());
    let config = corus_scp::Config {
        nrf: Some(nrf_config.clone()),
        ..Default::default()
    };
    tokio::spawn(corus_scp::serve(scp, config, std::future::pending()));

    let url = format!("{}/nausf-auth/v1/x?y=1", b.nf);
    let nf = SbiClient::for_nf("AMF", Some(&nrf_config)).unwrap();
    let sepps = format!("2.0 SEPP-{}, 2.0 SEPP-{}", a.fqdn(), b.fqdn());
    // Until the SEPP is registered: directly, as there is no other way.
    let mut answer = Value::Null;
    for _ in 0..250 {
        answer = nf.get::<Value>(&url).await.unwrap().body.unwrap();
        assert_eq!(answer["headers"]["3gpp-sbi-originating-network-id"], "999-71");
        if answer["headers"]["via"].is_string() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(answer["headers"]["via"], sepps);
    assert_eq!(answer["uri"], "/nausf-auth/v1/x?y=1");

    // Its own PLMN's NFs, and a PLMN no SEPP reaches: directly.
    let own = nf.get::<Value>(&format!("{}/nausf-auth/v1/x", a.nf)).await.unwrap();
    let own = own.body.unwrap();
    assert!(own["headers"]["via"].is_null() && own["headers"]["3gpp-sbi-originating-network-id"].is_null());
    let c = network("730", &scratch).await;
    let other = nf.get::<Value>(&format!("{}/nausf-auth/v1/x", c.nf)).await.unwrap();
    assert!(other.body.unwrap()["headers"]["via"].is_null());

    // Through the SCP; which names the PLMN for an NF that does not.
    let through_scp = corus_sbi::nrf::NrfConfig {
        scp: Some(scp_root),
        ..nrf_config
    };
    for client in [
        SbiClient::for_nf("AMF", Some(&through_scp)).unwrap(),
        SbiClient::new().unwrap().with_scp(through_scp.scp.as_deref()),
    ] {
        let answer = client.get::<Value>(&url).await.unwrap().body.unwrap();
        assert_eq!(answer["headers"]["3gpp-sbi-originating-network-id"], "999-71");
        let via = answer["headers"]["via"].as_str().unwrap();
        assert!(via.starts_with("2.0 SCP-") && via.ends_with(&sepps), "{via}");
    }
}
