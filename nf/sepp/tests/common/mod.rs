//! Two PLMNs' SEPPs, for tests.
#![allow(dead_code)]

pub mod ri;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use corus_sbi::tls::TlsConfig;
use corus_sbi::tls::test_pki::TestCa;
use corus_sepp::config::{Config, N32Config, Peer, Plmn, SbiConfig, TrustAnchor};
use corus_sepp::{PeerState, Sepp};
use http::{HeaderMap, Method, StatusCode, Uri};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

pub const ROAMING: [&str; 2] = ["ROAMING", "INTER_PLMN_MOBILITY"];

/// A test's certificates, removed at its end.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new() -> Self {
        Scratch(std::env::temp_dir().join(format!("corus-sepp-{}", uuid::Uuid::new_v4())))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn plmn(mnc: &str) -> Plmn {
    Plmn {
        mcc: "999".into(),
        mnc: mnc.into(),
        nid: None,
    }
}

pub fn fqdn(nf: &str, mnc: &str) -> String {
    format!("{nf}.5gc.mnc{mnc:0>3}.mcc999.3gppnetwork.org")
}

/// A PLMN: its CA, its SEPP's certificate and ports, and an NF that
/// answers with what it was sent.
pub struct Network {
    pub mnc: &'static str,
    /// Of an SNPN.
    pub nid: Option<&'static str>,
    pub ca: TestCa,
    pub tls: TlsConfig,
    pub sbi: Option<TcpListener>,
    pub n32: Option<TcpListener>,
    pub sbi_root: String,
    pub n32_port: u16,
    /// The NF's apiRoot, by its FQDN.
    pub nf: String,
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
pub async fn network(mnc: &'static str, scratch: &Scratch) -> Network {
    network_of(mnc, None, scratch).await
}

/// The network with this PLMN ID, or with a NID the SNPN.
pub async fn network_of(mnc: &'static str, nid: Option<&'static str>, scratch: &Scratch) -> Network {
    let id = Plmn {
        nid: nid.map(str::to_string),
        ..plmn(mnc)
    };
    let fqdn = |nf: &str| format!("{nf}.5gc.{}.3gppnetwork.org", id.domain().unwrap());
    let listener = async || TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ca = TestCa::new(&id.to_string());
    let tls = ca.write(&scratch.0.join(id.to_string()), &[&fqdn("sepp")], None);
    let nf = listener().await;
    let nf_port = nf.local_addr().unwrap().port();
    corus_sbi::client::learn(&fqdn("ausf"), "127.0.0.1".parse().unwrap());
    tokio::spawn(corus_sbi::server::serve_as_is(
        nf,
        Router::new().fallback(echo),
        std::future::pending(),
    ));
    let (sbi, n32) = (listener().await, listener().await);
    Network {
        mnc,
        nid,
        ca,
        tls,
        sbi_root: format!("http://{}", sbi.local_addr().unwrap()),
        n32_port: n32.local_addr().unwrap().port(),
        sbi: Some(sbi),
        n32: Some(n32),
        nf: format!("http://{}:{nf_port}", fqdn("ausf")),
    }
}

impl Network {
    pub fn fqdn(&self) -> String {
        format!("sepp.5gc.{}.3gppnetwork.org", self.id().domain().unwrap())
    }

    pub fn id(&self) -> Plmn {
        Plmn {
            nid: self.nid.map(str::to_string),
            ..plmn(self.mnc)
        }
    }

    /// Its SEPP's configuration, with `partner`'s as its peer.
    pub fn config(&self, partner: &Network) -> Config {
        Config {
            fqdn: self.fqdn(),
            plmns: vec![self.id()],
            sbi: SbiConfig::default(),
            n32: N32Config {
                tls: Some(self.tls.clone()),
                ..Default::default()
            },
            trust_anchors: vec![TrustAnchor {
                plmns: vec![partner.id()],
                certificates: partner.ca.certificate(),
            }],
            peers: vec![Peer {
                fqdn: partner.fqdn(),
                port: partner.n32_port,
                address: Some("127.0.0.1".parse().unwrap()),
                plmns: vec![partner.id()],
                purposes: Vec::new(),
                initiate: true,
                prins: false,
                intermediary: None,
                modifiable: Vec::new(),
                partner_modifiable: None,
                encrypt_identities: true,
                policy_mismatch: Default::default(),
                max_requests_per_second: None,
            }],
            nrf: None,
            ..Default::default()
        }
    }

    /// Run its SEPP.
    pub async fn start(&mut self, config: Config) -> Running {
        self.start_on(&tokio::runtime::Handle::current(), config).await
    }

    pub async fn start_on(&mut self, runtime: &tokio::runtime::Handle, config: Config) -> Running {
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

pub async fn bind_again(addr: &str) -> TcpListener {
    for _ in 0..100 {
        if let Ok(l) = TcpListener::bind(addr).await {
            return l;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("{addr} stays in use");
}

pub struct Running {
    pub sepp: Arc<Sepp>,
    pub stop: Option<oneshot::Sender<()>>,
    pub task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Running {
    pub fn peer(&self) -> &PeerState {
        &self.sepp.peers[0]
    }

    pub async fn stop(mut self) {
        let _ = self.stop.take().unwrap().send(());
        tokio::time::timeout(Duration::from_secs(10), &mut self.task)
            .await
            .expect("the SEPP stops")
            .unwrap()
            .unwrap();
    }
}

pub async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..250 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("not in time: {what}");
}

/// An NF of `from`'s, whose requests are for `to`'s.
pub struct Nf {
    client: corus_sbi::client::SbiClient,
    root: String,
    target: String,
}

impl Nf {
    pub fn new(from: &Network, to: &Network) -> Nf {
        Nf {
            client: corus_sbi::client::SbiClient::with_tls(Duration::from_secs(5), None).unwrap(),
            root: from.sbi_root.clone(),
            target: to.nf.clone(),
        }
    }

    pub async fn send(
        &self,
        method: Method,
        path: &str,
        headers: &[(&'static str, &str)],
        body: Option<(&str, Vec<u8>)>,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut all = vec![(
            http::HeaderName::from_static("3gpp-sbi-target-apiroot"),
            self.target.clone(),
        )];
        all.extend(
            headers
                .iter()
                .map(|(n, v)| (http::HeaderName::from_static(n), v.to_string())),
        );
        let url = format!("{}{path}", self.root);
        let (status, headers, body) = self.client.send_raw(method, &url, body, &all).await.unwrap();
        (status, headers, serde_json::from_slice(&body).unwrap_or_default())
    }

    pub async fn get(&self, path: &str) -> (StatusCode, Value) {
        let (status, _, body) = self.send(Method::GET, path, &[], None).await;
        (status, body)
    }
}
