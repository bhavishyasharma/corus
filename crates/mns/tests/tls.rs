//! An NF hosted with its certificates (ADR 0006 §3):
//!
//! - the VNFCI certificate on the SBI: the NF's identity is the
//!   certificate's, and its SBI is "https";
//! - the VNF OAM certificate on the provisioning MnS (§7): only an EM with
//!   a certificate from its trust anchors may manage the NF, and
//!   notifications present it to the EM.
//!
//! A process has one SBI identity, so this is a test binary of its own.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::routing::post;
use corus_mns::MnsError;
use corus_mns::host::{self, Bootstrap, BoxFuture, Context, Function};
use corus_sbi::tls::test_pki::TestCa;
use corus_sbi::tls::{Tls, TlsConfig};
use serde_json::{Value, json};

#[derive(Debug, Clone)]
struct Cfg {
    id: uuid::Uuid,
    nrf: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct Probe(Arc<Mutex<Vec<Cfg>>>);

impl Function for Probe {
    type Config = Cfg;
    const CLASS: &'static str = "AusfFunction";
    const NF: &'static str = "ausf";

    fn derive(&self, ctx: &Context) -> Result<Cfg, MnsError> {
        Ok(Cfg {
            id: ctx.nf_instance_id,
            nrf: ctx.nrf_api_root.clone(),
        })
    }

    fn run(&self, config: Cfg, stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>> {
        self.0.lock().unwrap().push(config);
        Box::pin(async move {
            stop.await;
            Ok(())
        })
    }
}

fn toml_files(table: &str, files: &TlsConfig) -> String {
    format!(
        "[{table}]\ncertificate = \"{}\"\nprivate-key = \"{}\"\ntrust-anchors = \"{}\"\n",
        files.certificate.display(),
        files.private_key.display(),
        files.trust_anchors.display(),
    )
}

fn client(tls: Option<&Tls>) -> reqwest::Client {
    corus_sbi::tls::crypto_provider();
    let builder = reqwest::Client::builder();
    match tls {
        Some(tls) => builder.tls_backend_preconfigured(tls.client_config_any_http()),
        None => builder,
    }
    .build()
    .unwrap()
}

type Seen = Arc<Mutex<Vec<Value>>>;

/// The EM's notification receiver, over TLS with the EM's certificate: it
/// requires a client certificate from the OAM CA.
async fn receiver(tls: Tls) -> (String, Seen) {
    let seen: Seen = Arc::default();
    let app = Router::new()
        .route(
            "/ntf",
            post(|State(seen): State<Seen>, body: axum::Json<Value>| async move {
                seen.lock().unwrap().push(body.0);
                http::StatusCode::NO_CONTENT
            }),
        )
        .with_state(seen.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/ntf", listener.local_addr().unwrap());
    tokio::spawn(corus_sbi::server::serve_with(
        listener,
        app,
        Some(tls),
        std::future::pending(),
    ));
    (url, seen)
}

#[tokio::test]
async fn the_nf_runs_on_its_certificates() {
    let dir = std::env::temp_dir().join(format!("corus-mns-tls-{}", std::process::id()));
    let id = uuid::Uuid::new_v4();
    let sbi_ca = TestCa::new("operator CA");
    let oam_ca = TestCa::new("OAM CA");
    let sbi = sbi_ca.write(&dir.join("sbi"), &["127.0.0.1"], Some(id));
    let oam = oam_ca.write(&dir.join("oam"), &["127.0.0.1"], None);
    let em = Tls::load(oam_ca.write(&dir.join("em"), &["127.0.0.1"], None)).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let bootstrap = Bootstrap::from_toml(&format!(
        "[mns]\nbind = \"127.0.0.1:{port}\"\n{}{}",
        toml_files("tls.sbi", &sbi),
        toml_files("tls.mns", &oam),
    ))
    .unwrap();
    let probe = Probe::default();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(host::run(probe.clone(), bootstrap, async move {
        let _ = stopped.await;
    }));

    let base = format!("https://127.0.0.1:{port}/ProvMnS/v19");
    let http = client(Some(&em));
    let mut tries = 0;
    while http.get(&base).send().await.is_err() {
        tries += 1;
        assert!(tries < 100, "the MnS serves");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Only an EM with a certificate from the OAM CA reaches it: not one
    // without a certificate, nor one with the SBI CA's.
    let anonymous = reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(oam_ca.certificate().as_bytes()).unwrap()])
        .build()
        .unwrap();
    assert!(anonymous.get(&base).send().await.is_err());
    let nf = Tls::load(sbi_ca.write(&dir.join("nf"), &["127.0.0.1"], None)).unwrap();
    assert!(client(Some(&nf)).get(&base).send().await.is_err());
    // Nor in cleartext.
    assert!(
        client(None)
            .get(format!("http://127.0.0.1:{port}/ProvMnS/v19"))
            .send()
            .await
            .map_or(true, |r| !r.status().is_success())
    );

    // The EM subscribes and creates the function.
    let (ntf_url, ntfs) = receiver(em.clone()).await;
    let me = json!({
        "id": "ausf-0",
        "NtfSubscriptionControl": [{ "id": "em", "attributes": { "notificationRecipientAddress": ntf_url } }],
        "AusfFunction": [{
            "id": "1",
            "attributes": {
                "plmnInfoList": [{ "plmnId": { "mcc": "001", "mnc": "01" }, "snssai": { "sst": 1 } }],
                "sBIFqdn": "ausf.lab",
            },
        }],
    });
    let r = http
        .put(format!("{base}/ManagedElement=ausf-0"))
        .json(&me)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201, "{}", r.text().await.unwrap());
    for _ in 0..100 {
        if !probe.0.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let cfg = probe.0.lock().unwrap()[0].clone();

    // The certificate's NF Instance ID, reported read-only in the tree and
    // notified to the EM over TLS, with an "https" href.
    assert_eq!(cfg.id, id);
    let read: Value = http
        .get(format!("{base}/ManagedElement=ausf-0/AusfFunction=1"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(read["attributes"]["managedNFProfile"]["nfInstanceID"], id.to_string());
    let mut notified = None;
    for _ in 0..100 {
        notified = ntfs
            .lock()
            .unwrap()
            .iter()
            .find(|n| n["attributeList"]["managedNFProfile"]["nfInstanceID"] == id.to_string().as_str())
            .cloned();
        if notified.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let notified = notified.expect("the EM is notified of the NF Instance ID");
    assert!(notified["href"].as_str().unwrap().starts_with(&base), "{notified}");

    // The NRF over "https" on its default port (TS 23.003 §28.3.2.3.3).
    assert_eq!(
        cfg.nrf.as_deref(),
        Some("https://nrf.5gc.mnc001.mcc001.3gppnetwork.org")
    );
    // And this NF's profile offers "https", by its FQDN (TS 33.310
    // §6.1.3c.3 NOTE 2).
    let profile = corus_sbi::nrf::nf_profile(
        id,
        "AUSF",
        corus_sbi::nrf::Endpoint {
            addr: "127.0.0.1:443".parse().unwrap(),
            fqdn: Some("ausf.lab".into()),
        },
        &[corus_sbi::nrf::Service {
            name: "nausf-auth",
            api_version_in_uri: "v1",
            api_full_version: "1.0.0",
        }],
    );
    let profile = serde_json::to_value(profile).unwrap();
    assert_eq!(
        corus_sbi::nrf::service_api_root(&profile, "nausf-auth").as_deref(),
        Some("https://ausf.lab:443")
    );
    assert_eq!(profile["fqdn"], "ausf.lab");
    assert_eq!(profile["ipv4Addresses"][0], "127.0.0.1");
    let _ = stop.send(());
    let _ = std::fs::remove_dir_all(&dir);
}
