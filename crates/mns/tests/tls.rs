//! An NF hosted with its SBI certificate (ADR 0006 §3): its identity is
//! the certificate's, and its SBI is "https". A process has one SBI
//! identity, so this is a test binary of its own.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use corus_mns::MnsError;
use corus_mns::host::{self, Bootstrap, BoxFuture, Context, Function};
use corus_sbi::tls::test_pki::TestCa;
use serde_json::json;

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

#[tokio::test]
async fn the_certificate_names_the_nf_instance() {
    let dir = std::env::temp_dir().join(format!("corus-mns-tls-{}", std::process::id()));
    let id = uuid::Uuid::new_v4();
    let files = TestCa::new("operator CA").write(&dir, &["127.0.0.1"], Some(id));
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let bootstrap = Bootstrap::from_toml(&format!(
        r#"
        [mns]
        bind = "127.0.0.1:{port}"
        [tls.sbi]
        certificate = "{}"
        private-key = "{}"
        trust-anchors = "{}"
        "#,
        files.certificate.display(),
        files.private_key.display(),
        files.trust_anchors.display(),
    ))
    .unwrap();
    let probe = Probe::default();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(host::run(probe.clone(), bootstrap, async move {
        let _ = stopped.await;
    }));

    let base = format!("http://127.0.0.1:{port}/ProvMnS/v19");
    corus_sbi::tls::crypto_provider();
    let http = reqwest::Client::new();
    let mut tries = 0;
    let me = json!({
        "id": "ausf-0",
        "AusfFunction": [{
            "id": "1",
            "attributes": {
                "plmnInfoList": [{ "plmnId": { "mcc": "001", "mnc": "01" }, "snssai": { "sst": 1 } }],
                "sBIFqdn": "ausf.lab",
            },
        }],
    });
    loop {
        match http.put(format!("{base}/ManagedElement=ausf-0")).json(&me).send().await {
            Ok(r) => {
                assert_eq!(r.status(), 201, "{}", r.text().await.unwrap());
                break;
            }
            Err(_) if tries < 100 => {
                tries += 1;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => panic!("{e}"),
        }
    }
    for _ in 0..100 {
        if !probe.0.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let cfg = probe.0.lock().unwrap()[0].clone();
    // The certificate's NF Instance ID, reported read-only in the tree.
    assert_eq!(cfg.id, id);
    let read: serde_json::Value = http
        .get(format!("{base}/ManagedElement=ausf-0/AusfFunction=1"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(read["attributes"]["managedNFProfile"]["nfInstanceID"], id.to_string());
    // The NRF over "https" on its default port (TS 23.003 §28.3.2.3.3).
    assert_eq!(
        cfg.nrf.as_deref(),
        Some("https://nrf.5gc.mnc001.mcc001.3gppnetwork.org")
    );
    // And this NF's profile offers "https".
    let profile = corus_sbi::nrf::nf_profile(
        id,
        "AUSF",
        "127.0.0.1:443".parse().unwrap(),
        &[corus_sbi::nrf::Service {
            name: "nausf-auth",
            api_version_in_uri: "v1",
            api_full_version: "1.0.0",
        }],
    );
    let profile = serde_json::to_value(profile).unwrap();
    assert_eq!(
        corus_sbi::nrf::service_api_root(&profile, "nausf-auth").as_deref(),
        Some("https://127.0.0.1:443")
    );
    let _ = stop.send(());
    let _ = std::fs::remove_dir_all(&dir);
}
