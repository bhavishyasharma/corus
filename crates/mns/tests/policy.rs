//! The operator's authorization policy (TS 33.501 §13.3.0) in the NF's
//! `managedNFProfile` (TS 28.541): the EM sets it and changes it through
//! the provisioning MnS, and it applies at once, without restarting the NF.
//! A process has one policy, so this is a test binary of its own.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use corus_mns::MnsError;
use corus_mns::host::{self, Bootstrap, BoxFuture, Context, Function};
use corus_sbi::authz::policy;
use serde_json::{Value, json};

#[derive(Debug, Clone, Default)]
struct Probe(Arc<Mutex<usize>>);

impl Function for Probe {
    type Config = ();
    const CLASS: &'static str = "UdmFunction";
    const NF: &'static str = "udm";

    fn derive(&self, _: &Context) -> Result<(), MnsError> {
        Ok(())
    }

    fn run(&self, _: (), stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>> {
        *self.0.lock().unwrap() += 1;
        Box::pin(async move {
            stop.await;
            Ok(())
        })
    }
}

async fn wait_for(what: &str, f: impl Fn() -> bool) {
    for _ in 0..100 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("{what}");
}

#[tokio::test]
async fn the_em_sets_the_policy() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let bootstrap = Bootstrap::from_toml(&format!("[mns]\nbind = \"127.0.0.1:{port}\"\n")).unwrap();
    let probe = Probe::default();
    tokio::spawn(host::run(probe.clone(), bootstrap, std::future::pending()));
    let base = format!("http://127.0.0.1:{port}/ProvMnS/v19");
    corus_sbi::tls::crypto_provider();
    let http = reqwest::Client::new();
    let me = json!({
        "id": "udm-0",
        "UdmFunction": [{
            "id": "1",
            "attributes": {
                "plmnInfoList": [{ "plmnId": { "mcc": "001", "mnc": "01" }, "snssai": { "sst": 1 } }],
                "managedNFProfile": {
                    "nfServiceList": {
                        "ueau": { "serviceInstanceId": "ueau", "serviceName": "nudm-ueau", "allowedNfTypes": ["AUSF"] },
                    },
                },
            },
        }],
    });
    let mut tries = 0;
    let r = loop {
        match http.put(format!("{base}/ManagedElement=udm-0")).json(&me).send().await {
            Ok(r) => break r,
            Err(_) if tries < 100 => {
                tries += 1;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => panic!("{e}"),
        }
    };
    assert_eq!(r.status(), 201, "{}", r.text().await.unwrap());
    wait_for("the policy applies", || {
        policy().services.get("nudm-ueau") == Some(&vec!["AUSF".to_string()])
    })
    .await;
    assert_eq!(*probe.0.lock().unwrap(), 1);

    // Changed: at once, the NF still running.
    let function = format!("{base}/ManagedElement=udm-0/UdmFunction=1");
    let patch = |profile: Value| {
        http.patch(&function)
            .header("Content-Type", "application/merge-patch+json")
            .json(&json!({ "attributes": { "managedNFProfile": profile } }))
            .send()
    };
    let r = patch(json!({ "allowedNfTypes": ["AMF", "NEF"] })).await.unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    wait_for("the change applies", || {
        policy().nf == Some(vec!["AMF".to_string(), "NEF".to_string()])
    })
    .await;
    assert_eq!(policy().services["nudm-ueau"], ["AUSF"], "the service's own stays");
    assert_eq!(*probe.0.lock().unwrap(), 1, "the NF was not restarted");

    // Not an NF type: refused, and the policy stays.
    let r = patch(json!({ "allowedNfTypes": ["AMFF"] })).await.unwrap();
    assert_eq!(r.status(), 400);
    let body = r.text().await.unwrap();
    assert!(body.contains("AMFF"), "{body}");
    assert_eq!(policy().nf, Some(vec!["AMF".to_string(), "NEF".to_string()]));
}
