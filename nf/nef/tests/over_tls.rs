//! The NEF over TLS (TS 33.501 §12): AFs with certificates from their own
//! CA reach the T8 APIs, while only NFs, whose SBA certificates name their
//! NF types, reach the callbacks they notify. A process has one SBI
//! identity, so this is a test binary of its own.

use std::path::PathBuf;
use std::time::Duration;

use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::tls::test_pki::TestCa;
use corus_sbi::tls::{Tls, TlsConfig};
use http::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn status<T: std::fmt::Debug>(r: Result<T, ClientError>) -> Result<StatusCode, String> {
    match r {
        Ok(_) => Ok(StatusCode::OK),
        Err(ClientError::Problem(e)) => Ok(e.status),
        Err(e) => Err(e.to_string()),
    }
}

#[tokio::test]
async fn afs_and_nfs_reach_what_is_theirs() {
    let dir = Scratch(std::env::temp_dir().join(format!("corus-nef-tls-{}", std::process::id())));
    let sba = TestCa::new("operator SBA CA");
    let afs = TestCa::new("AF CA");
    let af_anchors = dir.0.join("af-ca.crt");
    let mut config: TlsConfig = sba.write_for(&dir.0.join("nef"), &["127.0.0.1"], Some(uuid::Uuid::new_v4()), &["NEF"]);
    std::fs::write(&af_anchors, afs.certificate()).unwrap();
    config.client_trust_anchors = Some(af_anchors);
    corus_sbi::tls::install(Tls::load(config).unwrap()).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("https://{}", listener.local_addr().unwrap());
    tokio::spawn(corus_nef::serve(
        listener,
        corus_nef::Config::default(),
        std::future::pending(),
    ));

    let client = |ca: &TestCa, name: &str, types: &[&str]| {
        let tls = Tls::load(ca.write_for(&dir.0.join(name), &["127.0.0.2"], None, types)).unwrap();
        // The NEF's certificate is the SBA CA's: trust it.
        std::fs::write(&tls.config().trust_anchors, sba.certificate()).unwrap();
        let tls = Tls::load(tls.config().clone()).unwrap();
        SbiClient::with_tls(Duration::from_secs(2), Some(&tls)).unwrap()
    };
    let af = client(&afs, "af", &[]);
    let udm = client(&sba, "udm", &["UDM"]);
    let t8 = format!("{root}/3gpp-monitoring-event/v1/af-1/subscriptions");
    let callback = format!("{root}/nnef-callback/v1/ee/unknown");
    let report = json!([]);

    // The AF reaches the T8 APIs: no CAPIF here, so its certificate is enough.
    let mut tries = 0;
    let listed = loop {
        match status(af.get::<Value>(&t8).await) {
            Err(e) if tries < 50 => {
                tries += 1;
                let _ = e;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            r => break r.unwrap(),
        }
    };
    assert_eq!(listed, StatusCode::OK);
    // Not the callbacks: only an NF notifies the NEF.
    assert_eq!(
        status(af.post::<_, Value>(&callback, &report).await).unwrap(),
        StatusCode::FORBIDDEN
    );
    // The UDM does (an unknown subscription here).
    assert_ne!(
        status(udm.post::<_, Value>(&callback, &report).await).unwrap(),
        StatusCode::FORBIDDEN
    );
    // A client with neither CA's certificate is refused in the handshake.
    let stranger = client(&TestCa::new("another CA"), "stranger", &["UDM"]);
    assert!(status(stranger.get::<Value>(&t8).await).is_err());
}
