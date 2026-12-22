//! The AAnF on its own: anchor keys replaced on re-authentication, and the
//! operator's policy on AFs.

use corus_sbi::client::{ClientError, SbiClient};
use http::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const SUPI: &str = "imsi-001010000000001";

async fn start(afs: &[&str]) -> (String, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}/naanf-akma/v1", listener.local_addr().unwrap());
    let mut config = corus_aanf::Config::default();
    config.policy.afs = afs.iter().map(|a| a.to_string()).collect();
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(corus_aanf::serve(listener, config, async {
        let _ = stopped.await;
    }));
    (root, stop)
}

fn af_id(fqdn: &str) -> String {
    format!("{fqdn}\u{1}\u{0}\u{0}\u{0}\u{2}")
}

async fn register(client: &SbiClient, root: &str, a_kid: &str, kakma: u8) {
    let info = json!({ "supi": SUPI, "aKId": a_kid, "kAkma": hex::encode([kakma; 32]) });
    let r = client
        .post::<_, Value>(&format!("{root}/register-anchorkey"), &info)
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body.unwrap()["aKId"], a_kid);
}

async fn kaf(client: &SbiClient, root: &str, fqdn: &str, a_kid: &str) -> Result<Value, StatusCode> {
    let request = json!({ "afId": af_id(fqdn), "aKId": a_kid });
    match client
        .post::<_, Value>(&format!("{root}/retrieve-applicationkey"), &request)
        .await
    {
        Ok(r) => Ok(r.body.unwrap()),
        Err(ClientError::Problem(p)) => Err(p.status),
        Err(e) => panic!("{e}"),
    }
}

#[tokio::test]
async fn re_authentication_replaces_the_keys() {
    let (root, _stop) = start(&[]).await;
    let client = SbiClient::new().unwrap();
    register(&client, &root, "0.old@akma.mnc001.mcc001.3gppnetwork.org", 1).await;
    let first = kaf(
        &client,
        &root,
        "af.example.org",
        "0.old@akma.mnc001.mcc001.3gppnetwork.org",
    )
    .await
    .unwrap();
    let expected = corus_crypto::akma::kaf(&[1; 32], af_id("af.example.org").as_bytes());
    assert_eq!(first["kaf"], hex::encode(expected));

    register(&client, &root, "0.new@akma.mnc001.mcc001.3gppnetwork.org", 2).await;
    assert_eq!(
        kaf(
            &client,
            &root,
            "af.example.org",
            "0.old@akma.mnc001.mcc001.3gppnetwork.org"
        )
        .await,
        Err(StatusCode::FORBIDDEN),
        "the old A-KID is gone"
    );
    let second = kaf(
        &client,
        &root,
        "af.example.org",
        "0.new@akma.mnc001.mcc001.3gppnetwork.org",
    )
    .await
    .unwrap();
    assert_ne!(first["kaf"], second["kaf"]);
}

#[tokio::test]
async fn only_listed_afs() {
    let (root, _stop) = start(&["xcap.ims.example.org"]).await;
    let client = SbiClient::new().unwrap();
    let a_kid = "0.x@akma.mnc001.mcc001.3gppnetwork.org";
    register(&client, &root, a_kid, 1).await;
    assert!(kaf(&client, &root, "xcap.ims.example.org", a_kid).await.is_ok());
    assert_eq!(
        kaf(&client, &root, "other.example.org", a_kid).await,
        Err(StatusCode::FORBIDDEN)
    );
    // An afId without a Ua* security protocol identifier.
    let request = json!({ "afId": "xcap.ims.example.org", "aKId": a_kid });
    let err = client
        .post::<_, Value>(&format!("{root}/retrieve-applicationkey"), &request)
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Problem(p) if p.status == StatusCode::BAD_REQUEST));
}
