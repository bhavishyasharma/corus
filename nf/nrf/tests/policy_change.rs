//! A registered NF registers again when its authorization policy changes,
//! so that the NRF authorizes discovery by the new one (TS 33.501
//! §13.3.1.3). A process has one policy, so this is a test binary of its
//! own.

use std::time::Duration;

use corus_nrf::Config;
use corus_sbi::authz::{Policy, set_policy};
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::{NrfClient, Registration, Service, nf_profile};
use serde_json::{Value, json};
use tokio::net::TcpListener;

#[tokio::test]
async fn the_nrf_learns_a_new_policy() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(corus_nrf::serve(listener, Config::default(), std::future::pending()));
    let client = SbiClient::new().unwrap();
    let id = uuid::Uuid::new_v4();
    let service = Service {
        name: "nudm-ueau",
        api_version_in_uri: "v1",
        api_full_version: "1.0.0",
    };
    let profile = nf_profile(
        id,
        "UDM",
        "127.0.0.9:443".parse::<std::net::SocketAddr>().unwrap(),
        &[service],
    );
    let registration = Registration::start(NrfClient::new(client.clone(), &root), profile);
    let stored = || {
        let client = client.clone();
        let url = format!("{root}/nnrf-nfm/v1/nf-instances/{id}");
        async move { client.get::<Value>(&url).await.ok().and_then(|r| r.body) }
    };
    let mut seen = None;
    for _ in 0..100 {
        seen = stored().await;
        if seen.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // The default: the AUSF, and the HSS (TS 23.632).
    assert_eq!(seen.unwrap()["nfServices"][0]["allowedNfTypes"], json!(["AUSF", "HSS"]));

    let mut policy = Policy::default();
    policy
        .services
        .insert("nudm-ueau".into(), vec!["AUSF".into(), "AMF".into()]);
    set_policy(policy);
    let mut updated = false;
    for _ in 0..60 {
        if stored()
            .await
            .is_some_and(|p| p["nfServices"][0]["allowedNfTypes"] == json!(["AUSF", "AMF"]))
        {
            updated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(updated, "the NRF has the new policy");
    registration.stop().await;
}
