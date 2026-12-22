//! corus-sbi's NRF client against a running NRF.

use std::num::NonZeroU64;
use std::time::Duration;

use corus_nrf::Config;
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::{NrfClient, Registration, Service, nf_profile};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use uuid::Uuid;

async fn start_nrf() -> (String, oneshot::Sender<()>) {
    let mut config = Config::default();
    config.nf_management.default_heartbeat_timer = NonZeroU64::new(1).unwrap();
    config.nf_management.heartbeat_grace = 0;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}", listener.local_addr().unwrap());
    let (stop, stopped) = oneshot::channel();
    tokio::spawn(corus_nrf::serve(listener, config, async {
        let _ = stopped.await;
    }));
    (root, stop)
}

const UEAU: Service = Service {
    name: "nudm-ueau",
    api_version_in_uri: "v1",
    api_full_version: "1.4.0",
};

async fn status(client: &SbiClient, root: &str, id: Uuid) -> Option<String> {
    let url = format!("{root}/nnrf-nfm/v1/nf-instances/{id}");
    let profile = client.get::<Value>(&url).await.ok()?.body?;
    Some(profile["nfStatus"].as_str()?.to_string())
}

#[tokio::test]
async fn registration_lifecycle_and_discovery() {
    let (root, _stop) = start_nrf().await;
    let client = SbiClient::new().unwrap();
    let nrf = NrfClient::new(client.clone(), &root);
    let id = Uuid::new_v4();
    let profile = nf_profile(
        id,
        "UDM",
        "127.0.0.9:7779".parse::<std::net::SocketAddr>().unwrap(),
        &[UEAU],
    );

    let registration = Registration::start(nrf.clone(), profile);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(status(&client, &root, id).await.as_deref(), Some("REGISTERED"));
    // It announces when the process started (TS 23.527 §6.2.3).
    let url = format!("{root}/nnrf-nfm/v1/nf-instances/{id}");
    let stored = client.get::<Value>(&url).await.unwrap().body.unwrap();
    let recovery: chrono::DateTime<chrono::Utc> = stored["recoveryTime"].as_str().unwrap().parse().unwrap();
    assert_eq!(recovery, corus_sbi::nrf::recovery_time());

    // Heartbeats keep it registered well past its 1 s timer.
    tokio::time::sleep(Duration::from_millis(3500)).await;
    assert_eq!(status(&client, &root, id).await.as_deref(), Some("REGISTERED"));

    // If the NRF loses the profile, the next heartbeat re-registers it.
    nrf.deregister(id).await.unwrap();
    assert_eq!(status(&client, &root, id).await, None);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(status(&client, &root, id).await.as_deref(), Some("REGISTERED"));

    let api_root = nrf.discover_api_root("UDM", "AUSF", "nudm-ueau").await.unwrap();
    assert_eq!(api_root.as_deref(), Some("http://127.0.0.9:7779"));
    assert_eq!(nrf.discover_api_root("UDM", "AUSF", "nudm-sdm").await.unwrap(), None);

    registration.stop().await;
    assert_eq!(status(&client, &root, id).await, None);
}

#[tokio::test]
async fn registers_once_the_nrf_comes_up() {
    // Reserve a port, then start the NRF on it only after registration began.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let root = format!("http://{addr}");
    let client = SbiClient::new().unwrap();
    let id = Uuid::new_v4();
    let registration = Registration::start(
        NrfClient::new(client.clone(), &root),
        nf_profile(
            id,
            "UDM",
            "127.0.0.9:7779".parse::<std::net::SocketAddr>().unwrap(),
            &[UEAU],
        ),
    );
    tokio::time::sleep(Duration::from_millis(500)).await;

    let (stop, stopped) = oneshot::channel::<()>();
    let listener = TcpListener::bind(addr).await.unwrap();
    tokio::spawn(corus_nrf::serve(listener, Config::default(), async {
        let _ = stopped.await;
    }));
    // The client retries every 2 s.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(status(&client, &root, id).await.as_deref(), Some("REGISTERED"));
    registration.stop().await;
    drop(stop);
}
