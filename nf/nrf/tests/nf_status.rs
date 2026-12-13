//! An NF's discovery results follow the NFs (corus_sbi::nfstatus): it
//! subscribes to the status of the types it discovers, and the NRF's
//! notifications drop what it kept.

use std::time::Duration;

use corus_sbi::client::SbiClient;
use corus_sbi::nrf::{NrfClient, Registration, Service, nf_profile};
use serde_json::{Value, json};
use tokio::net::TcpListener;

const SMF: &str = "0b9b1f3c-6f6e-4b3a-9c51-2a7d5c3e8f10";

#[tokio::test]
async fn discovery_follows_the_nfs() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nrf = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(corus_nrf::serve(
        l,
        corus_nrf::Config::default(),
        std::future::pending(),
    ));

    // An AMF, serving (the callback with it) and registered.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(corus_sbi::server::serve(l, axum::Router::new(), std::future::pending()));
    let client = SbiClient::new().unwrap();
    let amf = nf_profile(
        uuid::Uuid::new_v4(),
        "AMF",
        addr,
        &[Service {
            name: "namf-comm",
            api_version_in_uri: "v1",
            api_full_version: "1.0.0",
        }],
    );
    let registration = Registration::start(NrfClient::new(client.clone(), &nrf), amf);

    // An SMF, which the AMF discovers and keeps (an hour's validity).
    let smf = format!("{nrf}/nnrf-nfm/v1/nf-instances/{SMF}");
    client
        .put::<_, Value>(
            &smf,
            &json!({
                "nfInstanceId": SMF,
                "nfType": "SMF",
                "nfStatus": "REGISTERED",
                "ipv4Addresses": ["127.0.0.1"],
            }),
        )
        .await
        .unwrap();
    let nrf_client = NrfClient::new(client.clone(), &nrf);
    let found = nrf_client.discover("SMF", "AMF", &[]).await.unwrap();
    assert_eq!(found.nf_instances.len(), 1);
    for _ in 0..100 {
        if corus_sbi::nfstatus::watching() == ["SMF"] {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(corus_sbi::nfstatus::watching(), ["SMF"]);

    // The SMF leaves: the AMF is told, and discovers it gone at once.
    client.delete::<Value>(&smf).await.unwrap();
    let mut gone = false;
    for _ in 0..100 {
        if nrf_client
            .discover("SMF", "AMF", &[])
            .await
            .unwrap()
            .nf_instances
            .is_empty()
        {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(gone, "the AMF still has the deregistered SMF");

    // Deregistering, it removes its subscriptions.
    registration.stop().await;
    assert!(corus_sbi::nfstatus::watching().is_empty());
}
