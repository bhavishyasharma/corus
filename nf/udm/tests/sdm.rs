//! Subscriber data management against a running UDM and UDR.

use corus_sbi::client::{ClientError, SbiClient};
use corus_udm::Config;
use corus_udr::SubscriberStore;
use corus_udr::provision::{Profile, set_profile};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const SUPI: &str = "imsi-001010000000001";

async fn start() -> (String, SbiClient, Vec<oneshot::Sender<()>>) {
    let store = SubscriberStore::memory();
    let profile = Profile {
        slices: vec!["1".into(), "1:000001".into()],
        dnns: vec!["internet".into(), "ims".into()],
        session_ambr: "200 Mbps".into(),
        ..Default::default()
    };
    set_profile(&store, SUPI, &profile).await.unwrap();
    let udr_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let udr_root = format!("http://{}", udr_listener.local_addr().unwrap());
    let (udr_stop, udr_stopped) = oneshot::channel();
    tokio::spawn(corus_udr::serve(udr_listener, store, async {
        let _ = udr_stopped.await;
    }));
    let mut config = Config::default();
    config.udr.api_root = Some(udr_root);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sdm = format!("http://{}/nudm-sdm/v2", listener.local_addr().unwrap());
    let (stop, stopped) = oneshot::channel();
    tokio::spawn(corus_udm::serve(listener, config, async {
        let _ = stopped.await;
    }));
    (sdm, SbiClient::new().unwrap(), vec![udr_stop, stop])
}

fn enc(v: Value) -> String {
    v.to_string()
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[tokio::test]
async fn subscription_data() {
    let (sdm, client, _stops) = start().await;
    let get = |path: String| {
        let client = client.clone();
        async move { client.get::<Value>(&path).await }
    };

    let am = get(format!("{sdm}/{SUPI}/am-data")).await.unwrap().body.unwrap();
    assert_eq!(
        am["nssai"]["defaultSingleNssais"],
        json!([{ "sst": 1 }, { "sst": 1, "sd": "000001" }])
    );
    assert_eq!(am["subscribedUeAmbr"]["uplink"], "1 Gbps");

    let selection = get(format!("{sdm}/{SUPI}/smf-select-data"))
        .await
        .unwrap()
        .body
        .unwrap();
    assert_eq!(
        selection["subscribedSnssaiInfos"]["01"]["dnnInfos"][0]["dnn"],
        "internet"
    );

    // All session management data, then one slice and one DNN.
    let all = get(format!("{sdm}/{SUPI}/sm-data")).await.unwrap().body.unwrap();
    assert_eq!(all.as_array().unwrap().len(), 2);
    let url = format!(
        "{sdm}/{SUPI}/sm-data?single-nssai={}&dnn=IMS",
        enc(json!({ "sst": 1, "sd": "000001" }))
    );
    let one = get(url).await.unwrap().body.unwrap();
    assert_eq!(one.as_array().unwrap().len(), 1);
    assert_eq!(one[0]["singleNssai"], json!({ "sst": 1, "sd": "000001" }));
    let configs = one[0]["dnnConfigurations"].as_object().unwrap();
    assert_eq!(configs.keys().collect::<Vec<_>>(), vec!["ims"]);
    assert_eq!(configs["ims"]["sessionAmbr"]["downlink"], "200 Mbps");

    // Nothing for an unsubscribed DNN, nor for an unknown UE.
    for url in [
        format!("{sdm}/{SUPI}/sm-data?dnn=enterprise"),
        format!("{sdm}/imsi-001019999999999/am-data"),
    ] {
        match get(url).await.unwrap_err() {
            ClientError::Problem(p) => {
                assert_eq!(p.status, http::StatusCode::NOT_FOUND);
                assert_eq!(p.cause(), Some("DATA_NOT_FOUND"));
            }
            other => panic!("{other}"),
        }
    }
}
