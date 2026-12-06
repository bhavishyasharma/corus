//! The NRF authorizes by the client's certificate (TS 33.501 §13.3.1.3):
//! an NF registers, updates and deregisters only the NF instance and type
//! its certificate names (TS 33.310 §6.1.3c.3), and discovers only as one
//! of its NF types; an SCP's requests, which may be other NFs' it
//! forwards, pass.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use corus_nrf::{Config, Nrf};
use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::tls::Tls;
use corus_sbi::tls::test_pki::TestCa;
use http::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use uuid::Uuid;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn profile(id: Uuid, nf_type: &str) -> Value {
    json!({
        "nfInstanceId": id,
        "nfType": nf_type,
        "nfStatus": "REGISTERED",
        "ipv4Addresses": ["127.0.0.1"],
    })
}

fn status<T: std::fmt::Debug>(r: Result<T, ClientError>) -> StatusCode {
    match r {
        Ok(_) => StatusCode::OK,
        Err(ClientError::Problem(e)) => e.status,
        Err(e) => panic!("{e}"),
    }
}

#[tokio::test]
async fn the_nrf_authorizes_by_the_client_certificate() {
    let dir = Scratch(std::env::temp_dir().join(format!("corus-nrf-authz-{}", std::process::id())));
    let ca = TestCa::new("operator CA");
    let nrf_tls = Tls::load(ca.write_for(&dir.0.join("nrf"), &["127.0.0.1"], Some(Uuid::new_v4()), &["NRF"])).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("https://{}/nnrf-nfm/v1/nf-instances", listener.local_addr().unwrap());
    let disc = format!("https://{}/nnrf-disc/v1/nf-instances", listener.local_addr().unwrap());
    let nrf = Arc::new(Nrf::new(
        Config::from_toml(r#"plmn-list = [{ mcc = "001", mnc = "01" }]"#).unwrap(),
    ));
    let router = corus_nrf::nfm::router(nrf.clone())
        .merge(corus_nrf::subscriptions::router(nrf.clone()))
        .merge(corus_nrf::disc::router(nrf));
    tokio::spawn(corus_sbi::server::serve_with(
        listener,
        router,
        Some(nrf_tls),
        std::future::pending(),
    ));

    let nf = |name: &str, id: Option<Uuid>, types: &[&str]| {
        let tls = Tls::load(ca.write_for(&dir.0.join(name), &["127.0.0.1"], id, types)).unwrap();
        SbiClient::with_tls(Duration::from_secs(2), Some(&tls)).unwrap()
    };
    let amf_id = Uuid::new_v4();
    let amf = nf("amf", Some(amf_id), &["AMF"]);
    let smf_id = Uuid::new_v4();

    // An NF registers itself, as its certificate names it.
    let put = |client: &SbiClient, id: Uuid, nf_type: &str| {
        let client = client.clone();
        let url = format!("{base}/{id}");
        let body = profile(id, nf_type);
        async move { client.put::<_, Value>(&url, &body).await }
    };
    assert_eq!(status(put(&amf, amf_id, "AMF").await), StatusCode::OK);
    // Not another NF instance, nor as another type.
    assert_eq!(status(put(&amf, smf_id, "SMF").await), StatusCode::FORBIDDEN);
    assert_eq!(status(put(&amf, amf_id, "SMF").await), StatusCode::FORBIDDEN);
    // Nor with a certificate that names no NF instance.
    let tool = nf("tool", None, &["AMF"]);
    assert_eq!(status(put(&tool, amf_id, "AMF").await), StatusCode::FORBIDDEN);
    // It deregisters only itself.
    let smf = nf("smf", Some(smf_id), &["SMF"]);
    assert_eq!(status(put(&smf, smf_id, "SMF").await), StatusCode::OK);
    assert_eq!(
        status(amf.delete::<Value>(&format!("{base}/{smf_id}")).await),
        StatusCode::FORBIDDEN
    );
    let heartbeat = json!([{ "op": "replace", "path": "/nfStatus", "value": "REGISTERED" }]);
    assert_eq!(
        status(amf.patch::<_, Value>(&format!("{base}/{smf_id}"), &heartbeat).await),
        StatusCode::FORBIDDEN
    );

    // It discovers as one of its types only.
    let search = |requester: &str| format!("{disc}?target-nf-type=SMF&requester-nf-type={requester}");
    assert_eq!(status(amf.get::<Value>(&search("AMF")).await), StatusCode::OK);
    assert_eq!(status(amf.get::<Value>(&search("PCF")).await), StatusCode::FORBIDDEN);

    // An SCP's requests may be other NFs': they pass.
    let scp = nf("scp", Some(Uuid::new_v4()), &["SCP"]);
    assert_eq!(status(scp.get::<Value>(&search("PCF")).await), StatusCode::OK);
    let pcf_id = Uuid::new_v4();
    assert_eq!(status(put(&scp, pcf_id, "PCF").await), StatusCode::OK);

    // It subscribes as its certificate names it (TS 29.510 §5.2.2.5.2: else
    // 400 INVALID_CLIENT), and only it may change or remove its
    // subscription.
    let subscriptions = base.replace("/nf-instances", "/subscriptions");
    let subscribe = |client: &SbiClient, req_type: &str| {
        let client = client.clone();
        let url = subscriptions.clone();
        let body = json!({ "nfStatusNotificationUri": "https://127.0.0.1:1/notify", "reqNfType": req_type });
        async move { client.post::<_, Value>(&url, &body).await }
    };
    match subscribe(&amf, "SMF").await {
        Err(ClientError::Problem(p)) => {
            assert_eq!((p.status, p.cause()), (StatusCode::BAD_REQUEST, Some("INVALID_CLIENT")));
        }
        other => panic!("{other:?}"),
    }
    let created = subscribe(&amf, "AMF").await.unwrap().body.unwrap();
    let subscription = format!("{subscriptions}/{}", created["subscriptionId"].as_str().unwrap());
    assert_eq!(status(smf.delete::<Value>(&subscription).await), StatusCode::FORBIDDEN);
    assert_eq!(status(amf.delete::<Value>(&subscription).await), StatusCode::OK);

    // The SMF deregisters itself.
    assert_eq!(
        status(smf.delete::<Value>(&format!("{base}/{smf_id}")).await),
        StatusCode::OK
    );
}
