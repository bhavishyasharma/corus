//! Static authorization (TS 33.501 §13.3.0): over TLS, a producer serves
//! each service only to the NF types TS 23.502 names as its consumers, and
//! to SCPs. A process has one SBI identity, so this is a test binary of its
//! own.

use std::time::Duration;

use axum::Router;
use axum::routing::get;
use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::tls::Tls;
use corus_sbi::tls::test_pki::TestCa;
use http::StatusCode;
use tokio::net::TcpListener;

fn status(r: Result<corus_sbi::client::SbiResponse<String>, ClientError>) -> StatusCode {
    match r {
        Ok(_) => StatusCode::OK,
        Err(ClientError::Problem(e)) => e.status,
        Err(e) => panic!("{e}"),
    }
}

#[tokio::test]
async fn a_service_serves_its_consumers() {
    let dir = std::env::temp_dir().join(format!("corus-sbi-authz-{}", std::process::id()));
    let ca = TestCa::new("operator CA");
    let udm = ca.write_for(&dir.join("udm"), &["127.0.0.1"], Some(uuid::Uuid::new_v4()), &["UDM"]);
    corus_sbi::tls::install(Tls::load(udm).unwrap()).unwrap();
    let ok = || async { axum::Json("ok".to_string()) };
    let router = Router::new()
        .route("/nudm-ueau/v1/x", get(ok))
        .route("/nudm-callback/v1/x", get(ok))
        .route("/naanf-akma/v1/x", get(ok));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("https://{}", listener.local_addr().unwrap());
    tokio::spawn(corus_sbi::server::serve(listener, router, std::future::pending()));

    let nf = |name: &str, types: &[&str]| {
        let tls = Tls::load(ca.write_for(&dir.join(name), &["127.0.0.2"], Some(uuid::Uuid::new_v4()), types)).unwrap();
        SbiClient::with_tls(Duration::from_secs(2), Some(&tls)).unwrap()
    };
    let ueau = format!("{base}/nudm-ueau/v1/x");
    // Nudm_UEAuthentication is the AUSF's (TS 23.502 table 5.2.3.1-1).
    assert_eq!(status(nf("ausf", &["AUSF"]).get(&ueau).await), StatusCode::OK);
    assert_eq!(status(nf("amf", &["AMF"]).get(&ueau).await), StatusCode::FORBIDDEN);
    assert_eq!(status(nf("none", &[]).get(&ueau).await), StatusCode::FORBIDDEN);
    // An SCP may be forwarding an AUSF's request.
    assert_eq!(status(nf("scp", &["SCP"]).get(&ueau).await), StatusCode::OK);
    // The AAnF's AKMA service is the AUSF's and AFs' (TS 33.535 Table
    // 7.1.1-1), the MMTel AS's among them.
    let akma = format!("{base}/naanf-akma/v1/x");
    assert_eq!(status(nf("ausf2", &["AUSF"]).get(&akma).await), StatusCode::OK);
    assert_eq!(status(nf("mmtel-as", &["IMS_AS"]).get(&akma).await), StatusCode::OK);
    assert_eq!(status(nf("amf3", &["AMF"]).get(&akma).await), StatusCode::FORBIDDEN);
    // A path of no service, such as a callback, is not restricted.
    assert_eq!(
        status(nf("amf2", &["AMF"]).get(&format!("{base}/nudm-callback/v1/x")).await),
        StatusCode::OK
    );

    // The operator's policy (TS 28.541 managedNFProfile): a service's own
    // allowedNfTypes first, then the NF's, then TS 23.502's.
    use corus_sbi::authz::{Policy, set_policy};
    let mut policy = Policy::default();
    policy.services.insert("nudm-ueau".into(), vec!["AMF".into()]);
    assert!(set_policy(policy.clone()));
    assert!(!set_policy(policy), "unchanged");
    assert_eq!(status(nf("amf3", &["AMF"]).get(&ueau).await), StatusCode::OK);
    assert_eq!(status(nf("ausf2", &["AUSF"]).get(&ueau).await), StatusCode::FORBIDDEN);
    set_policy(Policy {
        nf: Some(vec!["SMF".into()]),
        ..Default::default()
    });
    assert_eq!(status(nf("smf", &["SMF"]).get(&ueau).await), StatusCode::OK);
    assert_eq!(status(nf("ausf3", &["AUSF"]).get(&ueau).await), StatusCode::FORBIDDEN);
    // A profile follows it: the NF's allowedNfTypes, and no service's.
    let service = corus_sbi::nrf::Service {
        name: "nudm-ueau",
        api_version_in_uri: "v1",
        api_full_version: "1.0.0",
    };
    let at: std::net::SocketAddr = "127.0.0.1:443".parse().unwrap();
    let profile =
        serde_json::to_value(corus_sbi::nrf::nf_profile(uuid::Uuid::new_v4(), "UDM", at, &[service])).unwrap();
    assert_eq!(profile["allowedNfTypes"], serde_json::json!(["SMF"]));
    assert!(profile["nfServices"][0].get("allowedNfTypes").is_none());
    // Back to the default.
    set_policy(Policy::default());
    assert_eq!(status(nf("ausf4", &["AUSF"]).get(&ueau).await), StatusCode::OK);
    let profile =
        serde_json::to_value(corus_sbi::nrf::nf_profile(uuid::Uuid::new_v4(), "UDM", at, &[service])).unwrap();
    assert!(profile.get("allowedNfTypes").is_none());
    assert_eq!(
        profile["nfServices"][0]["allowedNfTypes"],
        serde_json::json!(["AUSF", "HSS"])
    );
    let _ = std::fs::remove_dir_all(&dir);
}
