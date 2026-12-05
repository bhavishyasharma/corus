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
        .route("/nudm-callback/v1/x", get(ok));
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
    // A path of no service, such as a callback, is not restricted.
    assert_eq!(
        status(nf("amf2", &["AMF"]).get(&format!("{base}/nudm-callback/v1/x")).await),
        StatusCode::OK
    );
    let _ = std::fs::remove_dir_all(&dir);
}
