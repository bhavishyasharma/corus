//! Token-based authorization (TS 33.501 §13.4.1; TS 29.500 §6.7.3), end to
//! end: a producer whose service requires access tokens, the NRF issuing
//! them, and a consumer that gets one when challenged.
//!
//! A process has one SBI identity, so its certificate stands for the NRF
//! (which signs), the AUSF (the consumer) and the UDM (the producer). The
//! NRF's checks of each NF's own certificate are `authorization.rs`'s.

use std::time::Duration;

use corus_sbi::authz::{Policy, set_policy};
use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::nrf::{NrfClient, Registration, Service, nf_profile};
use corus_sbi::tls::Tls;
use corus_sbi::tls::test_pki::TestCa;
use http::{Method, StatusCode, header};
use serde_json::Value;
use tokio::net::TcpListener;

async fn serve_nrf() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("https://{}", listener.local_addr().unwrap());
    tokio::spawn(corus_nrf::serve(
        listener,
        corus_nrf::Config::default(),
        std::future::pending(),
    ));
    root
}

#[tokio::test]
async fn a_consumer_gets_a_token_when_challenged() {
    let dir = std::env::temp_dir().join(format!("corus-nrf-oauth-{}", std::process::id()));
    let ca = TestCa::new("operator CA");
    let id = uuid::Uuid::new_v4();
    let files = ca.write_for(&dir.join("nf"), &["127.0.0.1"], Some(id), &["AUSF", "NRF", "UDM"]);
    corus_sbi::tls::install(Tls::load(files).unwrap()).unwrap();
    let nrf = serve_nrf().await;

    // The UDM requires tokens for Nudm_UEAuthentication.
    let mut policy = Policy::default();
    policy.oauth2.insert("nudm-ueau".into());
    set_policy(policy);
    let ok = || async { axum::Json("ok".to_string()) };
    let router = axum::Router::new()
        .route("/nudm-ueau/v1/x", axum::routing::get(ok))
        .route("/nudm-sdm/v1/x", axum::routing::get(ok));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let udm = format!("https://{addr}");
    tokio::spawn(corus_sbi::server::serve(listener, router, std::future::pending()));
    let ueau = Service {
        name: "nudm-ueau",
        api_version_in_uri: "v1",
        api_full_version: "1.0.0",
    };
    let profile = nf_profile(id, "UDM", addr, &[ueau]);
    assert_eq!(
        serde_json::to_value(&profile).unwrap()["nfServices"][0]["oauth2Required"],
        true
    );
    let client = SbiClient::new().unwrap();
    let registration = Registration::start(NrfClient::new(client.clone(), &nrf), profile);
    for _ in 0..100 {
        if client
            .get::<Value>(&format!("{nrf}/nnrf-nfm/v1/nf-instances/{id}"))
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Without a token: challenged (401 Bearer, no error).
    let (status, headers, _) = client
        .send_raw(Method::GET, &format!("{udm}/nudm-ueau/v1/x"), None, &[])
        .await
        .unwrap();
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let challenge = headers[header::WWW_AUTHENTICATE].to_str().unwrap();
    assert!(
        challenge.starts_with("Bearer realm=") && !challenge.contains("error="),
        "{challenge}"
    );
    // A forged one: invalid_token.
    let forged = [(header::AUTHORIZATION, "Bearer e30.e30.AAAA".to_string())];
    let (status, headers, _) = client
        .send_raw(Method::GET, &format!("{udm}/nudm-ueau/v1/x"), None, &forged)
        .await
        .unwrap();
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        headers[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .contains("invalid_token")
    );

    // The SBI client gets a token from the NRF when challenged, and is served.
    let r: String = client
        .get(&format!("{udm}/nudm-ueau/v1/x"))
        .await
        .unwrap()
        .body
        .unwrap();
    assert_eq!(r, "ok");
    // So does a request with a body of another media type (the AMF's to
    // the UDSF).
    let (status, _, body) = client
        .send_bytes(Method::GET, &format!("{udm}/nudm-ueau/v1/x"), None, &[])
        .await
        .unwrap();
    assert_eq!((status, body.as_slice()), (StatusCode::OK, &b"\"ok\""[..]));
    // Its token is for that service only: another of the producer's is
    // refused for it (403 insufficient_scope).
    let token = corus_sbi::oauth::token("nudm-ueau", false).await.unwrap();
    let bearer = [(header::AUTHORIZATION, format!("Bearer {token}"))];
    let (status, headers, _) = client
        .send_raw(Method::GET, &format!("{udm}/nudm-sdm/v1/x"), None, &bearer)
        .await
        .unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        headers[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .contains("insufficient_scope")
    );

    // The NRF grants only what a producer offers the consumer's NF type:
    // Nudm_SDM is not the AUSF's (TS 23.502 table 5.2.3.1-1), and the UDM
    // registered no such service.
    let form = |scope: &str, consumer: &str| {
        format!("grant_type=client_credentials&nfInstanceId={consumer}&nfType=AUSF&targetNfType=UDM&scope={scope}")
    };
    let ask = |body: String| {
        let client = client.clone();
        let url = format!("{nrf}/oauth2/token");
        async move {
            let (status, _, body) = client
                .send_raw(
                    Method::POST,
                    &url,
                    Some(("application/x-www-form-urlencoded", body.into_bytes())),
                    &[],
                )
                .await
                .unwrap();
            (status, serde_json::from_slice::<Value>(&body).unwrap())
        }
    };
    let (status, body) = ask(form("nudm-sdm", &id.to_string())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_scope");
    // Nor for another NF instance than the client certificate's.
    let (status, body) = ask(form("nudm-ueau", &uuid::Uuid::new_v4().to_string())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_client");
    // What it grants: a Bearer token for the scope, for an hour.
    let (status, body) = ask(form("nudm-ueau", &id.to_string())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["scope"], "nudm-ueau");
    assert_eq!(body["expires_in"], 3600);

    // Without tokens required, a request without one is authorized
    // statically.
    set_policy(Policy::default());
    match client.get::<String>(&format!("{udm}/nudm-ueau/v1/x")).await {
        Ok(_) => {}
        Err(ClientError::Problem(p)) => panic!("{p:?}"),
        Err(e) => panic!("{e}"),
    }
    registration.stop().await;
    let _ = std::fs::remove_dir_all(&dir);
}
