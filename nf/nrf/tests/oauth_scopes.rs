//! Resource and operation level scopes (TS 33.501 §13.4.1.1; TS 29.510
//! `allowedOperationsPerNfType`), and access tokens for the NRF's own
//! services.
//!
//! As in `oauth.rs`, one certificate stands for the NRF, the AUSF (the
//! consumer) and the UDM (the producer); and one policy is both the UDM's
//! and the NRF's.

use std::time::Duration;

use corus_sbi::authz::{Policy, set_policy};
use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::nrf::{NrfClient, Registration, Service, nf_profile};
use corus_sbi::scopes::OperationRules;
use corus_sbi::tls::Tls;
use corus_sbi::tls::test_pki::TestCa;
use http::{Method, StatusCode, header};
use serde_json::{Value, json};
use tokio::net::TcpListener;

const GENERATE: &str = "nudm-ueau:security-information:generate-auth-data:invoke";
const AUTH_EVENTS: &str = "nudm-ueau:auth-events:create";

fn rules(by_type: &[(&str, &[&str])]) -> OperationRules {
    OperationRules {
        per_nf_type: by_type
            .iter()
            .map(|(t, s)| (t.to_string(), s.iter().map(|s| s.to_string()).collect()))
            .collect(),
        ..Default::default()
    }
}

fn status_of(result: Result<impl Sized, ClientError>) -> StatusCode {
    match result {
        Ok(_) => StatusCode::OK,
        Err(ClientError::Problem(p)) => p.status,
        Err(e) => panic!("{e}"),
    }
}

#[tokio::test]
async fn tokens_carry_the_operations_the_operator_allows() {
    let dir = std::env::temp_dir().join(format!("corus-nrf-oauth-scopes-{}", std::process::id()));
    let ca = TestCa::new("operator CA");
    let id = uuid::Uuid::new_v4();
    let files = ca.write_for(&dir.join("nf"), &["127.0.0.1"], Some(id), &["AUSF", "NRF", "UDM"]);
    corus_sbi::tls::install(Tls::load(files).unwrap()).unwrap();

    // The NRF's services require tokens too, and the UDM's Nudm_UEAU lets
    // the AUSF generate authentication data but not report auth events.
    let mut policy = Policy::default();
    policy
        .oauth2
        .extend(["nudm-ueau".into(), "nnrf-nfm".into(), "nnrf-disc".into()]);
    policy
        .operations
        .insert("nudm-ueau".into(), rules(&[("AUSF", &[GENERATE])]));
    set_policy(policy.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nrf = format!("https://{}", listener.local_addr().unwrap());
    tokio::spawn(corus_nrf::serve(
        listener,
        corus_nrf::Config::default(),
        std::future::pending(),
    ));
    let ok = || async { axum::Json("ok".to_string()) };
    let router = axum::Router::new()
        .route(
            "/nudm-ueau/v1/{supi}/security-information/generate-auth-data",
            axum::routing::post(ok),
        )
        .route("/nudm-ueau/v1/{supi}/auth-events", axum::routing::post(ok));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let udm = format!("https://{addr}");
    tokio::spawn(corus_sbi::server::serve(listener, router, std::future::pending()));

    // Without a token, the NRF challenges; the NF registers anyway, getting
    // a token for Nnrf_NFManagement from the NRF itself.
    let client = SbiClient::new().unwrap();
    let (status, headers, _) = client
        .send_raw(Method::GET, &format!("{nrf}/nnrf-nfm/v1/nf-instances"), None, &[])
        .await
        .unwrap();
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        headers[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .starts_with("Bearer")
    );
    let ueau = Service {
        name: "nudm-ueau",
        api_version_in_uri: "v1",
        api_full_version: "1.0.0",
    };
    let registration = Registration::start(
        NrfClient::new(client.clone(), &nrf),
        nf_profile(id, "UDM", addr, &[ueau]),
    );
    let mut profile = Value::Null;
    for _ in 0..100 {
        if let Ok(r) = client
            .get::<Value>(&format!("{nrf}/nnrf-nfm/v1/nf-instances/{id}"))
            .await
        {
            profile = r.body.unwrap();
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Its profile says what each NF type may do.
    assert_eq!(
        profile["nfServices"][0]["allowedOperationsPerNfType"],
        json!({ "AUSF": [GENERATE] }),
        "{profile}"
    );
    // Discovery takes a token too.
    let found: Value = client
        .get(&format!(
            "{nrf}/nnrf-disc/v1/nf-instances?target-nf-type=UDM&requester-nf-type=AUSF"
        ))
        .await
        .unwrap()
        .body
        .unwrap();
    assert_eq!(found["nfInstances"].as_array().map(Vec::len), Some(1), "{found}");

    // A token for the service has the operations the AUSF is allowed.
    let token = corus_sbi::oauth::token("nudm-ueau", true).await.unwrap();
    let claims: Value = {
        use base64::Engine;
        let part = token.split('.').nth(1).unwrap();
        serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
    };
    assert_eq!(claims["scope"], format!("nudm-ueau {GENERATE}"));
    let supi = "imsi-001010000000001";
    assert_eq!(
        status_of(
            client
                .post::<_, String>(
                    &format!("{udm}/nudm-ueau/v1/{supi}/security-information/generate-auth-data"),
                    &json!({})
                )
                .await
        ),
        StatusCode::OK
    );
    // Another operation of the service is refused: 403 insufficient_scope,
    // naming the scope it needs.
    let bearer = [(header::AUTHORIZATION, format!("Bearer {token}"))];
    let (status, headers, _) = client
        .send_raw(
            Method::POST,
            &format!("{udm}/nudm-ueau/v1/{supi}/auth-events"),
            Some(("application/json", b"{}".to_vec())),
            &bearer,
        )
        .await
        .unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN);
    let challenge = headers[header::WWW_AUTHENTICATE].to_str().unwrap();
    assert!(
        challenge.contains("insufficient_scope") && challenge.contains(AUTH_EVENTS),
        "{challenge}"
    );
    assert_eq!(
        status_of(
            client
                .post::<_, String>(&format!("{udm}/nudm-ueau/v1/{supi}/auth-events"), &json!({}))
                .await
        ),
        StatusCode::FORBIDDEN
    );

    // The NRF grants only allowed scopes, and only the service's.
    let ask = |scope: &str| {
        let client = client.clone();
        let url = format!("{nrf}/oauth2/token");
        let body = format!(
            "grant_type=client_credentials&nfInstanceId={id}&nfType=AUSF&targetNfType=UDM&scope={}",
            corus_sbi::oauth::form_encode(scope)
        );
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
    let ask_nrf = |scope: &str| {
        let client = client.clone();
        let url = format!("{nrf}/oauth2/token");
        let body = format!(
            "grant_type=client_credentials&nfInstanceId={id}&nfType=AUSF&targetNfType=NRF&scope={}",
            corus_sbi::oauth::form_encode(scope)
        );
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
    for refused in [
        AUTH_EVENTS,
        "nudm-ueau:no-such:thing",
        &format!("nudm-ueau {AUTH_EVENTS}"),
    ] {
        let (status, body) = ask(refused).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}: {body}");
        assert_eq!(body["error"], "invalid_scope");
    }
    // Complete profiles are an SCP's: not granted to the AUSF, and without
    // the scope its discovery gets none.
    let (status, body) = ask_nrf(corus_sbi::scopes::READ_COMPLETE_PROFILE).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_scope")),
        "{body}"
    );
    let found: Value = client
        .get(&format!(
            "{nrf}/nnrf-disc/v1/nf-instances?target-nf-type=UDM&requester-nf-type=AUSF&complete-profile=true"
        ))
        .await
        .unwrap()
        .body
        .unwrap();
    assert!(found.get("completeNfInstances").is_none(), "{found}");
    assert!(
        found["nfInstances"][0]["nfServices"][0]
            .get("allowedOperationsPerNfType")
            .is_none()
    );
    let (status, body) = ask(GENERATE).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["scope"], format!("nudm-ueau {GENERATE}"));

    // Once the operator allows it, a new token has it: the client, refused
    // with its old one, gets one and is served.
    policy
        .operations
        .insert("nudm-ueau".into(), rules(&[("AUSF", &[GENERATE, AUTH_EVENTS])]));
    set_policy(policy.clone());
    for _ in 0..200 {
        let r = client
            .get::<Value>(&format!("{nrf}/nnrf-nfm/v1/nf-instances/{id}"))
            .await
            .unwrap();
        if r.body.unwrap()["nfServices"][0]["allowedOperationsPerNfType"]["AUSF"]
            .as_array()
            .map(Vec::len)
            == Some(2)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        status_of(
            client
                .post::<_, String>(&format!("{udm}/nudm-ueau/v1/{supi}/auth-events"), &json!({}))
                .await
        ),
        StatusCode::OK
    );

    // The NRF restricts its own operations the same way: allowed to write
    // its own profile but not to read others', an AUSF is refused reads.
    policy
        .operations
        .insert("nnrf-nfm".into(), rules(&[("AUSF", &["nnrf-nfm:nf-instance:write"])]));
    set_policy(policy);
    assert_eq!(
        status_of(
            client
                .get::<Value>(&format!("{nrf}/nnrf-nfm/v1/nf-instances/{id}"))
                .await
        ),
        StatusCode::FORBIDDEN
    );

    registration.stop().await;
    let _ = std::fs::remove_dir_all(&dir);
}
