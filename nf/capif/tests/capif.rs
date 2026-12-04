//! CAPIF end to end: the NEF registers with the CAPIF core function and
//! publishes its T8 APIs; an AF onboards, discovers them, sets up its
//! security context and gets an access token, which opens the API it names
//! and no other.

use std::time::Duration;

use corus_sbi::token::TokenSigner;
use http::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const ONBOARDING: &str = "af-onboarding-ticket";
const PROVIDER: &str = "nef-registration-secret";

fn stopper(stops: &mut Vec<oneshot::Sender<()>>) -> impl Future<Output = ()> + Send + 'static {
    let (tx, rx) = oneshot::channel();
    stops.push(tx);
    async move {
        let _ = rx.await;
    }
}

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}", l.local_addr().unwrap());
    (l, root)
}

#[tokio::test]
async fn an_af_through_capif() {
    let mut stops = Vec::new();
    let (signer, private) = TokenSigner::generate();
    let (l, ccf) = listener().await;
    let config = corus_capif::Config {
        signing_key: private,
        onboarding_credentials: vec![ONBOARDING.into()],
        provider_secrets: vec![PROVIDER.into()],
        ..Default::default()
    };
    let (started, state) = oneshot::channel();
    tokio::spawn(corus_capif::serve_with(l, config, stopper(&mut stops), move |c| {
        let _ = started.send(c);
    }));
    let ccf_state = state.await.unwrap();

    let (l, nef) = listener().await;
    let config = corus_nef::Config {
        capif: Some(
            toml::from_str(&format!(
                "api-root = \"{ccf}\"\nregistration-secret = \"{PROVIDER}\"\npublic-key = \"{}\"",
                signer.public_key()
            ))
            .unwrap(),
        ),
        ..Default::default()
    };
    let (started, state) = oneshot::channel();
    tokio::spawn(corus_nef::serve_with(l, config, stopper(&mut stops), move |n| {
        let _ = started.send(n);
    }));
    let nef_state = state.await.unwrap();
    for _ in 0..200 {
        if nef_state.capif.as_ref().unwrap().aef_id().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let aef = nef_state.capif.as_ref().unwrap().aef_id().unwrap().to_string();
    assert_eq!(ccf_state.api_count(), 2);

    corus_sbi::tls::crypto_provider();
    let http = reqwest::Client::new();
    let monitoring = format!("{nef}/3gpp-monitoring-event/v1/af1/subscriptions");
    let qos = format!("{nef}/3gpp-as-session-with-qos/v1/af1/subscriptions");
    let get = |url: &str, token: Option<&str>| {
        let mut r = http.get(url);
        if let Some(t) = token {
            r = r.bearer_auth(t);
        }
        async move { r.send().await.unwrap() }
    };

    // No token: 401, with a challenge.
    let r = get(&monitoring, None).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert!(r.headers()["www-authenticate"].to_str().unwrap().starts_with("Bearer"));

    // Onboarding needs the operator's credential.
    let enrolment = json!({
        "onboardingInformation": { "apiInvokerPublicKey": "af-public-key" },
        "notificationDestination": "http://127.0.0.1:9/capif",
        "apiInvokerInformation": "test AF",
    });
    let onboard = |credential: &str| {
        http.post(format!("{ccf}/api-invoker-management/v1/onboardedInvokers"))
            .bearer_auth(credential)
            .json(&enrolment)
            .send()
    };
    assert_eq!(onboard("guess").await.unwrap().status(), StatusCode::UNAUTHORIZED);
    let r = onboard(ONBOARDING).await.unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    let offboard_at = r.headers()["location"].to_str().unwrap().to_string();
    let onboarded: Value = r.json().await.unwrap();
    let invoker = onboarded["apiInvokerId"].as_str().unwrap().to_string();
    let secret = onboarded["onboardingInformation"]["onboardingSecret"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        onboarded["apiList"]["serviceAPIDescriptions"].as_array().unwrap().len(),
        2
    );

    // Discovery: the NEF's APIs, at the NEF, through its AEF.
    let discovered: Value = http
        .get(format!(
            "{ccf}/service-apis/v1/allServiceAPIs?api-invoker-id={invoker}&api-name=3gpp-monitoring-event"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let api = &discovered["serviceAPIDescriptions"][0];
    assert_eq!(api["apiName"], "3gpp-monitoring-event");
    let profile = &api["aefProfiles"][0];
    assert_eq!(profile["aefId"], aef.as_str());
    let interface = &profile["interfaceDescriptions"][0];
    assert_eq!(
        format!(
            "http://{}:{}",
            interface["ipv4Addr"].as_str().unwrap(),
            interface["port"]
        ),
        nef
    );

    let token = |secret: String, scope: String| {
        let url = format!("{ccf}/capif-security/v1/securities/{invoker}/token");
        let form = format!(
            "grant_type=client_credentials&client_id={invoker}&client_secret={secret}&scope={}",
            scope.replace('#', "%23").replace(':', "%3A")
        );
        http.post(url)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(form)
            .send()
    };
    let scope = format!("3gpp#{aef}:3gpp-monitoring-event");

    // No security context yet.
    let r = token(secret.clone(), scope.clone()).await.unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(r.json::<Value>().await.unwrap()["error"], "unauthorized_client");
    let security = json!({
        "securityInfo": [{ "aefId": aef, "prefSecurityMethods": ["OAUTH"] }],
        "notificationDestination": "http://127.0.0.1:9/capif",
    });
    let r = http
        .put(format!("{ccf}/capif-security/v1/trustedInvokers/{invoker}"))
        .json(&security)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    assert_eq!(
        r.json::<Value>().await.unwrap()["securityInfo"][0]["selSecurityMethod"],
        "OAUTH"
    );

    // A wrong secret, an unknown exposing function.
    let r = token("00".into(), scope.clone()).await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(r.json::<Value>().await.unwrap()["error"], "invalid_client");
    let r = token(secret.clone(), "3gpp#AEFother:3gpp-monitoring-event".into())
        .await
        .unwrap();
    assert_eq!(r.json::<Value>().await.unwrap()["error"], "invalid_scope");

    // The token: it opens the monitoring API, not the QoS one.
    let r = token(secret.clone(), scope.clone()).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let granted: Value = r.json().await.unwrap();
    assert_eq!(granted["token_type"], "Bearer");
    let access = granted["access_token"].as_str().unwrap().to_string();
    let r = get(&monitoring, Some(&access)).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.json::<Value>().await.unwrap(), json!([]));
    assert_eq!(get(&qos, Some(&access)).await.status(), StatusCode::FORBIDDEN);

    // Tokens the NEF does not take: another key's, a changed one.
    let (other, _) = TokenSigner::generate();
    let forged = other.sign(&json!({ "iss": "corus-capif", "scope": scope, "exp": i64::MAX }));
    assert_eq!(get(&monitoring, Some(&forged)).await.status(), StatusCode::UNAUTHORIZED);
    let mut tampered = access.clone();
    tampered.pop();
    assert_eq!(
        get(&monitoring, Some(&tampered)).await.status(),
        StatusCode::UNAUTHORIZED
    );

    // Offboarded: no more tokens.
    assert_eq!(
        http.delete(&offboard_at).send().await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(ccf_state.invoker_count(), 0);
    let r = token(secret, scope).await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
}
