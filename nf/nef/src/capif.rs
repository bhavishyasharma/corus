//! The NEF as a CAPIF API provider (TS 23.222, TS 29.222; TS 33.122): with
//! a `[capif]` table, it registers with the CAPIF core function as an API
//! exposing function (AEF) and API publishing function (APF), publishes its
//! T8 APIs, and lets an AF use them only with an access token the CCF
//! issued: signed by the CCF (ES256, checked with its public key), not
//! expired, from the CCF, and with this AEF and the API in its scope
//! (`3gpp#{aefId}:{apiName}`). Without a token, or with a bad one, the
//! answer is 401; with a token for other APIs, 403.
//!
//! Without `[capif]`, the T8 APIs are open (for labs and tests).

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use corus_sbi::SbiError;
use corus_sbi::server::ClientIdentity;
use corus_sbi::token::{TokenSigner, TokenVerifier};
use http::{StatusCode, header};
use serde_json::{Value, json};

use crate::Nef;
use crate::config::CapifConfig;

/// The NEF's T8 APIs: their names, the path they are served under, and
/// their resources.
const APIS: &[(&str, &str, &str)] = &[
    (
        "3gpp-monitoring-event",
        crate::monitoring::BASE_PATH,
        "Monitoring events of UEs: location, reachability, loss of connectivity.",
    ),
    (
        "3gpp-as-session-with-qos",
        crate::as_session::BASE_PATH,
        "QoS for an AF's flows with a UE.",
    ),
];

/// The NEF's standing with the CCF.
#[derive(Debug)]
pub struct Provider {
    config: CapifConfig,
    verifier: TokenVerifier,
    /// This NEF's AEF ID, once registered and published.
    aef_id: OnceLock<String>,
}

impl Provider {
    pub fn new(config: CapifConfig) -> anyhow::Result<Self> {
        let verifier =
            TokenVerifier::from_hex(&config.public_key).map_err(|e| anyhow::anyhow!("[capif] public-key: {e}"))?;
        Ok(Provider {
            config,
            verifier,
            aef_id: OnceLock::new(),
        })
    }

    /// This NEF's AEF ID, once registered.
    pub fn aef_id(&self) -> Option<&str> {
        self.aef_id.get().map(String::as_str)
    }
}

/// Register with the CCF and publish the T8 APIs, trying until it works
/// (the CCF may start later).
pub(crate) async fn join(nef: Arc<Nef>) {
    let Some(provider) = &nef.capif else { return };
    let mut wait = Duration::from_millis(200);
    loop {
        match register_and_publish(&nef, provider).await {
            Ok(aef) => {
                tracing::info!(%aef, "registered with CAPIF; T8 APIs published");
                let _ = provider.aef_id.set(aef);
                return;
            }
            Err(e) => tracing::warn!(error = %e, "registering with CAPIF failed; trying again"),
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(Duration::from_secs(10));
    }
}

async fn register_and_publish(nef: &Nef, provider: &Provider) -> anyhow::Result<String> {
    let ccf = provider.config.api_root.trim_end_matches('/');
    // The functions' public keys: the NEF signs nothing with them yet.
    let (key, _) = TokenSigner::generate();
    let function = |role: &str| json!({ "apiProvFuncRole": role, "regInfo": { "apiProvPubKey": key.public_key() } });
    let registration = json!({
        "regSec": provider.config.registration_secret,
        "apiProvName": "corus-nef",
        "apiProvFuncs": [function("AEF"), function("APF")],
    });
    let registered: Value = nef
        .af_client
        .post(format!("{ccf}/api-provider-management/v1/registrations"))
        .json(&registration)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let id = |role: &str| {
        registered["apiProvFuncs"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|f| f["apiProvFuncRole"] == role)
            .and_then(|f| f["apiProvFuncId"].as_str())
            .map(str::to_string)
            .ok_or_else(|| anyhow::anyhow!("no {role} ID from the CCF"))
    };
    let (aef, apf) = (id("AEF")?, id("APF")?);

    // Where the AFs reach the APIs.
    let addr: std::net::SocketAddr = nef
        .api_root
        .split_once("://")
        .map(|(_, authority)| authority)
        .and_then(|a| a.parse().ok())
        .ok_or_else(|| anyhow::anyhow!("the NEF's address {} is not ip:port", nef.api_root))?;
    let mut interface = json!({ "port": addr.port(), "securityMethods": ["OAUTH"] });
    interface[if addr.is_ipv4() { "ipv4Addr" } else { "ipv6Addr" }] = json!(addr.ip().to_string());
    // The APIs are at the root: `{apiRoot}/{apiName}/v1`, no `apiPrefix`.
    for (name, _, description) in APIS {
        let api = json!({
            "apiName": name,
            "description": description,
            "aefProfiles": [{
                "aefId": aef,
                "versions": [{
                    "apiVersion": "v1",
                    "resources": [{
                        "resourceName": "subscriptions",
                        "commType": "SUBSCRIBE_NOTIFY",
                        "uri": "/{scsAsId}/subscriptions",
                    }],
                }],
                "protocol": "HTTP_1_1",
                "dataFormat": "JSON",
                "securityMethods": ["OAUTH"],
                "grantTypes": ["CLIENT_CREDENTIALS"],
                "interfaceDescriptions": [interface],
            }],
        });
        nef.af_client
            .post(format!("{ccf}/published-apis/v1/{apf}/service-apis"))
            .json(&api)
            .send()
            .await?
            .error_for_status()?;
    }
    Ok(aef)
}

/// A 401 or 403 with the OAuth error (RFC 6750 §3).
fn refuse(status: StatusCode, error: &str, detail: &str) -> Response {
    let challenge = format!("Bearer error=\"{error}\", error_description=\"{detail}\"");
    let body = json!({ "status": status.as_u16(), "title": status.canonical_reason(), "detail": detail });
    (
        status,
        [
            (header::WWW_AUTHENTICATE, challenge),
            (header::CONTENT_TYPE, "application/problem+json".into()),
        ],
        body.to_string(),
    )
        .into_response()
}

/// The NEF's callbacks, which NFs notify (the UDM, the AMF, the PCF).
const CALLBACKS: &str = "/nnef-callback/";

/// Middleware: who may use what, over TLS (in cleartext, NDS/IP or
/// physical security authenticates, TS 33.501 §13.1):
///
/// - The callbacks: only an NF, whose certificate names its NF types
///   (TS 33.310 §6.1.3c.3), so that an AF cannot forge an NF's
///   notification.
/// - A T8 request: with CAPIF, an access token for its API (TLS with
///   OAuth token, TS 33.122 §6.5.2.3); without, a client certificate from
///   the trust anchors or the AFs' (TS 33.501 §12.2).
pub(crate) async fn authorize(
    State(nef): State<Arc<Nef>>,
    client: ClientIdentity,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    if path.starts_with(CALLBACKS) {
        return match &client {
            ClientIdentity::Certificate(identity) if !identity.nf_types.is_empty() => next.run(request).await,
            ClientIdentity::Cleartext => next.run(request).await,
            _ => SbiError::without_cause(StatusCode::FORBIDDEN, "only an NF notifies the NEF").into_response(),
        };
    }
    let Some(provider) = &nef.capif else {
        if matches!(client, ClientIdentity::Anonymous) {
            return SbiError::without_cause(StatusCode::FORBIDDEN, "without CAPIF, an AF needs a client certificate")
                .into_response();
        }
        return next.run(request).await;
    };
    let Some((api, _, _)) = APIS.iter().find(|(_, base, _)| path.starts_with(&format!("{base}/"))) else {
        return next.run(request).await;
    };
    let Some(aef) = provider.aef_id() else {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "the NEF is not registered with CAPIF yet",
        );
    };
    let token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let Some(token) = token else {
        return refuse(
            StatusCode::UNAUTHORIZED,
            "invalid_request",
            "a CAPIF access token is needed",
        );
    };
    let claims = match provider.verifier.verify(token.trim(), chrono::Utc::now().timestamp()) {
        Ok(claims) => claims,
        Err(e) => return refuse(StatusCode::UNAUTHORIZED, "invalid_token", &e.to_string()),
    };
    if claims["iss"].as_str() != Some(provider.config.issuer.as_str()) {
        return refuse(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "the token is not from the CAPIF core function",
        );
    }
    let allowed = claims["scope"]
        .as_str()
        .and_then(|s| s.strip_prefix("3gpp#"))
        .is_some_and(|s| {
            s.split(';').any(|part| {
                part.split_once(':')
                    .is_some_and(|(a, apis)| a == aef && apis.split(',').any(|n| n == *api))
            })
        });
    if !allowed {
        return refuse(
            StatusCode::FORBIDDEN,
            "insufficient_scope",
            &format!("the token's scope does not include {aef}:{api}"),
        );
    }
    tracing::debug!(invoker = claims["sub"].as_str().unwrap_or_default(), %api, "CAPIF access token accepted");
    next.run(request).await
}
