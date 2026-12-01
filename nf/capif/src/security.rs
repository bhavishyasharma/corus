//! `CAPIF_Security_API` (TS 29.222 §8.5; TS 33.122 §6.5.2.3): an onboarded
//! API invoker sets up its security context with the exposing functions it
//! means to use (the CCF selects OAuth 2.0, the only method corus offers),
//! then obtains access tokens with the client credentials grant: its invoker
//! ID and onboarding secret, and a scope
//! `3gpp#{aefId}:{apiName},{apiName};{aefId}:…`.
//!
//! The token is a JWS (ES256) with the claims of `AccessTokenClaims`: `iss`
//! (the CCF), `sub` (the invoker), `scope`, `iat` and `exp`.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{post, put};
use corus_sbi::{Json, SbiError};
use corus_sbi_models::ServiceSecurity;
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::{Ccf, check, forbidden, lock, not_found, origin};

pub const BASE_PATH: &str = "/capif-security/v1";

pub fn router(ccf: Arc<Ccf>) -> Router {
    Router::new()
        .route(
            &format!("{BASE_PATH}/trustedInvokers/{{apiInvokerId}}"),
            put(set_up).get(read),
        )
        .route(
            &format!("{BASE_PATH}/trustedInvokers/{{apiInvokerId}}/delete"),
            post(revoke),
        )
        .route(&format!("{BASE_PATH}/securities/{{securityId}}/token"), post(token))
        .with_state(ccf)
}

/// The exposing functions that serve published APIs, with the security
/// methods each offers (none listed: OAuth).
fn exposing_functions(ccf: &Ccf) -> HashMap<String, Vec<String>> {
    let mut aefs = HashMap::new();
    for api in ccf.published(None) {
        for profile in api["aefProfiles"].as_array().into_iter().flatten() {
            let Some(aef) = profile["aefId"].as_str() else { continue };
            let methods: Vec<String> = profile["securityMethods"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|m| m.as_str().map(str::to_string))
                .collect();
            aefs.insert(aef.to_string(), methods);
        }
    }
    aefs
}

/// `CreateServiceSecurity` (PUT): for each exposing function the invoker
/// names, the CCF selects OAuth if the invoker prefers it and the function
/// offers it. 201 with the security context.
async fn set_up(
    State(ccf): State<Arc<Ccf>>,
    Path(invoker): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    Json(mut body): Json<Value>,
) -> Result<Response, SbiError> {
    check::<ServiceSecurity>("ServiceSecurity", &body)?;
    if !ccf.is_onboarded(&invoker) {
        return Err(not_found("no such API invoker"));
    }
    let aefs = exposing_functions(&ccf);
    for (i, info) in body["securityInfo"].as_array_mut().into_iter().flatten().enumerate() {
        let Some(aef) = info["aefId"].as_str().map(str::to_string) else {
            return Err(forbidden(format!(
                "securityInfo/{i}: name the exposing function (aefId)"
            )));
        };
        let offered = aefs
            .get(&aef)
            .ok_or_else(|| forbidden(format!("securityInfo/{i}: {aef} serves no published API")))?;
        let preferred = info["prefSecurityMethods"]
            .as_array()
            .is_some_and(|m| m.iter().any(|m| m == "OAUTH"));
        if !preferred || !(offered.is_empty() || offered.iter().any(|m| m == "OAUTH")) {
            return Err(forbidden(format!(
                "securityInfo/{i}: no security method in common with {aef} (corus offers OAUTH)"
            )));
        }
        info["selSecurityMethod"] = json!("OAUTH");
    }
    tracing::info!(%invoker, "API invoker security context set up");
    lock(&ccf.security).insert(invoker.clone(), body.clone());
    let location = format!("{}{BASE_PATH}/trustedInvokers/{invoker}", origin(&headers, &uri));
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(body)).into_response())
}

/// `ObtainSecurityContext`.
async fn read(State(ccf): State<Arc<Ccf>>, Path(invoker): Path<String>) -> Result<Json<Value>, SbiError> {
    lock(&ccf.security)
        .get(&invoker)
        .map(|s| Json(s.clone()))
        .ok_or_else(|| not_found("no security context for the API invoker"))
}

/// `DeleteSecurityContext` (`/delete`): the invoker gets no more tokens.
async fn revoke(State(ccf): State<Arc<Ccf>>, Path(invoker): Path<String>) -> Result<StatusCode, SbiError> {
    lock(&ccf.security)
        .remove(&invoker)
        .ok_or_else(|| not_found("no security context for the API invoker"))?;
    tracing::info!(%invoker, "API invoker security context deleted");
    Ok(StatusCode::NO_CONTENT)
}

/// An OAuth 2.0 error (`AccessTokenErr`, RFC 6749 §5.2).
fn token_error(status: StatusCode, error: &str, description: impl Into<String>) -> Response {
    let body = json!({ "error": error, "error_description": description.into() });
    (status, [(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

/// `application/x-www-form-urlencoded` fields.
fn form(body: &str) -> HashMap<String, String> {
    fn decode(s: &str) -> String {
        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'+' => out.push(b' '),
                b'%' if i + 2 < bytes.len() => {
                    match u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16) {
                        Ok(b) => {
                            out.push(b);
                            i += 2;
                        }
                        Err(_) => out.push(b'%'),
                    }
                }
                b => out.push(b),
            }
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }
    body.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (decode(k), decode(v))
        })
        .collect()
}

/// A scope `3gpp#{aefId}:{api},{api};{aefId}:…`: the APIs by exposing
/// function.
fn parse_scope(scope: &str) -> Option<Vec<(String, Vec<String>)>> {
    let rest = scope.strip_prefix("3gpp#")?;
    rest.split(';')
        .map(|part| {
            let (aef, apis) = part.split_once(':')?;
            let apis: Vec<String> = apis.split(',').filter(|a| !a.is_empty()).map(str::to_string).collect();
            (!aef.is_empty() && !apis.is_empty()).then(|| (aef.to_string(), apis))
        })
        .collect()
}

/// `POST /securities/{securityId}/token` (`AccessTokenReq` as a form): the
/// client credentials grant. The security ID is the invoker's ID.
async fn token(
    State(ccf): State<Arc<Ccf>>,
    Path(security_id): Path<String>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let form_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| t.starts_with("application/x-www-form-urlencoded"));
    if !form_type {
        return token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "the request is application/x-www-form-urlencoded",
        );
    }
    let req = form(&body);
    let field = |k: &str| req.get(k).map(String::as_str).unwrap_or_default();
    if field("grant_type") != "client_credentials" {
        return token_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "only client_credentials is supported",
        );
    }
    let client = field("client_id");
    if client != security_id || !ccf.invoker_secret_is(client, field("client_secret")) {
        tracing::info!(invoker = %client, "access token refused: bad client credentials");
        return token_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "unknown API invoker or wrong secret",
        );
    }
    let Some(context) = lock(&ccf.security).get(client).cloned() else {
        return token_error(
            StatusCode::BAD_REQUEST,
            "unauthorized_client",
            "set up a security context (trustedInvokers) first",
        );
    };
    let Some(wanted) = parse_scope(field("scope")) else {
        return token_error(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            "scope is 3gpp#{aefId}:{apiName},…",
        );
    };
    // Each exposing function in the security context with OAuth, each API
    // published for it.
    let published = ccf.published(None);
    for (aef, apis) in &wanted {
        let trusted = context["securityInfo"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|i| i["aefId"] == aef.as_str() && i["selSecurityMethod"] == "OAUTH");
        let served = |api: &String| {
            published.iter().any(|d| {
                d["apiName"].as_str() == Some(api)
                    && d["aefProfiles"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .any(|p| p["aefId"] == aef.as_str())
            })
        };
        if !trusted || !apis.iter().all(served) {
            return token_error(
                StatusCode::BAD_REQUEST,
                "invalid_scope",
                format!("{aef}: not in the security context, or not serving {apis:?}"),
            );
        }
    }
    let now = chrono::Utc::now().timestamp();
    let lifetime = i64::try_from(ccf.config.token_lifetime).unwrap_or(3600);
    let scope = field("scope").to_string();
    let claims = json!({
        "iss": ccf.config.ccf_id,
        "sub": client,
        "scope": scope,
        "iat": now,
        "exp": now + lifetime,
    });
    tracing::info!(invoker = %client, %scope, "access token issued");
    let body = json!({
        "access_token": ccf.signer.sign(&claims),
        "token_type": "Bearer",
        "expires_in": lifetime,
        "scope": scope,
    });
    (StatusCode::OK, [(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_and_form() {
        assert_eq!(
            parse_scope("3gpp#AEF1:a,b;AEF2:c"),
            Some(vec![
                ("AEF1".into(), vec!["a".into(), "b".into()]),
                ("AEF2".into(), vec!["c".into()]),
            ])
        );
        assert_eq!(parse_scope("AEF1:a"), None);
        assert_eq!(parse_scope("3gpp#AEF1:"), None);
        let f = form("grant_type=client_credentials&scope=3gpp%23AEF1%3Aa%2Cb&x=a+b&bad=%zz");
        assert_eq!(f["scope"], "3gpp#AEF1:a,b");
        assert_eq!(f["x"], "a b");
        assert_eq!(f["bad"], "%zz");
    }
}
