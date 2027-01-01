//! The `Nnrf_AccessToken` service (TS 29.510 §5.4; TS 33.501 §13.4.1): the
//! NRF as the OAuth 2.0 authorization server, with the client credentials
//! grant.
//!
//! - `POST /oauth2/token` (`Nnrf_AccessToken_Get`): the NRF checks that the
//!   request's `nfInstanceId` and `nfType` are the client certificate's,
//!   and that a registered producer of the target type (or the target
//!   instance) offers each requested service to the consumer's NF type
//!   (its `allowedNfTypes`), with the additional scopes its operator allows
//!   ([`grant_scopes`]); then it issues a token ([`corus_sbi::oauth`]).
//!   For the NRF's own services (`targetNfType` NRF, or its NF Instance
//!   ID) the producer is the NRF itself, under its own policy.
//! - `POST /oauth2/retrieve-key` (`Nnrf_AccessToken_RetrieveKey`, TS 33.501
//!   §14.3.3): the certificate that signs its tokens, by thumbprint.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Form, Router};
use corus_sbi::interconnect::{Plmn, PlmnDomain};
use corus_sbi::multipart::{self, Part};
use corus_sbi::oauth::{self, Audience, Grant, THUMBPRINT};
use corus_sbi::server::ClientIdentity;
use corus_sbi::{Json, SbiError};
use http::{HeaderMap, StatusCode, header};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::Nrf;
use crate::interplmn::admit;

/// How long a token lasts.
pub const LIFETIME: Duration = Duration::from_secs(3600);

pub fn router(nrf: Arc<Nrf>) -> Router {
    Router::new()
        .route(oauth::TOKEN_PATH, post(token))
        .route(oauth::RETRIEVE_KEY_PATH, post(retrieve_key))
        .with_state(nrf)
}

/// An OAuth 2.0 error (RFC 6749 §5.2; TS 29.510 `AccessTokenErr`).
fn refuse(error: &str, description: impl Into<String>) -> Response {
    let description = description.into();
    tracing::info!(%error, %description, "access token refused");
    (
        StatusCode::BAD_REQUEST,
        [(header::CACHE_CONTROL, "no-store"), (header::PRAGMA, "no-cache")],
        axum::Json(json!({ "error": error, "error_description": description })),
    )
        .into_response()
}

/// The scopes to grant for `requested`: each service a producer offers the
/// consumer, with the additional scopes ([`corus_sbi::scopes`]) its
/// operator allows it. Where a producer restricts a service's operations
/// (`allowedOperationsPerNfType`, `allowedOperationsPerNfInstance`), an
/// additional scope must be allowed by every producer the token is for
/// (TS 33.501 §13.4.1.1.2); a request for the service alone is granted the
/// additional scopes they all allow. Where none restricts it, any of the
/// service's additional scopes is granted, but one that widens an
/// operation only to an SCP.
fn grant_scopes(
    requested: &[String],
    producers: &[Value],
    consumer_type: &str,
    consumer: Uuid,
) -> Result<Vec<String>, String> {
    use std::collections::BTreeSet;
    let mut services: Vec<String> = Vec::new();
    for s in requested {
        let service = s.split(':').next().unwrap_or_default().to_string();
        if !services.contains(&service) {
            services.push(service);
        }
    }
    let mut granted = services.clone();
    for service in &services {
        let offering: Vec<&Value> = producers
            .iter()
            .filter(|p| allows(p, consumer_type))
            .filter_map(|p| {
                p["nfServices"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .chain(p["nfServiceList"].as_object().into_iter().flat_map(|m| m.values()))
                    .find(|s| s["serviceName"] == service.as_str() && allows(s, consumer_type))
            })
            .collect();
        if offering.is_empty() {
            return Err(format!("no producer offers {service} to {consumer_type}"));
        }
        // What every restricting producer allows; None if none restricts.
        let mut allowed: Option<BTreeSet<String>> = None;
        for s in &offering {
            if let Ok(Some(rules)) = corus_sbi::scopes::OperationRules::from_service(s) {
                let these = rules.allowed(consumer_type, consumer);
                allowed = Some(match allowed {
                    Some(a) => a.intersection(&these).cloned().collect(),
                    None => these,
                });
            }
        }
        let known = corus_sbi::scopes::of_service(service);
        let asked: Vec<&String> = requested
            .iter()
            .filter(|s| corus_sbi::scopes::is_additional(service, s))
            .collect();
        for s in &asked {
            if !known.contains(s.as_str()) {
                return Err(format!("{s} is not a scope of {service}"));
            }
            // Unrestricted, a scope that widens an operation is the SCP's
            // (the complete profiles, TS 29.510 §5.3.2.2.2).
            let refused = match &allowed {
                Some(a) => !a.contains(*s),
                None => corus_sbi::scopes::widens(s) && consumer_type != "SCP",
            };
            if refused {
                return Err(format!("{s} is not allowed to {consumer_type}"));
            }
        }
        match (asked.is_empty(), allowed) {
            (false, _) => granted.extend(asked.into_iter().cloned()),
            (true, Some(allowed)) => granted.extend(allowed),
            (true, None) => {}
        }
    }
    Ok(granted)
}

/// The NRF's own profile, as the producer of its services (TS 29.510
/// §6.1.6.2.2): what its policy allows of them.
fn own_profile(id: Uuid) -> Value {
    let mut doc = json!({
        "nfInstanceId": id,
        "nfType": "NRF",
        "nfServices": [
            { "serviceInstanceId": "nnrf-nfm", "serviceName": "nnrf-nfm" },
            { "serviceInstanceId": "nnrf-disc", "serviceName": "nnrf-disc" },
        ],
    });
    corus_sbi::nrf::apply_policy(&mut doc);
    doc
}

/// Whether `doc` (a profile or a service) admits `nf_type`.
fn allows(doc: &Value, nf_type: &str) -> bool {
    match doc["allowedNfTypes"].as_array() {
        Some(allowed) if !allowed.is_empty() => allowed.iter().any(|t| t == nf_type),
        _ => true,
    }
}

/// The networks that an access token request names: the requester's (none
/// if it does not say) and the target.
fn networks(form: &HashMap<String, String>) -> Result<(Vec<Plmn>, Option<PlmnDomain>), String> {
    let ids = |name: &str, snpn: bool| -> Result<Vec<Plmn>, String> {
        let bad = || format!("{name} is not {} ID", if snpn { "an SNPN" } else { "a PLMN" });
        let Some(text) = form.get(name) else {
            return Ok(Vec::new());
        };
        let ids: Vec<Plmn> = match serde_json::from_str::<Value>(text).map_err(|_| bad())? {
            Value::Array(list) if name.ends_with("List") => serde_json::from_value(Value::Array(list)),
            one => serde_json::from_value(one).map(|one| vec![one]),
        }
        .map_err(|_| bad())?;
        let good = |id: &Plmn| id.domain().is_some() && id.nid.is_some() == snpn;
        if ids.iter().all(good) { Ok(ids) } else { Err(bad()) }
    };
    let mut requesters = ids("requesterPlmn", false)?;
    requesters.extend(ids("requesterSnpnList", true)?);
    let mut targets = ids("targetPlmn", false)?;
    targets.extend(ids("targetSnpn", true)?);
    if targets.len() > 1 {
        return Err("targetPlmn and targetSnpn are two networks".into());
    }
    Ok((requesters, targets.pop().and_then(|t| t.domain())))
}

async fn token(
    State(nrf): State<Arc<Nrf>>,
    client: ClientIdentity,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    if form.get("grant_type").map(String::as_str) != Some("client_credentials") {
        return refuse("unsupported_grant_type", "the grant type is client_credentials");
    }
    let Some(consumer) = form.get("nfInstanceId").and_then(|i| i.parse::<Uuid>().ok()) else {
        return refuse("invalid_request", "nfInstanceId is missing or not an NF Instance ID");
    };
    let scope: Vec<String> = form
        .get("scope")
        .map(|s| s.split(' ').filter(|x| !x.is_empty()).map(str::to_string).collect())
        .unwrap_or_default();
    if scope.is_empty() {
        return refuse("invalid_request", "scope is missing");
    }
    // The consumer is who its certificate says (TS 33.501 §13.4.1.1.2).
    let registered = nrf.registry.get(consumer).map(|p| p.nf_type.to_string());
    let consumer_type = match form.get("nfType").cloned().or(registered) {
        Some(t) => t,
        None => {
            return refuse(
                "invalid_request",
                "nfType is missing and the consumer is not registered",
            );
        }
    };
    // Between PLMNs (TS 33.501 §13.4.1.2.2): whose NF asks, and for whose.
    let (requesters, target) = match networks(&form) {
        Ok(networks) => networks,
        Err(why) => return refuse("invalid_request", why),
    };
    let other = match nrf.requesting_plmn(
        &headers,
        &requesters.iter().filter_map(Plmn::domain).collect::<Vec<_>>(),
    ) {
        Ok(other) => other,
        Err(e) => return refuse("invalid_request", e.problem.detail.unwrap_or_default()),
    };
    match &client {
        ClientIdentity::Anonymous => return refuse("invalid_client", "the client has no certificate"),
        // Another PLMN's NRF has authenticated its NF: the SEPP, that PLMN.
        ClientIdentity::Certificate(identity) if other.is_some() && identity.is_relay() => {}
        ClientIdentity::Certificate(identity) if !identity.is_scp() => {
            if identity.nf_instance_id != Some(consumer) {
                return refuse("invalid_client", "nfInstanceId is not the client certificate's");
            }
            if !identity.has_type(&consumer_type) {
                return refuse("invalid_client", "nfType is not the client certificate's");
            }
        }
        _ => {}
    }
    if let Some(target) = &target
        && !nrf.is_own(target)
    {
        if other.is_some() {
            return refuse("invalid_request", format!("{target} is not this NRF's PLMN"));
        }
        let mut form = form.clone();
        form.insert("nfType".into(), consumer_type.clone());
        return match nrf.token_in(target, &form).await {
            Ok((status, _, body)) => {
                tracing::info!(%consumer, %consumer_type, plmn = %target, %status, "access token asked of another PLMN's NRF");
                (
                    status,
                    [
                        (header::CONTENT_TYPE, corus_sbi::APPLICATION_JSON),
                        (header::CACHE_CONTROL, "no-store"),
                        (header::PRAGMA, "no-cache"),
                    ],
                    body,
                )
                    .into_response()
            }
            Err(e) => e.into_response(),
        };
    }
    // The producers it would use: registered ones, or the NRF itself for
    // its own services.
    let own_id = corus_sbi::tls::installed().and_then(|t| t.nf_instance_id());
    let target_id = form.get("targetNfInstanceId").and_then(|i| i.parse::<Uuid>().ok());
    let (audience, producers): (Audience, Vec<Value>) = match (target_id, form.get("targetNfType")) {
        (Some(id), _) if Some(id) == own_id => (Audience::Instances(vec![id]), vec![own_profile(id)]),
        (Some(id), _) => (
            Audience::Instances(vec![id]),
            nrf.registry
                .get(id)
                .iter()
                .filter_map(|p| serde_json::to_value(p).ok())
                .collect(),
        ),
        (None, Some(t)) if t == "NRF" => (
            Audience::NfType(t.clone()),
            own_id.map(own_profile).into_iter().collect(),
        ),
        (None, Some(t)) => (
            Audience::NfType(t.clone()),
            nrf.registry
                .profiles()
                .into_iter()
                .filter(|p| p.nf_type.to_string() == *t)
                .filter_map(|p| serde_json::to_value(&p).ok())
                .collect(),
        ),
        (None, None) => return refuse("invalid_request", "targetNfType or targetNfInstanceId is needed"),
    };
    let producers: Vec<Value> = match &other {
        Some(plmn) => producers
            .into_iter()
            // The NRF's own services are for whom the SEPPs let in, unless
            // its policy says which SNPNs.
            .filter_map(|mut p| {
                if p["nfType"] == "NRF" && p["allowedSnpns"].is_null() && plmn.nid().is_some() {
                    p["allowedSnpns"] = json!([plmn.to_json()]);
                }
                admit(&mut p, plmn).then_some(p)
            })
            .collect(),
        None => producers,
    };
    let scope = match grant_scopes(&scope, &producers, &consumer_type, consumer) {
        Ok(scope) => scope,
        Err(why) => return refuse("invalid_scope", why),
    };
    let Some(tls) = corus_sbi::tls::installed() else {
        return SbiError::without_cause(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the NRF has no key to sign tokens with",
        )
        .into_response();
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let plmns = other.as_ref().and_then(|other| {
        let own = &nrf.config.plmn_list;
        let producer = own
            .iter()
            .find(|p| target.is_some() && p.domain() == target)
            .or(own.first())?;
        // As the requester has it, if it says.
        let consumer = requesters.iter().find(|r| r.domain().as_ref() == Some(other)).cloned();
        Some((consumer.unwrap_or_else(|| other.id()), producer.clone()))
    });
    let grant = Grant {
        subject: consumer,
        audience,
        scope: scope.clone(),
        lifetime: LIFETIME,
        plmns,
    };
    let Some(access_token) = oauth::issue(tls, &grant, now) else {
        return SbiError::without_cause(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the NRF's certificate cannot sign tokens (ES256 needs a P-256 key and an NF Instance ID)",
        )
        .into_response();
    };
    tracing::info!(%consumer, %consumer_type, scope = %scope.join(" "), "access token issued");
    (
        [(header::CACHE_CONTROL, "no-store"), (header::PRAGMA, "no-cache")],
        Json(json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": LIFETIME.as_secs(),
            "scope": scope.join(" "),
        })),
    )
        .into_response()
}

async fn retrieve_key(Json(request): Json<Value>) -> Response {
    let not_found = || SbiError::without_cause(StatusCode::NOT_FOUND, "no such key").into_response();
    let Some(tls) = corus_sbi::tls::installed() else {
        return not_found();
    };
    let issuer = request["issuer"].as_str().and_then(|i| i.parse::<Uuid>().ok());
    if issuer.is_none() || issuer != tls.nf_instance_id() {
        return not_found();
    }
    let Some(thumb) = request["headerParameters"][THUMBPRINT].as_str() else {
        return not_found();
    };
    let Some((certificate, chain)) = oauth::key_parts(tls, thumb) else {
        return not_found();
    };
    let mut json = json!({ "x509Cert": { "contentId": "x509Cert" } });
    let mut parts = vec![Part::new("x509Cert", "application/pkix-cert", certificate)];
    if let Some(chain) = chain {
        json["certChain"] = json!({ "contentId": "certChain" });
        parts.push(Part::new(
            "certChain",
            "application/pem-certificate-chain",
            chain.into_bytes(),
        ));
    }
    let (content_type, body) = multipart::encode(json.to_string().as_bytes(), &parts);
    ([(header::CONTENT_TYPE, content_type)], body).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use corus_sbi::scopes::READ_COMPLETE_PROFILE;

    #[test]
    fn complete_profiles_are_for_scps() {
        let nrf = json!({ "nfType": "NRF", "nfServices": [{ "serviceName": "nnrf-disc" }] });
        let asked = ["nnrf-disc".to_string(), READ_COMPLETE_PROFILE.to_string()];
        let id = Uuid::new_v4();
        assert_eq!(
            grant_scopes(&asked, std::slice::from_ref(&nrf), "SCP", id).unwrap(),
            asked
        );
        assert!(grant_scopes(&asked, std::slice::from_ref(&nrf), "AMF", id).is_err());
        // Asking for the service alone grants no more.
        assert_eq!(
            grant_scopes(&asked[..1], std::slice::from_ref(&nrf), "SCP", id).unwrap(),
            ["nnrf-disc"]
        );
        // The operator may allow it to others.
        let mut restricted = nrf.clone();
        restricted["nfServices"][0]["allowedOperationsPerNfType"] = json!({ "AMF": [READ_COMPLETE_PROFILE] });
        assert_eq!(grant_scopes(&asked, &[restricted.clone()], "AMF", id).unwrap(), asked);
        assert!(grant_scopes(&asked, &[restricted], "SCP", id).is_err());
    }
}
