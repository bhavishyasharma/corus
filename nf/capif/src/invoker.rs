//! `CAPIF_API_Invoker_Management_API` (TS 29.222 §8.4) and
//! `CAPIF_Discover_Service_API` (§8.1): an AF onboards as an API invoker,
//! presenting an onboarding credential the operator gave it (a Bearer token,
//! TS 33.122 §6.1), and discovers the published APIs.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use corus_sbi::{Json, SbiError};
use corus_sbi_models::ApiInvokerEnrolmentDetails;
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};
use std::collections::HashMap;

use crate::{Ccf, Invoker, check, lock, not_found, origin, secret, unauthorized};

pub const BASE_PATH: &str = "/api-invoker-management/v1";
pub const DISCOVER_PATH: &str = "/service-apis/v1";

pub fn router(ccf: Arc<Ccf>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/onboardedInvokers"), post(onboard))
        .route(
            &format!("{BASE_PATH}/onboardedInvokers/{{onboardingId}}"),
            delete(offboard),
        )
        .route(&format!("{DISCOVER_PATH}/allServiceAPIs"), get(discover))
        .with_state(ccf)
}

/// The Bearer token of a request, if it has one.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
}

/// `OnboardAPIInvoker`: 201 with the invoker's ID, its onboarding secret
/// and the APIs it can discover.
async fn onboard(
    State(ccf): State<Arc<Ccf>>,
    headers: HeaderMap,
    uri: Uri,
    Json(mut body): Json<Value>,
) -> Result<Response, SbiError> {
    let credential = bearer(&headers).ok_or_else(|| unauthorized("an onboarding credential is needed"))?;
    if !ccf.config.onboarding_credentials.iter().any(|c| c == credential) {
        return Err(unauthorized("the onboarding credential is not known"));
    }
    check::<ApiInvokerEnrolmentDetails>("APIInvokerEnrolmentDetails", &body)?;
    let id = format!("INV{}", uuid::Uuid::new_v4().simple());
    let onboarding_secret = secret();
    body["apiInvokerId"] = json!(id);
    body["onboardingInformation"]["onboardingSecret"] = json!(onboarding_secret);
    body["apiList"] = json!({ "serviceAPIDescriptions": ccf.published(None) });
    tracing::info!(invoker = %id, info = body["apiInvokerInformation"].as_str().unwrap_or_default(), "API invoker onboarded");
    lock(&ccf.invokers).insert(
        id.clone(),
        Invoker {
            secret: onboarding_secret,
        },
    );
    let location = format!("{}{BASE_PATH}/onboardedInvokers/{id}", origin(&headers, &uri));
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(body)).into_response())
}

/// `OffboardAPIInvoker`: its security context goes too.
async fn offboard(State(ccf): State<Arc<Ccf>>, Path(id): Path<String>) -> Result<StatusCode, SbiError> {
    lock(&ccf.invokers)
        .remove(&id)
        .ok_or_else(|| not_found("no such API invoker"))?;
    lock(&ccf.security).remove(&id);
    tracing::info!(invoker = %id, "API invoker offboarded");
    Ok(StatusCode::NO_CONTENT)
}

/// `GetAllServiceAPIs` (discovery): the published APIs, for an onboarded
/// invoker (`api-invoker-id`), narrowed by `api-name`.
async fn discover(
    State(ccf): State<Arc<Ccf>>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<Value>, SbiError> {
    let id = q.get("api-invoker-id").map(String::as_str).unwrap_or_default();
    if !ccf.is_onboarded(id) {
        return Err(SbiError::without_cause(
            StatusCode::NOT_FOUND,
            format!("{id:?} is not an onboarded API invoker"),
        ));
    }
    Ok(Json(json!({
        "serviceAPIDescriptions": ccf.published(q.get("api-name").map(String::as_str)),
    })))
}

impl Ccf {
    pub(crate) fn is_onboarded(&self, id: &str) -> bool {
        lock(&self.invokers).contains_key(id)
    }

    /// Whether `secret` is the invoker's onboarding secret.
    pub(crate) fn invoker_secret_is(&self, id: &str, secret: &str) -> bool {
        use subtle::ConstantTimeEq;
        lock(&self.invokers)
            .get(id)
            .is_some_and(|i| bool::from(i.secret.as_bytes().ct_eq(secret.as_bytes())))
    }
}
