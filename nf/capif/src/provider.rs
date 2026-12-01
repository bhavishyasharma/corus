//! `CAPIF_API_Provider_Management_API` (TS 29.222 §8.9): an API provider
//! domain registers its functions, with the registration secret (`regSec`)
//! the operator gave it; the CCF gives each function its ID.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, post};
use corus_sbi::{Json, SbiError};
use corus_sbi_models::ApiProviderEnrolmentDetails;
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::{Ccf, Function, check, forbidden, lock, not_found, origin};

pub const BASE_PATH: &str = "/api-provider-management/v1";

pub fn router(ccf: Arc<Ccf>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/registrations"), post(register))
        .route(
            &format!("{BASE_PATH}/registrations/{{registrationId}}"),
            delete(deregister),
        )
        .with_state(ccf)
}

/// `RegisterAPIProvider`: 201 with the IDs of the domain and its functions.
async fn register(
    State(ccf): State<Arc<Ccf>>,
    headers: HeaderMap,
    uri: Uri,
    Json(mut body): Json<Value>,
) -> Result<Response, SbiError> {
    check::<ApiProviderEnrolmentDetails>("APIProviderEnrolmentDetails", &body)?;
    let secret = body["regSec"].as_str().unwrap_or_default();
    if !ccf.config.provider_secrets.iter().any(|s| s == secret) {
        return Err(forbidden("the registration secret is not known"));
    }
    let domain = uuid::Uuid::new_v4().to_string();
    body["apiProvDomId"] = json!(domain);
    let mut functions = Vec::new();
    for f in body["apiProvFuncs"].as_array_mut().into_iter().flatten() {
        let role = f["apiProvFuncRole"].as_str().unwrap_or_default().to_string();
        let id = format!("{role}{}", uuid::Uuid::new_v4().simple());
        f["apiProvFuncId"] = json!(id);
        functions.push((id, role));
    }
    tracing::info!(
        domain = %domain,
        name = body["apiProvName"].as_str().unwrap_or_default(),
        functions = ?functions,
        "API provider registered"
    );
    {
        let mut registered = lock(&ccf.functions);
        for (id, role) in functions {
            registered.insert(
                id,
                Function {
                    domain: domain.clone(),
                    role,
                },
            );
        }
    }
    lock(&ccf.providers).insert(domain.clone(), body.clone());
    let location = format!("{}{BASE_PATH}/registrations/{domain}", origin(&headers, &uri));
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(body)).into_response())
}

/// `DeleteRegisteredAPIProvider`: the domain's functions, and the APIs they
/// published, go.
async fn deregister(State(ccf): State<Arc<Ccf>>, Path(domain): Path<String>) -> Result<StatusCode, SbiError> {
    lock(&ccf.providers)
        .remove(&domain)
        .ok_or_else(|| not_found("no such API provider registration"))?;
    let gone: Vec<String> = {
        let mut functions = lock(&ccf.functions);
        let gone: Vec<String> = functions
            .iter()
            .filter(|(_, f)| f.domain == domain)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &gone {
            functions.remove(id);
        }
        gone
    };
    lock(&ccf.apis).retain(|_, (apf, _)| !gone.contains(apf));
    tracing::info!(%domain, "API provider deregistered");
    Ok(StatusCode::NO_CONTENT)
}

impl Ccf {
    /// Whether `id` is a registered function with this role.
    pub(crate) fn has_function(&self, id: &str, role: &str) -> bool {
        lock(&self.functions).get(id).is_some_and(|f| f.role == role)
    }

    /// The domain of a registered function.
    pub(crate) fn domain_of(&self, id: &str) -> Option<String> {
        lock(&self.functions).get(id).map(|f| f.domain.clone())
    }
}
