//! `CAPIF_Publish_Service_API` (TS 29.222 §8.2): an API publishing function
//! publishes the service APIs that exposing functions of its domain serve.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use corus_sbi::{Json, SbiError};
use corus_sbi_models::ServiceApiDescription;
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::{Ccf, check, forbidden, lock, not_found, origin};

pub const BASE_PATH: &str = "/published-apis/v1";

pub fn router(ccf: Arc<Ccf>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/{{apfId}}/service-apis"), get(list).post(publish))
        .route(
            &format!("{BASE_PATH}/{{apfId}}/service-apis/{{serviceApiId}}"),
            get(read).delete(unpublish),
        )
        .with_state(ccf)
}

/// `PublishServiceAPI`: 201 with the description and its `apiId`. The
/// publisher must be a registered API publishing function, and each exposing
/// function an exposing function of its domain.
async fn publish(
    State(ccf): State<Arc<Ccf>>,
    Path(apf): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    Json(mut body): Json<Value>,
) -> Result<Response, SbiError> {
    check::<ServiceApiDescription>("ServiceAPIDescription", &body)?;
    if !ccf.has_function(&apf, "APF") {
        return Err(forbidden(format!("{apf} is not a registered API publishing function")));
    }
    let domain = ccf.domain_of(&apf);
    for (i, profile) in body["aefProfiles"].as_array().into_iter().flatten().enumerate() {
        let aef = profile["aefId"].as_str().unwrap_or_default();
        if !ccf.has_function(aef, "AEF") || ccf.domain_of(aef) != domain {
            return Err(forbidden(format!(
                "aefProfiles/{i}: {aef} is not an exposing function of this provider"
            )));
        }
    }
    let id = uuid::Uuid::new_v4().simple().to_string();
    body["apiId"] = json!(id);
    tracing::info!(api = %id, name = body["apiName"].as_str().unwrap_or_default(), %apf, "service API published");
    lock(&ccf.apis).insert(id.clone(), (apf.clone(), body.clone()));
    let location = format!("{}{BASE_PATH}/{apf}/service-apis/{id}", origin(&headers, &uri));
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(body)).into_response())
}

/// `GetAllServiceAPIs` of a publishing function.
async fn list(State(ccf): State<Arc<Ccf>>, Path(apf): Path<String>) -> Result<Json<Value>, SbiError> {
    if !ccf.has_function(&apf, "APF") {
        return Err(not_found("no such API publishing function"));
    }
    let apis: Vec<Value> = lock(&ccf.apis)
        .values()
        .filter(|(p, _)| *p == apf)
        .map(|(_, d)| d.clone())
        .collect();
    Ok(Json(Value::Array(apis)))
}

async fn read(State(ccf): State<Arc<Ccf>>, Path((apf, id)): Path<(String, String)>) -> Result<Json<Value>, SbiError> {
    lock(&ccf.apis)
        .get(&id)
        .filter(|(p, _)| *p == apf)
        .map(|(_, d)| Json(d.clone()))
        .ok_or_else(|| not_found("no such service API"))
}

/// `UnpublishServiceAPI`.
async fn unpublish(
    State(ccf): State<Arc<Ccf>>,
    Path((apf, id)): Path<(String, String)>,
) -> Result<StatusCode, SbiError> {
    let mut apis = lock(&ccf.apis);
    if !apis.get(&id).is_some_and(|(p, _)| *p == apf) {
        return Err(not_found("no such service API"));
    }
    apis.remove(&id);
    tracing::info!(api = %id, %apf, "service API unpublished");
    Ok(StatusCode::NO_CONTENT)
}

impl Ccf {
    /// The published service APIs, with `name` if given.
    pub(crate) fn published(&self, name: Option<&str>) -> Vec<Value> {
        let mut apis: Vec<Value> = lock(&self.apis)
            .values()
            .map(|(_, d)| d.clone())
            .filter(|d| name.is_none_or(|n| d["apiName"].as_str() == Some(n)))
            .collect();
        apis.sort_by(|a, b| a["apiName"].as_str().cmp(&b["apiName"].as_str()));
        apis
    }
}
