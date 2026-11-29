//! `Npcf_AMPolicyControl` (TS 29.507): an AM policy association per
//! registered UE, created by the AMF at registration and deleted at
//! deregistration. The policy is the RFSP index and the authorised UE-AMBR,
//! from the rules that match the subscriber categories in the UE's AM
//! policy data.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use corus_sbi::{Cause, Json, SbiError};
use http::{HeaderMap, StatusCode, Uri, header};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::Pcf;
use crate::policy::{self, Ambr, AmbrJson};

pub const BASE_PATH: &str = "/npcf-am-policy-control/v1";

/// `PolicyAssociationRequest` (TS 29.507 §5.6.2.3): the fields the PCF uses.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyAssociationRequest {
    #[allow(dead_code)]
    notification_uri: String,
    supi: String,
    #[allow(dead_code)]
    supp_feat: String,
    #[serde(default)]
    ue_ambr: Option<AmbrJson>,
}

/// `PolicyAssociationUpdateRequest` (TS 29.507 §5.6.2.5): a changed
/// subscribed UE-AMBR, if any.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyAssociationUpdateRequest {
    #[serde(default)]
    ue_ambr: Option<AmbrJson>,
}

#[derive(Debug, Clone)]
struct Association {
    request: Value,
    /// The UE's subscriber categories, read at creation.
    categories: Vec<String>,
    policy: Value,
}

#[derive(Debug, Default)]
pub struct Associations(Mutex<HashMap<String, Association>>);

impl Associations {
    pub fn count(&self) -> usize {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

pub fn router(pcf: Arc<Pcf>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/policies"), post(create))
        .route(
            &format!("{BASE_PATH}/policies/{{polAssoId}}"),
            get(read).merge(delete(remove)),
        )
        .route(&format!("{BASE_PATH}/policies/{{polAssoId}}/update"), post(update))
        .with_state(pcf)
}

fn not_found(id: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "POLICY_ASSOCIATION_NOT_FOUND".into()),
        format!("no AM policy association {id}"),
    )
}

/// The policy for a UE: RFSP and UE-AMBR, where the PCF decides them.
fn policy_fields(pcf: &Pcf, categories: &[String], subscribed: Option<Ambr>) -> Value {
    let decision = policy::am(&pcf.config, categories, subscribed);
    let mut policy = json!({});
    if let Some(rfsp) = decision.rfsp {
        policy["rfsp"] = json!(rfsp);
    }
    if let Some(ambr) = decision.ue_ambr {
        policy["ueAmbr"] = serde_json::to_value(ambr.to_json()).expect("serialises");
    }
    policy
}

/// `POST /policies` (TS 29.507 §4.2.2): create the association; the
/// answer is a `PolicyAssociation`.
async fn create(
    State(pcf): State<Arc<Pcf>>,
    headers: HeaderMap,
    uri: Uri,
    Json(request): Json<Value>,
) -> Result<Response, SbiError> {
    let data: PolicyAssociationRequest =
        serde_json::from_value(request.clone()).map_err(|e| crate::invalid("PolicyAssociationRequest", &e))?;
    let categories = match &pcf.udr {
        Some(udr) => udr.am_categories(&data.supi).await,
        None => Vec::new(),
    };
    let mut policy = policy_fields(&pcf, &categories, data.ue_ambr.as_ref().and_then(Ambr::from_json));
    policy["request"] = request.clone();
    // No optional features are supported.
    policy["suppFeat"] = json!("0");
    let id = uuid::Uuid::new_v4().to_string();
    tracing::info!(supi = %data.supi, ?categories, rfsp = ?policy.get("rfsp"), ue_ambr = ?policy.get("ueAmbr"), "AM policy association created");
    pcf.am_policies.0.lock().unwrap_or_else(|e| e.into_inner()).insert(
        id.clone(),
        Association {
            request,
            categories,
            policy: policy.clone(),
        },
    );
    let location = format!("{}{BASE_PATH}/policies/{id}", crate::api_root(&headers, &uri));
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(policy)).into_response())
}

async fn read(State(pcf): State<Arc<Pcf>>, Path(id): Path<String>) -> Result<Json<Value>, SbiError> {
    let associations = pcf.am_policies.0.lock().unwrap_or_else(|e| e.into_inner());
    let a = associations.get(&id).ok_or_else(|| not_found(&id))?;
    Ok(Json(a.policy.clone()))
}

/// `POST /policies/{id}/update` (TS 29.507 §4.2.3): a `PolicyUpdate` for
/// the changed subscription.
async fn update(
    State(pcf): State<Arc<Pcf>>,
    Path(id): Path<String>,
    Json(data): Json<Value>,
) -> Result<Json<Value>, SbiError> {
    let data: PolicyAssociationUpdateRequest =
        serde_json::from_value(data).map_err(|e| crate::invalid("PolicyAssociationUpdateRequest", &e))?;
    let mut associations = pcf.am_policies.0.lock().unwrap_or_else(|e| e.into_inner());
    let a = associations.get_mut(&id).ok_or_else(|| not_found(&id))?;
    if let Some(ambr) = &data.ue_ambr {
        a.request["ueAmbr"] = serde_json::to_value(ambr).expect("serialises");
    }
    let subscribed = a
        .request
        .get("ueAmbr")
        .and_then(|v| serde_json::from_value::<AmbrJson>(v.clone()).ok())
        .and_then(|j| Ambr::from_json(&j));
    let update = policy_fields(&pcf, &a.categories, subscribed);
    for (key, value) in update.as_object().into_iter().flatten() {
        a.policy[key] = value.clone();
    }
    Ok(Json(update))
}

/// `DELETE /policies/{id}` (TS 29.507 §4.2.4).
async fn remove(State(pcf): State<Arc<Pcf>>, Path(id): Path<String>) -> Result<StatusCode, SbiError> {
    let removed = pcf.am_policies.0.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
    match removed {
        Some(a) => {
            tracing::info!(
                supi = a.request["supi"].as_str().unwrap_or(""),
                "AM policy association deleted"
            );
            Ok(StatusCode::NO_CONTENT)
        }
        None => Err(not_found(&id)),
    }
}
