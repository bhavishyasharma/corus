//! `Npcf_AMPolicyControl` (TS 29.507): an AM policy association per
//! registered UE, created by the AMF at registration and deleted at
//! deregistration. The policy is the RFSP index and the authorised UE-AMBR,
//! from the rules that match the subscriber categories in the UE's AM
//! policy data. When that data changes and the policy with it, the PCF
//! notifies the AMF (`PolicyUpdateNotification`, TS 29.507 §4.2.4.2).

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

use crate::policy::{self, Ambr, AmbrJson};
use crate::{CALLBACK, Pcf};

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
    /// The UE's subscriber categories.
    categories: Vec<String>,
    policy: Value,
    /// The association's URI, for notifications.
    location: String,
    /// The subscription to the UE's AM policy data at the UDR.
    subscription: Option<String>,
}

impl Association {
    /// The subscribed UE-AMBR the AMF last gave.
    fn subscribed(&self) -> Option<Ambr> {
        self.request
            .get("ueAmbr")
            .and_then(|v| serde_json::from_value::<AmbrJson>(v.clone()).ok())
            .and_then(|j| Ambr::from_json(&j))
    }
}

#[derive(Debug, Default)]
pub struct Associations(Mutex<HashMap<String, Association>>);

impl Associations {
    pub fn count(&self) -> usize {
        self.lock().len()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Association>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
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
        .route(&format!("{CALLBACK}/am/{{polAssoId}}"), post(policy_data_changed))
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

/// Put `fields` (a new decision) into `policy`; whether that changed it.
fn apply(policy: &mut Value, fields: &Value) -> bool {
    let mut changed = false;
    for key in ["rfsp", "ueAmbr"] {
        let new = fields.get(key).cloned();
        if policy.get(key).cloned() != new {
            changed = true;
            match new {
                Some(v) => policy[key] = v,
                None => {
                    policy.as_object_mut().map(|o| o.remove(key));
                }
            }
        }
    }
    changed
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
    let id = uuid::Uuid::new_v4().to_string();
    let (categories, subscription) = match &pcf.udr {
        Some(udr) => {
            let notify = format!("{}{CALLBACK}/am/{id}", pcf.api_root);
            let subscription = udr.subscribe(&data.supi, "am-data", &notify).await;
            (udr.am_categories(&data.supi).await, subscription)
        }
        None => (Vec::new(), None),
    };
    let mut policy = policy_fields(&pcf, &categories, data.ue_ambr.as_ref().and_then(Ambr::from_json));
    policy["request"] = request.clone();
    // No optional features are supported.
    policy["suppFeat"] = json!("0");
    tracing::info!(supi = %data.supi, ?categories, rfsp = ?policy.get("rfsp"), ue_ambr = ?policy.get("ueAmbr"), "AM policy association created");
    let location = format!("{}{BASE_PATH}/policies/{id}", crate::api_root(&headers, &uri));
    pcf.am_policies.lock().insert(
        id,
        Association {
            request,
            categories,
            policy: policy.clone(),
            location: location.clone(),
            subscription,
        },
    );
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(policy)).into_response())
}

async fn read(State(pcf): State<Arc<Pcf>>, Path(id): Path<String>) -> Result<Json<Value>, SbiError> {
    let associations = pcf.am_policies.lock();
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
    let mut associations = pcf.am_policies.lock();
    let a = associations.get_mut(&id).ok_or_else(|| not_found(&id))?;
    if let Some(ambr) = &data.ue_ambr {
        a.request["ueAmbr"] = serde_json::to_value(ambr).expect("serialises");
    }
    let update = policy_fields(&pcf, &a.categories, a.subscribed());
    apply(&mut a.policy, &update);
    Ok(Json(update))
}

/// `DELETE /policies/{id}` (TS 29.507 §4.2.4).
async fn remove(State(pcf): State<Arc<Pcf>>, Path(id): Path<String>) -> Result<StatusCode, SbiError> {
    let removed = pcf.am_policies.lock().remove(&id);
    let a = removed.ok_or_else(|| not_found(&id))?;
    tracing::info!(
        supi = a.request["supi"].as_str().unwrap_or(""),
        "AM policy association deleted"
    );
    if let (Some(udr), Some(subscription)) = (&pcf.udr, &a.subscription) {
        udr.unsubscribe(subscription).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// The UE's AM policy data changed (TS 29.519
/// `PolicyDataChangeNotification`): decide again, in the background.
async fn policy_data_changed(State(pcf): State<Arc<Pcf>>, Path(id): Path<String>) -> Result<StatusCode, SbiError> {
    if !pcf.am_policies.lock().contains_key(&id) {
        return Err(not_found(&id));
    }
    tokio::spawn(decide_again(pcf, id));
    Ok(StatusCode::NO_CONTENT)
}

/// Decide the association's policy again from the UE's policy data, and if
/// it changed, notify the AMF (`PolicyUpdate`, TS 29.507 §4.2.4.2).
async fn decide_again(pcf: Arc<Pcf>, id: String) {
    let Some(udr) = &pcf.udr else { return };
    let Some(supi) = pcf
        .am_policies
        .lock()
        .get(&id)
        .and_then(|a| a.request["supi"].as_str().map(str::to_string))
    else {
        return;
    };
    let categories = udr.am_categories(&supi).await;
    let (target, update) = {
        let mut associations = pcf.am_policies.lock();
        let Some(a) = associations.get_mut(&id) else { return };
        let fields = policy_fields(&pcf, &categories, a.subscribed());
        a.categories = categories.clone();
        if !apply(&mut a.policy, &fields) {
            tracing::info!(%supi, ?categories, "AM policy data changed; the policy did not");
            return;
        }
        let mut update = fields;
        update["resourceUri"] = json!(a.location);
        let target = a.request["notificationUri"].as_str().unwrap_or_default().to_string();
        (target, update)
    };
    let url = format!("{}/update", target.trim_end_matches('/'));
    match pcf.client.post::<_, Value>(&url, &update).await {
        Ok(_) => {
            tracing::info!(%supi, ?categories, rfsp = ?update.get("rfsp"), ue_ambr = ?update.get("ueAmbr"), "AM policy update notified")
        }
        Err(e) => tracing::warn!(%supi, %url, error = %e, "AM policy update notification failed"),
    }
}
