//! `Nchf_SpendingLimitControl` (TS 29.594): the PCF subscribes to a
//! subscriber's policy counters and is told when their status changes
//! (`{notifUri}/notify`).
//!
//! A policy counter here counts the subscriber's charged usage, all
//! sessions together, since the CHF started: `normal` below its limit,
//! `exceeded` from it on.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{post, put};
use corus_sbi::{Cause, Json, SbiError};
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::Chf;
use crate::config::volume;

pub const BASE_PATH: &str = "/nchf-spendinglimitcontrol/v1";

pub const NORMAL: &str = "normal";
pub const EXCEEDED: &str = "exceeded";

/// A subscription to policy counter status.
#[derive(Debug, Clone)]
pub struct Subscription {
    supi: String,
    counters: Vec<String>,
    notif_uri: String,
    notif_id: Option<String>,
    /// The statuses last sent.
    last: HashMap<String, String>,
}

pub fn router(chf: Arc<Chf>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/subscriptions"), post(subscribe))
        .route(
            &format!("{BASE_PATH}/subscriptions/{{subscriptionId}}"),
            put(modify).delete(unsubscribe),
        )
        .with_state(chf)
}

fn not_found(id: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "SUBSCRIPTION_NOT_FOUND".into()),
        format!("no spending limit subscription {id}"),
    )
}

impl Chf {
    /// The status of each of `counters` for `supi`.
    fn statuses(&self, supi: &str, counters: &[String]) -> HashMap<String, String> {
        let spent = self.spent_by(supi);
        counters
            .iter()
            .filter_map(|id| {
                let counter = self.config.policy_counters.iter().find(|c| &c.id == id)?;
                let limit = volume(&counter.limit).unwrap_or(u64::MAX);
                let status = if spent >= limit { EXCEEDED } else { NORMAL };
                Some((id.clone(), status.to_string()))
            })
            .collect()
    }

    /// The counters a `SpendingLimitContext` asks for: those named, or
    /// all; an error for any the CHF does not have.
    fn counters(&self, context: &Value) -> Result<Vec<String>, SbiError> {
        let all = || {
            self.config
                .policy_counters
                .iter()
                .map(|c| c.id.clone())
                .collect::<Vec<_>>()
        };
        let Some(ids) = context["policyCounterIds"].as_array() else {
            let all = all();
            if all.is_empty() {
                return Err(SbiError::new(
                    Cause::Other(StatusCode::BAD_REQUEST, "NO_AVAILABLE_POLICY_COUNTERS".into()),
                    "no policy counters",
                ));
            }
            return Ok(all);
        };
        let ids: Vec<String> = ids.iter().filter_map(|i| i.as_str().map(str::to_string)).collect();
        if let Some(unknown) = ids
            .iter()
            .find(|id| !self.config.policy_counters.iter().any(|c| &&c.id == id))
        {
            return Err(SbiError::new(
                Cause::Other(StatusCode::BAD_REQUEST, "UNKNOWN_POLICY_COUNTERS".into()),
                format!("no policy counter {unknown}"),
            ));
        }
        Ok(ids)
    }

    /// Tell the subscribers of `supi`'s counters whose status changed.
    pub(crate) fn counters_changed(self: &Arc<Self>, supi: &str) {
        let mut notify = Vec::new();
        {
            let mut subscriptions = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
            for s in subscriptions.values_mut().filter(|s| s.supi == supi) {
                let now = self.statuses(supi, &s.counters);
                let changed: HashMap<String, String> = now
                    .iter()
                    .filter(|(id, status)| s.last.get(*id) != Some(*status))
                    .map(|(id, status)| (id.clone(), status.clone()))
                    .collect();
                if !changed.is_empty() {
                    s.last = now;
                    notify.push((s.notif_uri.clone(), status_json(supi, s.notif_id.as_deref(), &changed)));
                }
            }
        }
        for (uri, body) in notify {
            let client = self.client.clone();
            tokio::spawn(async move {
                let url = format!("{}/notify", uri.trim_end_matches('/'));
                match client.post::<_, Value>(&url, &body).await {
                    Ok(_) => tracing::info!(%url, statuses = %body["statusInfos"], "policy counter status notified"),
                    Err(e) => tracing::warn!(%url, error = %e, "policy counter notification failed"),
                }
            });
        }
    }
}

/// `SpendingLimitStatus` (TS 29.594 §6.1.6.2.3).
fn status_json(supi: &str, notif_id: Option<&str>, statuses: &HashMap<String, String>) -> Value {
    let infos: serde_json::Map<String, Value> = statuses
        .iter()
        .map(|(id, status)| (id.clone(), json!({ "policyCounterId": id, "currentStatus": status })))
        .collect();
    let mut out = json!({ "supi": supi, "statusInfos": infos });
    if let Some(id) = notif_id {
        out["notifId"] = json!(id);
    }
    out
}

/// `POST /subscriptions` (TS 29.594 §5.2.2.2): the subscriber's counters'
/// status now, and changes later.
async fn subscribe(
    State(chf): State<Arc<Chf>>,
    headers: HeaderMap,
    uri: Uri,
    Json(context): Json<Value>,
) -> Result<Response, SbiError> {
    let supi = context["supi"].as_str().map(str::to_string).ok_or_else(|| {
        SbiError::new(Cause::MandatoryIeMissing, "SpendingLimitContext: no supi").with_invalid_param("/supi", "missing")
    })?;
    let notif_uri = context["notifUri"].as_str().map(str::to_string).ok_or_else(|| {
        SbiError::new(Cause::MandatoryIeMissing, "SpendingLimitContext: no notifUri")
            .with_invalid_param("/notifUri", "missing")
    })?;
    let counters = chf.counters(&context)?;
    let statuses = chf.statuses(&supi, &counters);
    let id = uuid::Uuid::new_v4().to_string();
    let notif_id = context["notifId"].as_str().map(str::to_string);
    let body = status_json(&supi, notif_id.as_deref(), &statuses);
    tracing::info!(%supi, ?statuses, subscription = %id, "spending limit subscription created");
    chf.subscriptions.lock().unwrap_or_else(|e| e.into_inner()).insert(
        id.clone(),
        Subscription {
            supi,
            counters,
            notif_uri,
            notif_id,
            last: statuses,
        },
    );
    let authority = uri
        .authority()
        .map(ToString::to_string)
        .or_else(|| headers.get(header::HOST)?.to_str().ok().map(str::to_string))
        .unwrap_or_default();
    let location = format!(
        "{}://{authority}{BASE_PATH}/subscriptions/{id}",
        corus_sbi::tls::scheme()
    );
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(body)).into_response())
}

/// `PUT /subscriptions/{id}` (§5.2.2.3): other counters.
async fn modify(
    State(chf): State<Arc<Chf>>,
    Path(id): Path<String>,
    Json(context): Json<Value>,
) -> Result<Json<Value>, SbiError> {
    let counters = chf.counters(&context)?;
    let mut subscriptions = chf.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
    let s = subscriptions.get_mut(&id).ok_or_else(|| not_found(&id))?;
    if let Some(uri) = context["notifUri"].as_str() {
        s.notif_uri = uri.to_string();
    }
    s.counters = counters;
    s.last = chf.statuses(&s.supi, &s.counters);
    Ok(Json(status_json(&s.supi, s.notif_id.as_deref(), &s.last)))
}

/// `DELETE /subscriptions/{id}` (§5.2.2.4).
async fn unsubscribe(State(chf): State<Arc<Chf>>, Path(id): Path<String>) -> Result<StatusCode, SbiError> {
    match chf.subscriptions.lock().unwrap_or_else(|e| e.into_inner()).remove(&id) {
        Some(s) => {
            tracing::info!(supi = %s.supi, subscription = %id, "spending limit subscription deleted");
            Ok(StatusCode::NO_CONTENT)
        }
        None => Err(not_found(&id)),
    }
}
