//! `Npcf_PolicyAuthorization` (TS 29.514; TS 23.503 §6.1.3.1): an AF, or
//! the NEF for one, asks for QoS for its service data flows in a UE's PDU
//! session, named by the UE's IPv4 address (an application session
//! context, `/app-sessions`).
//!
//! Each media component names a QoS reference (`qosReference`), which the
//! PCF's configuration defines (`[[qos-references]]`), and its flows in the
//! media subcomponents (`fDescs`). The PCF makes a PCC rule of each and adds
//! them to the session's SM policy ([`crate::smpolicy`]), which it notifies
//! to the SMF; deleting the context takes them away. When the PDU session
//! ends, the PCF tells the AF (`{notifUri}/terminate`, `TerminationInfo`).
//!
//! The AF changes the context with a JSON Merge Patch (PATCH), such as other
//! flows or another QoS reference; its PCC rules follow.
//!
//! Application session contexts are kept in memory. Not yet: IPv6 and MAC
//! addresses, bandwidth from `marBwUl`/`marBwDl` without a QoS reference,
//! event subscriptions, and media types.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use corus_sbi::{Cause, Json, SbiError, apply_merge_patch, without_nulls};
use corus_sbi_models::{AppSessionContext, AppSessionContextUpdateDataPatch};
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::Pcf;
use crate::policy::PccDecision;

pub const BASE_PATH: &str = "/npcf-policyauthorization/v1";

/// An application session context.
#[derive(Debug, Clone)]
struct AppSession {
    /// As the AF created it.
    context: Value,
    /// The SM policy association its PCC rules are in.
    sm_policy: String,
    /// Where the AF is notified.
    notif_uri: String,
    location: String,
}

#[derive(Debug, Default)]
pub struct AppSessions(Mutex<HashMap<String, AppSession>>);

impl AppSessions {
    pub fn count(&self) -> usize {
        self.lock().len()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, AppSession>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub fn router(pcf: Arc<Pcf>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/app-sessions"), post(create))
        .route(
            &format!("{BASE_PATH}/app-sessions/{{appSessionId}}"),
            get(read).patch(modify),
        )
        .route(
            &format!("{BASE_PATH}/app-sessions/{{appSessionId}}/delete"),
            post(delete),
        )
        .with_state(pcf)
}

fn not_found(id: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "APPLICATION_SESSION_CONTEXT_NOT_FOUND".into()),
        format!("no application session context {id}"),
    )
}

fn not_authorized(detail: String) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::FORBIDDEN, "REQUESTED_SERVICE_NOT_AUTHORIZED".into()),
        detail,
    )
}

/// The PCC rules for the media components of `req` (`AppSessionContextReqData`).
fn rules(pcf: &Pcf, app_session: &str, req: &Value) -> Result<Vec<PccDecision>, SbiError> {
    let components = req["medComponents"]
        .as_object()
        .filter(|c| !c.is_empty())
        .ok_or_else(|| {
            SbiError::new(Cause::MandatoryIeMissing, "no media components")
                .with_invalid_param("/ascReqData/medComponents", "missing")
        })?;
    let mut rules = Vec::new();
    for (key, component) in components {
        let at = format!("/ascReqData/medComponents/{key}");
        let n = component["medCompN"].as_u64().unwrap_or_default();
        let name = component["qosReference"]
            .as_str()
            .ok_or_else(|| not_authorized(format!("media component {n}: only QoS by qosReference is supported")))?;
        let reference = pcf
            .config
            .qos_references
            .iter()
            .find(|q| q.name == name)
            .ok_or_else(|| not_authorized(format!("no QoS reference {name:?}")))?;
        let mut flows = Vec::new();
        for (sub, subcomponent) in component["medSubComps"].as_object().into_iter().flatten() {
            for (i, f) in subcomponent["fDescs"].as_array().into_iter().flatten().enumerate() {
                let f = f.as_str().unwrap_or_default();
                let checked = f
                    .parse::<corus_types::flow::FlowDescription>()
                    .and_then(|flow| flow.datapath_supported());
                if let Err(e) = checked {
                    return Err(SbiError::new(Cause::MandatoryIeIncorrect, format!("flow {f:?}: {e}"))
                        .with_invalid_param(format!("{at}/medSubComps/{sub}/fDescs/{i}"), &e));
                }
                flows.push(f.to_string());
            }
        }
        if flows.is_empty() {
            return Err(
                SbiError::new(Cause::MandatoryIeMissing, format!("media component {n} has no flows"))
                    .with_invalid_param(format!("{at}/medSubComps"), "missing"),
            );
        }
        let short: String = app_session.chars().take(8).collect();
        let rule = reference.rule(&format!("af-{short}-{n}"), flows);
        rules.push(rule.decision(pcf.config.defaults.arp_priority));
    }
    Ok(rules)
}

/// `POST /app-sessions` (TS 29.514 §4.2.2): 201 with the context.
async fn create(
    State(pcf): State<Arc<Pcf>>,
    headers: HeaderMap,
    uri: Uri,
    Json(context): Json<Value>,
) -> Result<Response, SbiError> {
    serde_json::from_value::<AppSessionContext>(context.clone())
        .map_err(|e| crate::invalid("AppSessionContext", &e))?;
    let req = &context["ascReqData"];
    if !req.is_object() {
        return Err(
            SbiError::new(Cause::MandatoryIeMissing, "no ascReqData").with_invalid_param("/ascReqData", "missing")
        );
    }
    let notif_uri = req["notifUri"].as_str().unwrap_or_default().to_string();
    let Some(ipv4) = req["ueIpv4"].as_str() else {
        return Err(SbiError::new(
            Cause::Other(StatusCode::NOT_IMPLEMENTED, "UNSUPPORTED_UE_ADDRESS".into()),
            "only a UE's IPv4 address is supported",
        ));
    };
    let Some((sm_policy, sm_context)) = crate::smpolicy::by_ipv4(&pcf, ipv4, req["dnn"].as_str()) else {
        return Err(SbiError::new(
            Cause::Other(StatusCode::INTERNAL_SERVER_ERROR, "PDU_SESSION_NOT_AVAILABLE".into()),
            format!("no PDU session for {ipv4}"),
        ));
    };
    let id = uuid::Uuid::new_v4().to_string();
    let rules = rules(&pcf, &id, req)?;
    let location = format!("{}{BASE_PATH}/app-sessions/{id}", crate::api_root(&headers, &uri));
    pcf.app_sessions.lock().insert(
        id.clone(),
        AppSession {
            context: context.clone(),
            sm_policy: sm_policy.clone(),
            notif_uri,
            location: location.clone(),
        },
    );
    tracing::info!(
        app_session = %id,
        supi = sm_context["supi"].as_str().unwrap_or_default(),
        %ipv4,
        rules = ?rules.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
        "application session authorised"
    );
    if !crate::smpolicy::set_af_rules(&pcf, &sm_policy, &id, Some(rules)).await {
        pcf.app_sessions.lock().remove(&id);
        return Err(SbiError::new(
            Cause::Other(StatusCode::INTERNAL_SERVER_ERROR, "PDU_SESSION_NOT_AVAILABLE".into()),
            format!("the PDU session for {ipv4} ended"),
        ));
    }
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(context)).into_response())
}

/// `GET /app-sessions/{id}`.
async fn read(State(pcf): State<Arc<Pcf>>, Path(id): Path<String>) -> Result<Json<Value>, SbiError> {
    pcf.app_sessions
        .lock()
        .get(&id)
        .map(|s| Json(s.context.clone()))
        .ok_or_else(|| not_found(&id))
}

/// `PATCH /app-sessions/{id}` (§4.2.3): an `AppSessionContextUpdateDataPatch`,
/// a JSON Merge Patch of the request data, such as new media components;
/// the session's PCC rules follow. 200 with the context.
async fn modify(
    State(pcf): State<Arc<Pcf>>,
    Path(id): Path<String>,
    Json(patch): Json<Value>,
) -> Result<Json<Value>, SbiError> {
    serde_json::from_value::<AppSessionContextUpdateDataPatch>(without_nulls(&patch))
        .map_err(|e| crate::invalid("AppSessionContextUpdateDataPatch", &e))?;
    let (current, sm_policy) = pcf
        .app_sessions
        .lock()
        .get(&id)
        .map(|s| (s.context.clone(), s.sm_policy.clone()))
        .ok_or_else(|| not_found(&id))?;
    let mut context = current;
    if let Some(update) = patch.get("ascReqData") {
        context["ascReqData"] = apply_merge_patch(&context["ascReqData"], update)?;
    }
    serde_json::from_value::<AppSessionContext>(context.clone())
        .map_err(|e| crate::invalid("AppSessionContext", &e))?;
    let rules = rules(&pcf, &id, &context["ascReqData"])?;
    match pcf.app_sessions.lock().get_mut(&id) {
        Some(s) => s.context = context.clone(),
        None => return Err(not_found(&id)),
    }
    tracing::info!(
        app_session = %id,
        rules = ?rules.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
        "application session modified"
    );
    crate::smpolicy::set_af_rules(&pcf, &sm_policy, &id, Some(rules)).await;
    Ok(Json(context))
}

/// `POST /app-sessions/{id}/delete` (§4.2.4): its PCC rules go.
async fn delete(State(pcf): State<Arc<Pcf>>, Path(id): Path<String>) -> Result<StatusCode, SbiError> {
    let session = pcf.app_sessions.lock().remove(&id).ok_or_else(|| not_found(&id))?;
    crate::smpolicy::set_af_rules(&pcf, &session.sm_policy, &id, None).await;
    tracing::info!(app_session = %id, "application session deleted");
    Ok(StatusCode::NO_CONTENT)
}

/// The PDU session of these application sessions ended: they go, and each
/// AF is told (`{notifUri}/terminate`, TS 29.514 §4.2.5.3).
pub(crate) async fn terminated<'a>(pcf: &Pcf, ids: impl Iterator<Item = &'a String>) {
    let ended: Vec<(String, AppSession)> = {
        let mut sessions = pcf.app_sessions.lock();
        ids.filter_map(|id| Some((id.clone(), sessions.remove(id)?))).collect()
    };
    for (id, session) in ended {
        let info = json!({ "termCause": "PDU_SESSION_TERMINATION", "resUri": session.location });
        let url = format!("{}/terminate", session.notif_uri.trim_end_matches('/'));
        match pcf.client.post::<_, Value>(&url, &info).await {
            Ok(_) => tracing::info!(app_session = %id, "application session terminated"),
            Err(e) => tracing::warn!(app_session = %id, error = %e, "notifying the AF of the termination failed"),
        }
    }
}
