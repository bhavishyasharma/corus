//! `Npcf_PolicyAuthorization` (TS 29.514; TS 23.503 §6.1.3.1): an AF, or
//! the NEF for one, asks for QoS for its service data flows in a UE's PDU
//! session, named by the UE's IPv4 address (an application session
//! context, `/app-sessions`).
//!
//! Each media component's QoS comes from a QoS reference
//! (`qosReference`), which the PCF's configuration defines
//! (`[[qos-references]]`), or else from the component itself: its media
//! type, flow status and requested bandwidths (TS 29.513 §7.3.3,
//! [`crate::media`]). Its flows are in the media subcomponents
//! (`fDescs`). The PCF makes a PCC rule of each and adds them to the
//! session's SM policy ([`crate::smpolicy`]), which it notifies to the
//! SMF; deleting the context takes them away. When the PDU session ends,
//! the PCF tells the AF (`{notifUri}/terminate`, `TerminationInfo`).
//!
//! The AF changes the context with a JSON Merge Patch (PATCH), such as other
//! flows or another QoS reference; its PCC rules follow.
//!
//! Events (`evSubsc`): `SUCCESSFUL_RESOURCES_ALLOCATION` and
//! `FAILED_RESOURCES_ALLOCATION`. The PCF asks the SMF to report the
//! rules once allocated (`SUCC_RES_ALLO`), and tells the AF which media
//! components the SMF reports allocated, or could not enforce
//! (`{evSubsc.notifUri}/notify`, `EventsNotification`).
//!
//! P-CSCF restoration (`POST /app-sessions/pcscf-restoration`, TS 23.380
//! §5.8.5.2): a P-CSCF asked to reach a UE it has no binding for names
//! the UE's PDU session; the PCF tells its SMF (`pcscfRestIndication`),
//! which has the UE select another P-CSCF. No context is created.
//!
//! Application session contexts are kept in memory. Not yet: IPv6 and MAC
//! addresses, other events, and codec-specific bit rates.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use corus_sbi::{Cause, Json, SbiError, apply_merge_patch, without_nulls};
use corus_sbi_models::{AppSessionContext, AppSessionContextUpdateDataPatch, PcscfRestorationRequestData};
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::Pcf;
use corus_types::flow::FlowDirection;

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
    /// The events the AF subscribed to, and where it hears of them.
    events: Vec<String>,
    events_uri: Option<String>,
    /// The media component of each of its PCC rules.
    components: HashMap<String, u64>,
}

/// The events an `AppSessionContextReqData` subscribes to, and their
/// notification URI.
fn events(req: &Value) -> (Vec<String>, Option<String>) {
    let subscription = &req["evSubsc"];
    let events = subscription["events"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| e["event"].as_str().map(str::to_string))
        .collect();
    (events, subscription["notifUri"].as_str().map(str::to_string))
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
            &format!("{BASE_PATH}/app-sessions/pcscf-restoration"),
            post(pcscf_restoration),
        )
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

/// The PCC rules for the media components of `req` (`AppSessionContextReqData`),
/// and the media component of each.
fn rules(pcf: &Pcf, app_session: &str, req: &Value) -> Result<(Vec<PccDecision>, HashMap<String, u64>), SbiError> {
    let components = req["medComponents"]
        .as_object()
        .filter(|c| !c.is_empty())
        .ok_or_else(|| {
            SbiError::new(Cause::MandatoryIeMissing, "no media components")
                .with_invalid_param("/ascReqData/medComponents", "missing")
        })?;
    let report_allocation = events(req).0.iter().any(|e| e == "SUCCESSFUL_RESOURCES_ALLOCATION");
    let mut rules = Vec::new();
    let mut numbers = HashMap::new();
    for (key, component) in components {
        let at = format!("/ascReqData/medComponents/{key}");
        let n = component["medCompN"].as_u64().unwrap_or_default();
        // A removed component has no rule (TS 29.514 §4.2.3.2).
        if component["fStatus"] == "REMOVED" {
            continue;
        }
        let flows = crate::media::pcc_flows(component).map_err(|(path, e)| {
            SbiError::new(Cause::MandatoryIeIncorrect, format!("media component {n}: {e}"))
                .with_invalid_param(format!("{at}/{path}"), &e)
        })?;
        if flows.is_empty() {
            return Err(
                SbiError::new(Cause::MandatoryIeMissing, format!("media component {n} has no flows"))
                    .with_invalid_param(format!("{at}/medSubComps"), "missing"),
            );
        }
        let short: String = app_session.chars().take(8).collect();
        let id = format!("af-{short}-{n}");
        let (flows, directions): (Vec<String>, Vec<FlowDirection>) = flows.into_iter().unzip();
        let mut rule = match component["qosReference"].as_str() {
            Some(name) => {
                let reference = pcf
                    .config
                    .qos_references
                    .iter()
                    .find(|q| q.name == name)
                    .ok_or_else(|| not_authorized(format!("no QoS reference {name:?}")))?;
                reference.rule(&id, flows).decision(pcf.config.defaults.arp_priority)
            }
            None => {
                let media = &pcf.config.media;
                let derived = crate::media::derive(component, media);
                PccDecision {
                    id: id.clone(),
                    precedence: media.precedence,
                    flows,
                    eth_flows: Vec::new(),
                    direction: FlowDirection::Bidirectional,
                    flow_directions: Vec::new(),
                    five_qi: derived.five_qi,
                    arp_priority: media.arp_priority.unwrap_or(pcf.config.defaults.arp_priority),
                    mbr: derived.mbr,
                    gbr: derived.gbr,
                    gate: None,
                    report_allocation: false,
                }
            }
        };
        rule.flow_directions = directions;
        rule.gate = crate::media::gate(component);
        rule.report_allocation = report_allocation;
        numbers.insert(id, n);
        rules.push(rule);
    }
    Ok((rules, numbers))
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
    let (rules, components) = rules(&pcf, &id, req)?;
    let (events, events_uri) = events(req);
    let location = format!("{}{BASE_PATH}/app-sessions/{id}", crate::api_root(&headers, &uri));
    pcf.app_sessions.lock().insert(
        id.clone(),
        AppSession {
            context: context.clone(),
            sm_policy: sm_policy.clone(),
            notif_uri,
            location: location.clone(),
            events,
            events_uri,
            components,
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

/// `POST /app-sessions/pcscf-restoration` (TS 29.514, `PcscfRestoration`): the PDU
/// session of the UE at this IPv4 address (in this DNN, of this SUPI, if
/// given) gets `pcscfRestIndication` in an SM policy update to its SMF
/// (TS 29.512 §4.2.3.2). 204.
async fn pcscf_restoration(State(pcf): State<Arc<Pcf>>, Json(request): Json<Value>) -> Result<StatusCode, SbiError> {
    serde_json::from_value::<PcscfRestorationRequestData>(request.clone())
        .map_err(|e| crate::invalid("PcscfRestorationRequestData", &e))?;
    let Some(ipv4) = request["ueIpv4"].as_str() else {
        if request["ueIpv6"].is_string() {
            return Err(SbiError::new(
                Cause::Other(StatusCode::NOT_IMPLEMENTED, "UNSUPPORTED_UE_ADDRESS".into()),
                "only a UE's IPv4 address is supported",
            ));
        }
        return Err(
            SbiError::new(Cause::MandatoryIeMissing, "no ueIpv4 or ueIpv6").with_invalid_param("/ueIpv4", "missing")
        );
    };
    let found = crate::smpolicy::by_ipv4(&pcf, ipv4, request["dnn"].as_str()).filter(|(_, context)| {
        request["supi"]
            .as_str()
            .is_none_or(|supi| context["supi"].as_str() == Some(supi))
    });
    let Some((sm_policy, context)) = found else {
        return Err(SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "PDU_SESSION_NOT_AVAILABLE".into()),
            format!("no PDU session for {ipv4}"),
        ));
    };
    tracing::info!(
        supi = context["supi"].as_str().unwrap_or_default(),
        %ipv4,
        "P-CSCF restoration"
    );
    crate::smpolicy::indicate_pcscf_restoration(&pcf, &sm_policy).await;
    Ok(StatusCode::NO_CONTENT)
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
    let (rules, components) = rules(&pcf, &id, &context["ascReqData"])?;
    let (events, events_uri) = events(&context["ascReqData"]);
    match pcf.app_sessions.lock().get_mut(&id) {
        Some(s) => {
            s.context = context.clone();
            s.events = events;
            s.events_uri = events_uri;
            s.components = components;
        }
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

/// The SMF reported on PCC rules (`RuleReport`s): for each application
/// session with rules among them whose AF subscribed to the outcome,
/// `SUCCESSFUL_RESOURCES_ALLOCATION` for those `ACTIVE`,
/// `FAILED_RESOURCES_ALLOCATION` for those `INACTIVE`, by media component
/// (`{evSubsc.notifUri}/notify`, TS 29.514 §4.2.5.2).
pub(crate) async fn reported(pcf: &Pcf, reports: &[Value]) {
    let notifications: Vec<(String, String, Value)> = {
        let sessions = pcf.app_sessions.lock();
        sessions
            .iter()
            .filter_map(|(id, s)| {
                let uri = s.events_uri.as_ref()?;
                let mut by_status: HashMap<&str, Vec<u64>> = HashMap::new();
                for report in reports {
                    let status = report["ruleStatus"].as_str().unwrap_or_default();
                    for rule in report["pccRuleIds"].as_array().into_iter().flatten() {
                        if let Some(n) = rule.as_str().and_then(|r| s.components.get(r)) {
                            by_status.entry(status).or_default().push(*n);
                        }
                    }
                }
                let mut notification = json!({ "evSubsUri": format!("{}/events-subscription", s.location) });
                let mut events = Vec::new();
                for (status, event, field) in [
                    ("ACTIVE", "SUCCESSFUL_RESOURCES_ALLOCATION", "succResourcAllocReports"),
                    ("INACTIVE", "FAILED_RESOURCES_ALLOCATION", "failedResourcAllocReports"),
                ] {
                    let Some(numbers) = by_status.get(status).filter(|_| s.events.iter().any(|e| e == event)) else {
                        continue;
                    };
                    let flows: Vec<Value> = numbers.iter().map(|n| json!({ "medCompN": n })).collect();
                    notification[field] = json!([{ "mcResourcStatus": status, "flows": flows }]);
                    events.push(json!({ "event": event }));
                }
                if events.is_empty() {
                    return None;
                }
                notification["evNotifs"] = json!(events);
                let url = format!("{}/notify", uri.trim_end_matches('/'));
                Some((id.clone(), url, notification))
            })
            .collect()
    };
    for (id, url, notification) in notifications {
        match pcf.client.post::<_, Value>(&url, &notification).await {
            Ok(_) => tracing::info!(app_session = %id, events = %notification["evNotifs"], "AF notified"),
            Err(e) => tracing::warn!(app_session = %id, error = %e, "notifying the AF of events failed"),
        }
    }
}
