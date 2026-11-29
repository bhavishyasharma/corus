//! `Npcf_SMPolicyControl` (TS 29.512): an SM policy association per PDU
//! session, created by the SMF at establishment, updated, and deleted at
//! release. The decision is a session rule (TS 29.512 §5.6.2.7): the
//! authorised Session-AMBR and default QoS.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use corus_sbi::{Cause, Json, SbiError};
use http::{HeaderMap, StatusCode, Uri, header};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::Pcf;
use crate::policy::{self, Ambr, AmbrJson, DefaultQos, SessionDecision, SessionRequest};

pub const BASE_PATH: &str = "/npcf-smpolicycontrol/v1";

/// The session rule's ID in every decision.
const SESSION_RULE: &str = "session-rule-1";

/// `SmPolicyContextData` (TS 29.512 §5.6.2.2): the fields the PCF uses.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmPolicyContextData {
    pub supi: String,
    pub pdu_session_id: u8,
    pub pdu_session_type: String,
    pub dnn: String,
    pub notification_uri: String,
    pub slice_info: Snssai,
    #[serde(default)]
    pub subs_sess_ambr: Option<AmbrJson>,
    #[serde(default)]
    pub subs_def_qos: Option<SubscribedDefaultQos>,
    #[serde(default)]
    pub supp_feat: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Snssai {
    pub sst: u8,
    #[serde(default)]
    pub sd: Option<String>,
}

/// `SubscribedDefaultQos` (TS 29.571 §5.5.4.4).
#[derive(Debug, Clone, Deserialize)]
pub struct SubscribedDefaultQos {
    #[serde(rename = "5qi")]
    pub five_qi: u8,
    pub arp: Arp,
}

/// `Arp` (TS 29.571 §5.5.4.1).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Arp {
    pub priority_level: Option<u8>,
    #[serde(default)]
    pub preempt_cap: Option<String>,
    #[serde(default)]
    pub preempt_vuln: Option<String>,
}

impl SmPolicyContextData {
    fn request(&self) -> SessionRequest {
        SessionRequest {
            dnn: self.dnn.clone(),
            sst: self.slice_info.sst,
            sd: self.slice_info.sd.clone(),
            subscribed_ambr: self.subs_sess_ambr.as_ref().and_then(Ambr::from_json),
            subscribed_qos: self.subs_def_qos.as_ref().map(|q| DefaultQos {
                five_qi: q.five_qi,
                arp_priority: q.arp.priority_level.unwrap_or(8),
                preempt_cap: q.arp.preempt_cap.as_deref() == Some("MAY_PREEMPT"),
                preempt_vuln: q.arp.preempt_vuln.as_deref() == Some("PREEMPTABLE"),
            }),
            categories: Vec::new(),
        }
    }
}

/// `SmPolicyUpdateContextData` (TS 29.512 §5.6.2.4): new subscribed values,
/// if they changed.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SmPolicyUpdateContextData {
    #[serde(default)]
    subs_sess_ambr: Option<AmbrJson>,
    #[serde(default)]
    subs_def_qos: Option<SubscribedDefaultQos>,
}

/// An SM policy association.
#[derive(Debug, Clone)]
struct Association {
    context: Value,
    request: SessionRequest,
    decision: Value,
}

#[derive(Debug, Default)]
pub struct Associations(Mutex<HashMap<String, Association>>);

impl Associations {
    pub fn count(&self) -> usize {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// `SmPolicyDecision` (TS 29.512 §5.6.2.4) with one session rule.
fn decision_json(d: &SessionDecision, supp_feat: bool) -> Value {
    let mut decision = json!({
        "sessRules": {
            SESSION_RULE: {
                "sessRuleId": SESSION_RULE,
                "authSessAmbr": d.ambr.to_json(),
                "authDefQos": {
                    "5qi": d.qos.five_qi,
                    "arp": {
                        "priorityLevel": d.qos.arp_priority,
                        "preemptCap": if d.qos.preempt_cap { "MAY_PREEMPT" } else { "NOT_PREEMPT" },
                        "preemptVuln": if d.qos.preempt_vuln { "PREEMPTABLE" } else { "NOT_PREEMPTABLE" },
                    },
                },
            },
        },
    });
    // No optional features are supported (TS 29.512 §5.8).
    if supp_feat {
        decision["suppFeat"] = json!("0");
    }
    decision
}

pub fn router(pcf: Arc<Pcf>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/sm-policies"), post(create))
        .route(&format!("{BASE_PATH}/sm-policies/{{smPolicyId}}"), get(read))
        .route(&format!("{BASE_PATH}/sm-policies/{{smPolicyId}}/update"), post(update))
        .route(&format!("{BASE_PATH}/sm-policies/{{smPolicyId}}/delete"), post(delete))
        .with_state(pcf)
}

fn not_found(id: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "POLICY_CONTEXT_DENIED".into()),
        format!("no SM policy association {id}"),
    )
}

/// `POST /sm-policies` (TS 29.512 §4.2.2): create the association.
async fn create(
    State(pcf): State<Arc<Pcf>>,
    headers: HeaderMap,
    uri: Uri,
    Json(context): Json<Value>,
) -> Result<Response, SbiError> {
    let data: SmPolicyContextData =
        serde_json::from_value(context.clone()).map_err(|e| crate::invalid("SmPolicyContextData", &e))?;
    let mut request = data.request();
    if let Some(udr) = &pcf.udr {
        request.categories = udr
            .sm_categories(&data.supi, request.sst, request.sd.as_deref(), &request.dnn)
            .await;
    }
    let d = policy::session(&pcf.config, &request);
    let decision = decision_json(&d, data.supp_feat.is_some());
    let id = uuid::Uuid::new_v4().to_string();
    tracing::info!(
        supi = %data.supi,
        psi = data.pdu_session_id,
        dnn = %data.dnn,
        categories = ?request.categories,
        sess_ambr_ul = d.ambr.uplink,
        sess_ambr_dl = d.ambr.downlink,
        five_qi = d.qos.five_qi,
        "SM policy association created"
    );
    pcf.sm_policies.0.lock().unwrap_or_else(|e| e.into_inner()).insert(
        id.clone(),
        Association {
            context,
            request,
            decision: decision.clone(),
        },
    );
    let location = format!("{}{BASE_PATH}/sm-policies/{id}", crate::api_root(&headers, &uri));
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(decision)).into_response())
}

/// `GET /sm-policies/{id}`: `SmPolicyControl`, the context and the decision.
async fn read(State(pcf): State<Arc<Pcf>>, Path(id): Path<String>) -> Result<Json<Value>, SbiError> {
    let associations = pcf.sm_policies.0.lock().unwrap_or_else(|e| e.into_inner());
    let a = associations.get(&id).ok_or_else(|| not_found(&id))?;
    Ok(Json(json!({ "context": a.context, "policy": a.decision })))
}

/// `POST /sm-policies/{id}/update` (TS 29.512 §4.2.4): the decision for
/// the changed subscription.
async fn update(
    State(pcf): State<Arc<Pcf>>,
    Path(id): Path<String>,
    Json(data): Json<Value>,
) -> Result<Json<Value>, SbiError> {
    let data: SmPolicyUpdateContextData =
        serde_json::from_value(data).map_err(|e| crate::invalid("SmPolicyUpdateContextData", &e))?;
    let mut associations = pcf.sm_policies.0.lock().unwrap_or_else(|e| e.into_inner());
    let a = associations.get_mut(&id).ok_or_else(|| not_found(&id))?;
    if let Some(ambr) = data.subs_sess_ambr.as_ref().and_then(Ambr::from_json) {
        a.request.subscribed_ambr = Some(ambr);
    }
    if let Some(q) = &data.subs_def_qos {
        a.request.subscribed_qos = Some(DefaultQos {
            five_qi: q.five_qi,
            arp_priority: q.arp.priority_level.unwrap_or(8),
            preempt_cap: q.arp.preempt_cap.as_deref() == Some("MAY_PREEMPT"),
            preempt_vuln: q.arp.preempt_vuln.as_deref() == Some("PREEMPTABLE"),
        });
    }
    let d = policy::session(&pcf.config, &a.request);
    a.decision = decision_json(&d, a.decision.get("suppFeat").is_some());
    Ok(Json(a.decision.clone()))
}

/// `POST /sm-policies/{id}/delete` (TS 29.512 §4.2.5).
async fn delete(State(pcf): State<Arc<Pcf>>, Path(id): Path<String>) -> Result<StatusCode, SbiError> {
    let removed = pcf.sm_policies.0.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
    match removed {
        Some(a) => {
            tracing::info!(
                supi = a.context["supi"].as_str().unwrap_or(""),
                "SM policy association deleted"
            );
            Ok(StatusCode::NO_CONTENT)
        }
        None => Err(not_found(&id)),
    }
}
