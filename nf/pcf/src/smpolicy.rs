//! `Npcf_SMPolicyControl` (TS 29.512): an SM policy association per PDU
//! session, created by the SMF at establishment, updated, and deleted at
//! release. The decision is a session rule (TS 29.512 §5.6.2.7): the
//! authorised Session-AMBR and default QoS; and the PCC rules that apply
//! (§5.6.2.6), each with its QoS data (§5.6.2.8), `qos-{rule}`. When the UE's SM policy data
//! changes and the decision with it, the PCF notifies the SMF
//! (`UpdateNotify`, TS 29.512 §4.2.3), as it does when an AF adds or
//! removes PCC rules for the session ([`crate::authorization`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use corus_sbi::{Cause, Json, SbiError};
use corus_types::flow::FlowDirection;
use http::{HeaderMap, StatusCode, Uri, header};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::policy::{self, Ambr, AmbrJson, DefaultQos, PccDecision, SessionDecision, SessionRequest};
use crate::{CALLBACK, Pcf};

pub const BASE_PATH: &str = "/npcf-smpolicycontrol/v1";

/// Where the CHF notifies changes of policy counter status.
const SPENDING_CALLBACK: &str = "/npcf-callback/v1/spending-limit";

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
            counters: Default::default(),
            ethernet: self.pdu_session_type == "ETHERNET",
        }
    }
}

/// `SmPolicyUpdateContextData` (TS 29.512 §5.6.2.4): new subscribed values,
/// if they changed.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SmPolicyUpdateContextData {
    #[serde(default)]
    rep_policy_ctrl_req_triggers: Vec<String>,
    #[serde(default)]
    ue_init_res_req: Option<Value>,
    #[serde(default)]
    subs_sess_ambr: Option<AmbrJson>,
    #[serde(default)]
    subs_def_qos: Option<SubscribedDefaultQos>,
    /// A MAC address detected behind the UE of an Ethernet session, or no
    /// longer used (`UE_MAC_CH`).
    #[serde(default)]
    ue_mac: Option<String>,
    #[serde(default)]
    rel_ue_mac: Option<String>,
    /// PCC rules enforced or not (`RuleReport`).
    #[serde(default)]
    rule_reports: Vec<Value>,
}

/// An SM policy association.
#[derive(Debug, Clone)]
struct Association {
    context: Value,
    request: SessionRequest,
    decision: Value,
    /// The association's URI, for notifications.
    location: String,
    /// The subscription to the UE's SM policy data at the UDR.
    subscription: Option<String>,
    /// The subscription to the UE's policy counters at the CHF.
    spending: Option<String>,
    /// The session's binding at the BSF.
    binding: Option<String>,
    /// PCC rules from AFs, by application session ID.
    af_rules: BTreeMap<String, Vec<PccDecision>>,
    /// PCC rules the UE asked for (RES_MO_RE), by ID.
    ue_rules: BTreeMap<String, PccDecision>,
    next_ue_rule: u32,
    /// For an Ethernet session, the MAC addresses the SMF reported behind
    /// the UE (`UE_MAC_CH`).
    ue_macs: BTreeSet<String>,
}

impl Association {
    /// The decision: the operator's rules, and the AFs' PCC rules.
    fn decide(&self, pcf: &Pcf) -> Value {
        let mut d = policy::session(&pcf.config, &self.request);
        d.pcc.extend(self.af_rules.values().flatten().cloned());
        d.pcc.extend(self.ue_rules.values().cloned());
        with_triggers(
            decision_json(&d, self.decision.get("suppFeat").is_some(), &pcf.config),
            &self.context,
        )
    }
}

/// The policy control request triggers (TS 29.512 §5.6.3.6) of a decision
/// for the session `context` describes: an Ethernet session's MAC
/// addresses (`UE_MAC_CH`).
fn with_triggers(mut decision: Value, context: &Value) -> Value {
    if context["pduSessionType"] == "ETHERNET" {
        match decision["policyCtrlReqTriggers"].as_array_mut() {
            Some(triggers) => triggers.push(json!("UE_MAC_CH")),
            None => decision["policyCtrlReqTriggers"] = json!(["UE_MAC_CH"]),
        }
    }
    decision
}

#[derive(Debug, Default)]
pub struct Associations(Mutex<HashMap<String, Association>>);

impl Associations {
    pub fn count(&self) -> usize {
        self.lock().len()
    }

    /// The MAC addresses reported behind the UE of association `id`'s
    /// Ethernet session (`UE_MAC_CH`).
    pub fn ue_macs(&self, id: &str) -> Option<Vec<String>> {
        Some(self.lock().get(id)?.ue_macs.iter().cloned().collect())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Association>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The ID of a PCC rule's QoS data.
fn qos_id(rule: &str) -> String {
    format!("qos-{rule}")
}

fn arp_json(priority: u8, preempt_cap: bool, preempt_vuln: bool) -> Value {
    json!({
        "priorityLevel": priority,
        "preemptCap": if preempt_cap { "MAY_PREEMPT" } else { "NOT_PREEMPT" },
        "preemptVuln": if preempt_vuln { "PREEMPTABLE" } else { "NOT_PREEMPTABLE" },
    })
}

/// An `EthFlowDescription` (TS 29.514 §5.6.2.17): the peer's MAC address
/// is the destination of uplink frames and the source of the others; the
/// VLAN tag is a C-TAG's Tag Control Information, VID with PCP and DEI 0.
fn eth_flow_description(f: &crate::config::EthFlowConfig, direction: FlowDirection) -> Value {
    let mut e = json!({ "ethType": f.eth_type.trim_start_matches("0x").to_ascii_uppercase() });
    if let Some(mac) = &f.peer_mac {
        let field = if direction == FlowDirection::Uplink {
            "destMacAddr"
        } else {
            "sourceMacAddr"
        };
        e[field] = json!(mac.to_ascii_lowercase());
    }
    if let Some(vid) = f.vlan_id {
        e["vlanTags"] = json!([format!("{vid:04X}")]);
    }
    e
}

/// `SmPolicyDecision` (TS 29.512 §5.6.2.4) with one session rule and the
/// PCC rules.
fn decision_json(d: &SessionDecision, supp_feat: bool, config: &crate::config::Config) -> Value {
    let mut decision = json!({
        "sessRules": {
            SESSION_RULE: {
                "sessRuleId": SESSION_RULE,
                "authSessAmbr": d.ambr.to_json(),
                "authDefQos": {
                    "5qi": d.qos.five_qi,
                    "arp": arp_json(d.qos.arp_priority, d.qos.preempt_cap, d.qos.preempt_vuln),
                },
            },
        },
    });
    if !d.pcc.is_empty() {
        let mut rules = serde_json::Map::new();
        let mut qos = serde_json::Map::new();
        let mut traffic = serde_json::Map::new();
        for p in &d.pcc {
            let qid = qos_id(&p.id);
            let mut flows: Vec<Value> = p
                .flows
                .iter()
                .enumerate()
                .map(|(i, f)| {
                    let direction = p.flow_directions.get(i).copied().unwrap_or(p.direction);
                    json!({ "flowDescription": f, "flowDirection": direction.as_str() })
                })
                .collect();
            flows.extend(p.eth_flows.iter().map(|f| {
                json!({ "ethFlowDescription": eth_flow_description(f, p.direction), "flowDirection": p.direction.as_str() })
            }));
            let mut rule = json!({
                "pccRuleId": p.id,
                "flowInfos": flows,
                "precedence": p.precedence,
                "refQosData": [qid],
            });
            if let Some(status) = p.gate {
                let tc = format!("tc-{}", p.id);
                rule["refTcData"] = json!([tc]);
                traffic.insert(tc.clone(), json!({ "tcId": tc, "flowStatus": status }));
            }
            rules.insert(p.id.clone(), rule);
            let mut q = json!({
                "qosId": qid,
                "5qi": p.five_qi,
                "arp": arp_json(p.arp_priority, false, false),
            });
            if let Some(m) = p.mbr {
                q["maxbrUl"] = json!(corus_sbi::bitrate::format(m.uplink));
                q["maxbrDl"] = json!(corus_sbi::bitrate::format(m.downlink));
            }
            if let Some(g) = p.gbr {
                q["gbrUl"] = json!(corus_sbi::bitrate::format(g.uplink));
                q["gbrDl"] = json!(corus_sbi::bitrate::format(g.downlink));
            }
            qos.insert(qid, q);
        }
        decision["pccRules"] = Value::Object(rules);
        decision["qosDecs"] = Value::Object(qos);
        if !traffic.is_empty() {
            decision["traffContDecs"] = Value::Object(traffic);
        }
    }
    let mut triggers = Vec::new();
    // The UE may ask for QoS (TS 29.512).
    if !config.ue_requests.five_qis.is_empty() {
        triggers.push("RES_MO_RE");
    }
    // AFs that asked to hear when their resources are allocated.
    let reported: Vec<&str> = d
        .pcc
        .iter()
        .filter(|p| p.report_allocation)
        .map(|p| p.id.as_str())
        .collect();
    if !reported.is_empty() {
        triggers.push("SUCC_RES_ALLO");
        decision["lastReqRuleData"] = json!([{ "refPccRuleIds": reported, "reqData": ["SUCC_RES_ALLO"] }]);
    }
    if !triggers.is_empty() {
        decision["policyCtrlReqTriggers"] = json!(triggers);
    }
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
        .route(&format!("{CALLBACK}/sm/{{smPolicyId}}"), post(policy_data_changed))
        .route(
            &format!("{SPENDING_CALLBACK}/sm/{{smPolicyId}}/notify"),
            post(counters_changed),
        )
        .route(
            &format!("{SPENDING_CALLBACK}/sm/{{smPolicyId}}/terminate"),
            post(counters_terminated),
        )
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
    let id = uuid::Uuid::new_v4().to_string();
    let mut subscription = None;
    if let Some(udr) = &pcf.udr {
        let notify = format!("{}{CALLBACK}/sm/{id}", pcf.api_root);
        subscription = udr.subscribe(&data.supi, "sm-data", &notify).await;
        request.categories = udr
            .sm_categories(&data.supi, request.sst, request.sd.as_deref(), &request.dnn)
            .await;
    }
    let mut spending = None;
    let counters = crate::chf::counters_used(&pcf);
    if !counters.is_empty() {
        let notify = format!("{}{SPENDING_CALLBACK}/sm/{id}", pcf.api_root);
        if let Some((location, statuses)) = crate::chf::subscribe(&pcf, &data.supi, &counters, &notify).await {
            spending = Some(location);
            request.counters = statuses;
        }
    }
    let d = policy::session(&pcf.config, &request);
    let decision = with_triggers(decision_json(&d, data.supp_feat.is_some(), &pcf.config), &context);
    tracing::info!(
        supi = %data.supi,
        psi = data.pdu_session_id,
        dnn = %data.dnn,
        categories = ?request.categories,
        counters = ?request.counters,
        sess_ambr_ul = d.ambr.uplink,
        sess_ambr_dl = d.ambr.downlink,
        five_qi = d.qos.five_qi,
        "SM policy association created"
    );
    let binding = match crate::bsf::binding(&pcf, &context) {
        Some(b) => crate::bsf::register(&pcf, &b).await,
        None => None,
    };
    let location = format!("{}{BASE_PATH}/sm-policies/{id}", crate::api_root(&headers, &uri));
    pcf.sm_policies.lock().insert(
        id,
        Association {
            context,
            request,
            decision: decision.clone(),
            location: location.clone(),
            subscription,
            spending,
            binding,
            af_rules: BTreeMap::new(),
            ue_rules: BTreeMap::new(),
            next_ue_rule: 1,
            ue_macs: BTreeSet::new(),
        },
    );
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(decision)).into_response())
}

/// `GET /sm-policies/{id}`: `SmPolicyControl`, the context and the decision.
async fn read(State(pcf): State<Arc<Pcf>>, Path(id): Path<String>) -> Result<Json<Value>, SbiError> {
    let associations = pcf.sm_policies.lock();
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
    // The SMF's reports on PCC rules: the AFs whose rules they are may
    // want to hear (TS 29.514 §4.2.5.2).
    if !data.rule_reports.is_empty() {
        let reports = data.rule_reports.clone();
        let pcf = pcf.clone();
        tokio::spawn(async move { crate::authorization::reported(&pcf, &reports).await });
    }
    let mut associations = pcf.sm_policies.lock();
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
    let supi = a.context["supi"].as_str().unwrap_or_default().to_string();
    if let Some(mac) = data.ue_mac {
        tracing::info!(%supi, %mac, "MAC address behind the UE");
        a.ue_macs.insert(mac.to_lowercase());
    }
    if let Some(mac) = data.rel_ue_mac {
        tracing::info!(%supi, %mac, "MAC address no longer behind the UE");
        a.ue_macs.remove(&mac.to_lowercase());
    }
    if data.rep_policy_ctrl_req_triggers.iter().any(|t| t == "RES_MO_RE")
        && let Some(request) = &data.ue_init_res_req
    {
        a.ue_requested(&pcf.config.ue_requests, request);
    }
    let new = a.decide(&pcf);
    let old = std::mem::replace(&mut a.decision, new);
    Ok(Json(removals(&old, a.decision.clone())))
}

impl Association {
    /// A UE's request for QoS (`UeInitiatedResourceRequest`, TS 29.512): a
    /// new PCC rule for its packet filters, if the 5QI is one a UE may ask
    /// for (and a GBR one within the limit); a rule it asked for before
    /// removed, or modified (packet filters added, replaced or deleted, or
    /// a new precedence or QoS, authorised alike). What is not granted
    /// changes nothing.
    fn ue_requested(&mut self, allowed: &crate::config::UeRequestConfig, request: &Value) {
        let supi = self.context["supi"].as_str().unwrap_or("").to_string();
        // TS 29.512's OpenAPI spells two operations with a stray space.
        let op = request["ruleOp"].as_str().map(|o| o.replace(' ', ""));
        let precedence = request["precedence"]
            .as_u64()
            .and_then(|p| u8::try_from(p).ok())
            .filter(|p| (1..=254).contains(p));
        if op.as_deref() == Some("CREATE_PCC_RULE") {
            let Some((five_qi, gbr)) = authorised(&supi, allowed, &request["reqQos"]) else {
                return;
            };
            let Some((flows, directions)) = packet_filters(&supi, request) else {
                return;
            };
            let id = format!("ue-{}", self.next_ue_rule);
            self.next_ue_rule += 1;
            tracing::info!(%supi, rule = %id, five_qi, "UE-requested QoS authorised");
            self.ue_rules.insert(
                id.clone(),
                PccDecision {
                    id,
                    precedence: precedence.unwrap_or(100),
                    flows,
                    direction: corus_types::flow::FlowDirection::Bidirectional,
                    flow_directions: directions,
                    eth_flows: Vec::new(),
                    five_qi,
                    arp_priority: allowed.arp_priority.unwrap_or(8),
                    mbr: gbr,
                    gbr,
                    gate: None,
                    report_allocation: false,
                },
            );
            return;
        }
        let id = request["pccRuleId"].as_str().unwrap_or_default();
        let Some(rule) = self.ue_rules.get(id) else {
            tracing::info!(%supi, rule = %id, op = ?op, "UE-requested operation on a rule it did not ask for");
            return;
        };
        let mut rule = rule.clone();
        match op.as_deref() {
            Some("DELETE_PCC_RULE") => {
                self.ue_rules.remove(id);
                tracing::info!(%supi, rule = %id, "UE-requested PCC rule removed");
                return;
            }
            Some("MODIFY_PCC_RULE_AND_ADD_PACKET_FILTERS") => {
                let Some((flows, directions)) = packet_filters(&supi, request) else {
                    return;
                };
                rule.flow_directions = rule.directions();
                rule.flows.extend(flows);
                rule.flow_directions.extend(directions);
            }
            Some("MODIFY_PCC_RULE_AND_REPLACE_PACKET_FILTERS") => {
                let Some((flows, directions)) = packet_filters(&supi, request) else {
                    return;
                };
                rule.flows = flows;
                rule.flow_directions = directions;
            }
            Some("MODIFY_PCC_RULE_AND_DELETE_PACKET_FILTERS") => {
                let Some((gone, _)) = packet_filters(&supi, request) else {
                    return;
                };
                let gone: Vec<corus_types::flow::FlowDescription> =
                    gone.iter().filter_map(|f| f.parse().ok()).collect();
                let directions = rule.directions();
                let (flows, directions): (Vec<String>, Vec<_>) = rule
                    .flows
                    .iter()
                    .cloned()
                    .zip(directions)
                    .filter(|(f, _)| f.parse().map_or(true, |f| !gone.contains(&f)))
                    .unzip();
                if flows.is_empty() || flows.len() == rule.flows.len() {
                    tracing::info!(%supi, rule = %id, "UE-requested packet filter deletion refused");
                    return;
                }
                rule.flows = flows;
                rule.flow_directions = directions;
            }
            Some("MODIFY_PCC_RULE_WITHOUT_MODIFY_PACKET_FILTERS") => {}
            other => {
                tracing::info!(%supi, op = ?other, "UE-requested rule operation not supported");
                return;
            }
        }
        if request["reqQos"].is_object() {
            let Some((five_qi, gbr)) = authorised(&supi, allowed, &request["reqQos"]) else {
                return;
            };
            rule.five_qi = five_qi;
            rule.mbr = gbr;
            rule.gbr = gbr;
        }
        if let Some(p) = precedence {
            rule.precedence = p;
        }
        tracing::info!(%supi, rule = %id, op = ?op, "UE-requested PCC rule modified");
        self.ue_rules.insert(id.to_string(), rule);
    }
}

/// The 5QI and GBR bit rates of a UE's `RequestedQos`, if it may have
/// them: a 5QI a UE may ask for, a GBR one with both bit rates within the
/// limit.
fn authorised(supi: &str, allowed: &crate::config::UeRequestConfig, qos: &Value) -> Option<(u8, Option<Ambr>)> {
    let five_qi = qos["5qi"].as_u64().and_then(|q| u8::try_from(q).ok());
    let Some(five_qi) = five_qi.filter(|q| allowed.five_qis.contains(q)) else {
        tracing::info!(%supi, %qos, "UE-requested QoS not authorised");
        return None;
    };
    if !corus_types::qos::is_gbr(five_qi) {
        return Some((five_qi, None));
    }
    let rate = |k: &str| corus_sbi::bitrate::parse(qos[k].as_str()?);
    let limit = allowed
        .max_guaranteed_bitrate
        .as_deref()
        .and_then(corus_sbi::bitrate::parse)
        .unwrap_or(u64::MAX);
    match (rate("gbrUl"), rate("gbrDl")) {
        (Some(ul), Some(dl)) if ul <= limit && dl <= limit => Some((
            five_qi,
            Some(Ambr {
                uplink: ul,
                downlink: dl,
            }),
        )),
        _ => {
            tracing::info!(%supi, %qos, "UE-requested bit rates not authorised");
            None
        }
    }
}

/// The packet filters of a UE's request (`packFiltInfo`) and their
/// directions, if there are some and all are understood.
fn packet_filters(supi: &str, request: &Value) -> Option<(Vec<String>, Vec<corus_types::flow::FlowDirection>)> {
    let mut flows = Vec::new();
    let mut directions = Vec::new();
    for f in request["packFiltInfo"].as_array().into_iter().flatten() {
        let content = f["packFiltCont"].as_str()?;
        if content.parse::<corus_types::flow::FlowDescription>().is_err() {
            tracing::info!(%supi, %content, "UE-requested packet filter not understood");
            return None;
        }
        flows.push(content.to_string());
        directions.push(
            f["flowDirection"]
                .as_str()
                .and_then(|d| d.parse().ok())
                .unwrap_or(corus_types::flow::FlowDirection::Bidirectional),
        );
    }
    (!flows.is_empty()).then_some((flows, directions))
}

/// `new`, with the PCC rules and QoS data of `old` it no longer has set to
/// `null`: removed (TS 29.512 §4.2.3.2, §5.6.2.4).
fn removals(old: &Value, mut new: Value) -> Value {
    for map in ["pccRules", "qosDecs", "traffContDecs"] {
        for key in old[map].as_object().into_iter().flat_map(|m| m.keys()) {
            if new[map].get(key).is_none() {
                new[map][key] = Value::Null;
            }
        }
    }
    // Triggers no longer wanted.
    if old.get("policyCtrlReqTriggers").is_some() && new.get("policyCtrlReqTriggers").is_none() {
        new["policyCtrlReqTriggers"] = Value::Null;
    }
    new
}

/// `POST /sm-policies/{id}/delete` (TS 29.512 §4.2.5).
async fn delete(State(pcf): State<Arc<Pcf>>, Path(id): Path<String>) -> Result<StatusCode, SbiError> {
    let removed = pcf.sm_policies.lock().remove(&id);
    let a = removed.ok_or_else(|| not_found(&id))?;
    tracing::info!(
        supi = a.context["supi"].as_str().unwrap_or(""),
        "SM policy association deleted"
    );
    if let (Some(udr), Some(subscription)) = (&pcf.udr, &a.subscription) {
        udr.unsubscribe(subscription).await;
    }
    if let Some(spending) = &a.spending {
        crate::chf::unsubscribe(&pcf, spending).await;
    }
    if let Some(binding) = &a.binding {
        crate::bsf::deregister(&pcf, binding).await;
    }
    crate::authorization::terminated(&pcf, a.af_rules.keys()).await;
    Ok(StatusCode::NO_CONTENT)
}

/// The CHF's `SpendingLimitStatus` notification (TS 29.594 §5.2.2.5): the
/// counters that changed; decide again, in the background.
async fn counters_changed(
    State(pcf): State<Arc<Pcf>>,
    Path(id): Path<String>,
    Json(status): Json<Value>,
) -> Result<StatusCode, SbiError> {
    let changed = crate::chf::statuses(&status);
    {
        let mut associations = pcf.sm_policies.lock();
        let a = associations.get_mut(&id).ok_or_else(|| not_found(&id))?;
        tracing::info!(
            supi = a.context["supi"].as_str().unwrap_or(""),
            ?changed,
            "policy counters changed"
        );
        a.request.counters.extend(changed);
    }
    tokio::spawn(decide_again(pcf, id));
    Ok(StatusCode::NO_CONTENT)
}

/// The CHF ended the subscription (TS 29.594 §5.2.2.6): the counters'
/// statuses are no longer known.
async fn counters_terminated(State(pcf): State<Arc<Pcf>>, Path(id): Path<String>) -> Result<StatusCode, SbiError> {
    {
        let mut associations = pcf.sm_policies.lock();
        let a = associations.get_mut(&id).ok_or_else(|| not_found(&id))?;
        a.spending = None;
        a.request.counters.clear();
    }
    tokio::spawn(decide_again(pcf, id));
    Ok(StatusCode::NO_CONTENT)
}

/// The UE's SM policy data changed (TS 29.519
/// `PolicyDataChangeNotification`): decide again, in the background.
async fn policy_data_changed(State(pcf): State<Arc<Pcf>>, Path(id): Path<String>) -> Result<StatusCode, SbiError> {
    if !pcf.sm_policies.lock().contains_key(&id) {
        return Err(not_found(&id));
    }
    tokio::spawn(decide_again(pcf, id));
    Ok(StatusCode::NO_CONTENT)
}

/// Decide the session's policy again from the UE's policy data, and if it
/// changed, notify the SMF: `SmPolicyNotification` to
/// `{notificationUri}/update` (TS 29.512 §4.2.3.2).
async fn decide_again(pcf: Arc<Pcf>, id: String) {
    let Some((supi, request)) = pcf.sm_policies.lock().get(&id).map(|a| {
        (
            a.context["supi"].as_str().unwrap_or_default().to_string(),
            a.request.clone(),
        )
    }) else {
        return;
    };
    let categories = match &pcf.udr {
        Some(udr) => {
            udr.sm_categories(&supi, request.sst, request.sd.as_deref(), &request.dnn)
                .await
        }
        None => request.categories.clone(),
    };
    if !apply(&pcf, &id, |a| a.request.categories = categories).await {
        tracing::debug!(%supi, "SM policy association gone");
    }
}

/// The SM policy association of the PDU session with this UE IPv4 address
/// (in this DNN, if given): its ID and its `SmPolicyContextData`.
pub(crate) fn by_ipv4(pcf: &Pcf, ipv4: &str, dnn: Option<&str>) -> Option<(String, Value)> {
    pcf.sm_policies
        .lock()
        .iter()
        .find(|(_, a)| {
            a.context["ipv4Address"].as_str() == Some(ipv4)
                && dnn.is_none_or(|d| a.context["dnn"].as_str().is_some_and(|x| x.eq_ignore_ascii_case(d)))
        })
        .map(|(id, a)| (id.clone(), a.context.clone()))
}

/// Set (or with `None`, remove) an AF application session's PCC rules on
/// the association, and notify the SMF of the new decision. `false` if
/// there is no such association.
pub(crate) async fn set_af_rules(pcf: &Pcf, id: &str, app_session: &str, rules: Option<Vec<PccDecision>>) -> bool {
    let app_session = app_session.to_string();
    apply(pcf, id, move |a| match rules {
        Some(rules) => {
            a.af_rules.insert(app_session, rules);
        }
        None => {
            a.af_rules.remove(&app_session);
        }
    })
    .await
}

/// Tell the SMF of the association that the UE's P-CSCF failed: an
/// `SmPolicyNotification` with `pcscfRestIndication` (TS 29.512
/// §4.2.3.2). A one-off indication, not kept in the decision.
pub(crate) async fn indicate_pcscf_restoration(pcf: &Pcf, id: &str) {
    let Some((supi, target, location)) = pcf.sm_policies.lock().get(id).map(|a| {
        (
            a.context["supi"].as_str().unwrap_or_default().to_string(),
            a.context["notificationUri"].as_str().unwrap_or_default().to_string(),
            a.location.clone(),
        )
    }) else {
        return;
    };
    let notification = json!({ "resourceUri": location, "smPolicyDecision": { "pcscfRestIndication": true } });
    let url = format!("{}/update", target.trim_end_matches('/'));
    match pcf.client.post::<_, Value>(&url, &notification).await {
        Ok(_) => tracing::info!(%supi, "P-CSCF restoration indicated"),
        Err(e) => tracing::warn!(%supi, %url, error = %e, "P-CSCF restoration indication failed"),
    }
}

/// Change the association, decide again, and if the decision changed,
/// notify the SMF: `SmPolicyNotification` to `{notificationUri}/update`
/// (TS 29.512 §4.2.3.2). `false` if there is no such association.
async fn apply(pcf: &Pcf, id: &str, change: impl FnOnce(&mut Association)) -> bool {
    let (supi, target, notification) = {
        let mut associations = pcf.sm_policies.lock();
        let Some(a) = associations.get_mut(id) else {
            return false;
        };
        change(a);
        let supi = a.context["supi"].as_str().unwrap_or_default().to_string();
        let decision = a.decide(pcf);
        if decision == a.decision {
            tracing::info!(%supi, categories = ?a.request.categories, "decided again; the decision did not change");
            return true;
        }
        let changes = removals(&a.decision, decision.clone());
        a.decision = decision;
        let target = a.context["notificationUri"].as_str().unwrap_or_default().to_string();
        (
            supi,
            target,
            json!({ "resourceUri": a.location, "smPolicyDecision": changes }),
        )
    };
    let url = format!("{}/update", target.trim_end_matches('/'));
    match pcf.client.post::<_, Value>(&url, &notification).await {
        Ok(_) => tracing::info!(%supi, "SM policy update notified"),
        Err(e) => tracing::warn!(%supi, %url, error = %e, "SM policy update notification failed"),
    }
    true
}
