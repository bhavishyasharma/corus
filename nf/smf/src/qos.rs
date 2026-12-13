//! QoS flows from PCC rules (TS 23.501 §5.7, TS 23.503 §6.3, TS 29.513
//! §6.2.2): the SMF binds each PCC rule's QoS data to a QoS flow and turns
//! the rule into a QoS rule for the UE (TS 24.501 §9.11.4.13), a QoS flow
//! for the gNB (TS 38.413 §9.3.4.1) and PDRs with SDF filters and a QER for
//! the UPF (TS 29.244 §5.2.1).
//!
//! Binding is by QoS data: each PCC rule's QoS data gets its own QoS flow
//! (QFI 2 up; QFI 1 is the session's default flow). QFIs, QoS rule IDs and
//! PFCP rule IDs stay with their PCC rule and QoS data for the life of the
//! session, so a policy update changes only what changed.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use corus_types::flow::{FlowDescription, FlowDirection, Local};
use serde_json::Value;

/// A packet filter and the direction it applies to.
pub type Filter = (FlowDescription, FlowDirection);

/// A PCC rule as the SMF applies it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PccRule {
    pub precedence: u8,
    #[serde(with = "crate::kept::filters")]
    pub filters: Vec<(FlowDescription, FlowDirection)>,
    /// Its QoS data's ID.
    pub qos: String,
    /// Its traffic control data's ID, if it has one.
    pub tc: Option<String>,
}

/// Allocation and retention priority (TS 29.571 §5.5.4.1, TS 23.501
/// §5.7.2.2): the priority level, whether the flow may pre-empt others,
/// and whether others may pre-empt it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Arp {
    pub priority: u8,
    pub may_preempt: bool,
    pub preemptable: bool,
}

impl Default for Arp {
    fn default() -> Self {
        Arp {
            priority: 8,
            may_preempt: false,
            preemptable: false,
        }
    }
}

impl Arp {
    /// From an `Arp`, with `default` for what it leaves out.
    pub fn from_json(v: &Value, default: Arp) -> Arp {
        Arp {
            priority: v["priorityLevel"]
                .as_u64()
                .and_then(|p| u8::try_from(p).ok())
                .filter(|p| (1..=15).contains(p))
                .unwrap_or(default.priority),
            may_preempt: v["preemptCap"]
                .as_str()
                .map_or(default.may_preempt, |c| c == "MAY_PREEMPT"),
            preemptable: v["preemptVuln"]
                .as_str()
                .map_or(default.preemptable, |c| c == "PREEMPTABLE"),
        }
    }

    pub fn to_json(self) -> Value {
        serde_json::json!({
            "priorityLevel": self.priority,
            "preemptCap": if self.may_preempt { "MAY_PREEMPT" } else { "NOT_PREEMPT" },
            "preemptVuln": if self.preemptable { "PREEMPTABLE" } else { "NOT_PREEMPTABLE" },
        })
    }
}

/// QoS data (TS 29.512 §5.6.2.8): the QoS of a flow. Bit rates in bit/s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct QosData {
    pub five_qi: u8,
    pub arp: Arp,
    /// Maximum and guaranteed flow bit rates (uplink, downlink), for GBR.
    pub mbr: Option<(u64, u64)>,
    pub gbr: Option<(u64, u64)>,
    /// QoS notification control (`qnc`): the gNB is to say when it can no
    /// longer guarantee the flow's bit rate, and when it can again.
    pub qnc: bool,
}

/// Which directions of a PCC rule's traffic pass (traffic control data's
/// `flowStatus`, TS 29.512): gating.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Gate {
    pub uplink: bool,
    pub downlink: bool,
}

impl Gate {
    pub const OPEN: Gate = Gate {
        uplink: true,
        downlink: true,
    };
}

/// Why a PCC rule is not enforced: its `FailureCode` (TS 29.512), and what went wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub rule: String,
    pub code: &'static str,
    pub reason: String,
}

/// A QoS flow other than the default one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flow {
    pub qfi: u8,
    pub qos: QosData,
}

/// A QoS rule for a PCC rule: its ID, precedence, QFI and filters, and
/// for the UPF, its gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub id: u8,
    pub precedence: u8,
    pub qfi: u8,
    pub filters: Vec<(FlowDescription, FlowDirection)>,
    pub gate: Gate,
}

impl Rule {
    /// The PFCP PDR IDs of its uplink and downlink SDF filters.
    pub fn pdr_ids(&self) -> (u16, u16) {
        (100 + 2 * u16::from(self.id), 101 + 2 * u16::from(self.id))
    }

    pub fn directions(&self) -> (bool, bool) {
        let up = self.filters.iter().any(|(_, d)| *d != FlowDirection::Downlink);
        let down = self.filters.iter().any(|(_, d)| *d != FlowDirection::Uplink);
        (up, down)
    }
}

/// The QER ID of a QoS flow (QER 1 is the session's).
pub fn qer_id(qfi: u8) -> u32 {
    100 + u32::from(qfi)
}

/// A session's PCC rules, QoS data and traffic control data, and what the
/// SMF bound them to.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionQos {
    rules: BTreeMap<String, PccRule>,
    qos: BTreeMap<String, QosData>,
    traffic: BTreeMap<String, Gate>,
    qfis: BTreeMap<String, u8>,
    rule_ids: BTreeMap<String, u8>,
}

/// What changed in a session's QoS flows and rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Diff {
    /// Flows created or changed.
    pub flows: Vec<Flow>,
    pub removed_flows: Vec<u8>,
    /// Rules created or changed.
    pub rules: Vec<Rule>,
    pub removed_rules: Vec<Rule>,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.flows.is_empty() && self.removed_flows.is_empty() && self.rules.is_empty() && self.removed_rules.is_empty()
    }
}

fn bitrate(v: &Value) -> Option<u64> {
    corus_sbi::bitrate::parse(v.as_str()?)
}

/// A PCC rule, or its failure code and why.
fn pcc_rule(v: &Value) -> Result<PccRule, (&'static str, String)> {
    const FLOW: &str = "INCOR_FLOW_INFO";
    let precedence = v["precedence"]
        .as_u64()
        .and_then(|p| u8::try_from(p).ok())
        .filter(|p| (1..=254).contains(p))
        .ok_or((FLOW, "precedence must be 1 to 254".to_string()))?;
    let qos = v["refQosData"][0]
        .as_str()
        .ok_or(("NO_QOS_FLOW_BOUND", "no refQosData".to_string()))?
        .to_string();
    let infos = v["flowInfos"]
        .as_array()
        .filter(|f| !f.is_empty())
        .ok_or(("MISS_FLOW_INFO", "no flowInfos".to_string()))?;
    let mut filters = Vec::new();
    for f in infos {
        let description: FlowDescription = f["flowDescription"]
            .as_str()
            .ok_or(("MISS_FLOW_INFO", "no flowDescription".to_string()))?
            .parse::<FlowDescription>()
            .map_err(|e| (FLOW, e.to_string()))?;
        description.datapath_supported().map_err(|e| (FLOW, e.to_string()))?;
        let direction = match f["flowDirection"].as_str() {
            Some(d) => d.parse::<FlowDirection>().map_err(|e| (FLOW, e.to_string()))?,
            None => FlowDirection::Bidirectional,
        };
        filters.push((description, direction));
    }
    if filters.len() > 15 {
        return Err((FLOW, "a PCC rule has at most 15 flows".into()));
    }
    Ok(PccRule {
        precedence,
        filters,
        qos,
        tc: v["refTcData"][0].as_str().map(str::to_string),
    })
}

/// Traffic control data: its gate, or why it cannot be applied.
fn traffic_control(v: &Value) -> Result<Gate, String> {
    if v["redirectInfo"]["redirectEnabled"].as_bool() == Some(true)
        || v["addRedirectInfo"].as_array().is_some_and(|r| !r.is_empty())
    {
        return Err("redirection is not supported".into());
    }
    if v.get("routeToLocs").is_some_and(|r| !r.is_null()) || v.get("trafficSteeringPolIdDl").is_some() {
        return Err("traffic steering is not supported".into());
    }
    Ok(match v["flowStatus"].as_str() {
        Some("ENABLED-UPLINK") => Gate {
            uplink: true,
            downlink: false,
        },
        Some("ENABLED-DOWNLINK") => Gate {
            uplink: false,
            downlink: true,
        },
        Some("DISABLED" | "REMOVED") => Gate {
            uplink: false,
            downlink: false,
        },
        _ => Gate::OPEN,
    })
}

fn qos_data(v: &Value) -> Result<QosData, String> {
    let five_qi = v["5qi"].as_u64().and_then(|q| u8::try_from(q).ok()).ok_or("no 5qi")?;
    let both = |ul: &str, dl: &str| Some((bitrate(&v[ul])?, bitrate(&v[dl])?));
    let (mbr, gbr) = (both("maxbrUl", "maxbrDl"), both("gbrUl", "gbrDl"));
    if corus_types::qos::is_gbr(five_qi) && (mbr.is_none() || gbr.is_none()) {
        return Err(format!("5QI {five_qi} is GBR but its bit rates are missing"));
    }
    Ok(QosData {
        five_qi,
        arp: Arp::from_json(&v["arp"], Arp::default()),
        mbr,
        gbr,
        qnc: v["qnc"].as_bool().unwrap_or(false),
    })
}

/// The lowest of `range` not in `used`.
fn free(used: impl Iterator<Item = u8>, range: std::ops::RangeInclusive<u8>) -> Option<u8> {
    let used: std::collections::BTreeSet<u8> = used.collect();
    range.into_iter().find(|v| !used.contains(v))
}

impl SessionQos {
    /// Apply an `SmPolicyDecision`'s PCC rules and QoS data: all of them at
    /// creation, or the changes of an update, where `null` removes one
    /// (TS 29.512 §4.2.3.2). Returns what changed.
    pub fn apply(&mut self, decision: &Value) -> Diff {
        self.apply_reporting(decision).0
    }

    /// [`SessionQos::apply`], and the PCC rules that cannot be enforced, as
    /// the PCF is to hear (rule reports, TS 29.512 §4.2.3.2, §4.2.4):
    /// those it cannot parse, those whose QoS data is missing or bad, and
    /// those no QFI is left for. They are left out (a changed rule that
    /// fails is removed: the PCF takes it as inactive).
    pub fn apply_reporting(&mut self, decision: &Value) -> (Diff, Vec<Failure>) {
        let before = self.clone();
        let mut failed = Vec::new();
        let mut bad_qos = std::collections::BTreeMap::new();
        for (id, v) in decision["qosDecs"].as_object().into_iter().flatten() {
            if v.is_null() {
                self.qos.remove(id);
                continue;
            }
            match qos_data(v) {
                Ok(q) => {
                    self.qos.insert(id.clone(), q);
                }
                Err(e) => {
                    self.qos.remove(id);
                    bad_qos.insert(id.clone(), e);
                }
            }
        }
        let mut bad_tc = std::collections::BTreeMap::new();
        for (id, v) in decision["traffContDecs"].as_object().into_iter().flatten() {
            if v.is_null() {
                self.traffic.remove(id);
                continue;
            }
            match traffic_control(v) {
                Ok(g) => {
                    self.traffic.insert(id.clone(), g);
                }
                Err(e) => {
                    self.traffic.remove(id);
                    bad_tc.insert(id.clone(), e);
                }
            }
        }
        for (id, v) in decision["pccRules"].as_object().into_iter().flatten() {
            if v.is_null() {
                self.rules.remove(id);
                continue;
            }
            match pcc_rule(v) {
                Ok(r) => {
                    self.rules.insert(id.clone(), r);
                }
                Err((code, reason)) => {
                    self.rules.remove(id);
                    failed.push(Failure {
                        rule: id.clone(),
                        code,
                        reason,
                    });
                }
            }
        }
        // A rule without its QoS data (or traffic control data) cannot be
        // enforced.
        let (qos, traffic) = (&self.qos, &self.traffic);
        self.rules.retain(|id, r| {
            let failure = if let Some(e) = bad_qos.get(&r.qos) {
                Some(("UNSUCC_QOS_VAL", e.clone()))
            } else if !qos.contains_key(&r.qos) {
                Some(("NO_QOS_FLOW_BOUND", format!("no QoS data {}", r.qos)))
            } else if let Some(tc) = &r.tc {
                if let Some(e) = bad_tc.get(tc) {
                    Some(("RES_LIM", e.clone()))
                } else if !traffic.contains_key(tc) {
                    Some(("INCOR_FLOW_INFO", format!("no traffic control data {tc}")))
                } else {
                    None
                }
            } else {
                None
            };
            let ok = failure.is_none();
            if let Some((code, reason)) = failure {
                failed.push(Failure {
                    rule: id.clone(),
                    code,
                    reason,
                });
            }
            ok
        });
        // Free the QFIs and rule IDs of what is gone; bind what is new.
        let used_qos: std::collections::BTreeSet<String> = self.rules.values().map(|r| r.qos.clone()).collect();
        self.qfis.retain(|q, _| used_qos.contains(q));
        for q in &used_qos {
            if !self.qfis.contains_key(q)
                && let Some(qfi) = free(self.qfis.values().copied(), 2..=63)
            {
                self.qfis.insert(q.clone(), qfi);
            }
        }
        let qfis = &self.qfis;
        self.rules.retain(|id, r| {
            let bound = qfis.contains_key(&r.qos);
            if !bound {
                failed.push(Failure {
                    rule: id.clone(),
                    code: "MAX_NR_QoS_FLOW",
                    reason: "no QFI left".into(),
                });
            }
            bound
        });
        let rules = &self.rules;
        self.rule_ids.retain(|r, _| rules.contains_key(r));
        for id in self.rules.keys() {
            if !self.rule_ids.contains_key(id)
                && let Some(r) = free(self.rule_ids.values().copied(), 2..=255)
            {
                self.rule_ids.insert(id.clone(), r);
            }
        }
        let bound = &self.rule_ids;
        for id in self.rules.keys().filter(|id| !bound.contains_key(*id)) {
            failed.push(Failure {
                rule: id.clone(),
                code: "RES_LIM",
                reason: "no QoS rule ID left".into(),
            });
        }
        self.rules.retain(|id, _| bound.contains_key(id));
        for f in &failed {
            tracing::warn!(pcc_rule = %f.rule, code = f.code, reason = %f.reason, "PCC rule not enforced");
        }
        (before.diff(self), failed)
    }

    /// The IDs of the PCC rules enforced.
    pub fn pcc_rule_ids(&self) -> Vec<String> {
        self.rules.keys().cloned().collect()
    }

    /// The IDs of the PCC rules bound to QoS flows `qfis`.
    pub fn pcc_rules_on(&self, qfis: &[u8]) -> Vec<String> {
        self.rules
            .iter()
            .filter(|(_, r)| self.qfis.get(&r.qos).is_some_and(|q| qfis.contains(q)))
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// The IDs of the PCC rules of `self` that `other` does not enforce
    /// alike (with the same QoS and gate), or at all.
    pub fn pcc_rules_unlike(&self, other: &SessionQos) -> Vec<String> {
        self.rules
            .keys()
            .filter(|id| self.enforced(id) != other.enforced(id))
            .cloned()
            .collect()
    }

    /// A PCC rule as enforced: the rule, its QoS data and gate.
    fn enforced(&self, id: &str) -> Option<(&PccRule, Option<&QosData>, Gate)> {
        let r = self.rules.get(id)?;
        Some((r, self.qos.get(&r.qos), self.gate(r)))
    }

    fn gate(&self, r: &PccRule) -> Gate {
        r.tc.as_ref()
            .and_then(|t| self.traffic.get(t))
            .copied()
            .unwrap_or(Gate::OPEN)
    }

    /// `self`, the policy enforced, without the changes from `old` to
    /// `refused` that the UE or the gNB did not take: the PCC rules
    /// `refused` created or changed go back to what they were in `old`, or
    /// go if they were new. Removals stay. Only rules still as `refused`
    /// had them are touched: later changes stand. Returns the result and
    /// the PCC rules whose change was refused.
    pub fn refuse(&self, old: &SessionQos, refused: &SessionQos) -> (SessionQos, Vec<String>) {
        let mut s = self.clone();
        let mut undone = Vec::new();
        for id in refused.pcc_rules_unlike(old) {
            if self.enforced(&id) != refused.enforced(&id) {
                continue;
            }
            undone.push(id.clone());
            s.rules.remove(&id);
            s.rule_ids.remove(&id);
            let Some(r) = old.rules.get(&id) else { continue };
            let qfi = old.qfis.get(&r.qos).copied();
            let rule_id = old.rule_ids.get(&id).copied();
            let (Some(qfi), Some(rule_id), Some(q)) = (qfi, rule_id, old.qos.get(&r.qos)) else {
                continue;
            };
            // Its old QFI and rule ID, unless they are taken meanwhile.
            let qfi_free = s.qfis.get(&r.qos) == Some(&qfi) || !s.qfis.values().any(|v| *v == qfi);
            let id_free = !s.rule_ids.values().any(|v| *v == rule_id);
            if !qfi_free || !id_free {
                continue;
            }
            s.rules.insert(id.clone(), r.clone());
            s.rule_ids.insert(id.clone(), rule_id);
            s.qos.insert(r.qos.clone(), *q);
            s.qfis.insert(r.qos.clone(), qfi);
            if let Some(tc) = &r.tc
                && let Some(g) = old.traffic.get(tc)
            {
                s.traffic.insert(tc.clone(), *g);
            }
        }
        // What no rule uses any more goes.
        let used: std::collections::BTreeSet<&String> = s.rules.values().map(|r| &r.qos).collect();
        s.qfis.retain(|q, _| used.contains(q));
        (s, undone)
    }

    /// The QoS flows besides the default one, by QFI.
    pub fn flows(&self) -> Vec<Flow> {
        let mut flows: Vec<Flow> = self
            .qfis
            .iter()
            .filter_map(|(q, &qfi)| {
                Some(Flow {
                    qfi,
                    qos: *self.qos.get(q)?,
                })
            })
            .collect();
        flows.sort_by_key(|f| f.qfi);
        flows
    }

    /// The PCC rule behind QoS rule `rule_id`: its ID and filters.
    pub fn pcc_rule_of(&self, rule_id: u8) -> Option<(&str, &[(FlowDescription, FlowDirection)])> {
        let (id, _) = self.rule_ids.iter().find(|(_, r)| **r == rule_id)?;
        Some((id.as_str(), &self.rules.get(id)?.filters))
    }

    /// The PCC rules bound to QoS flow `qfi`: their IDs, filters and QoS.
    pub fn pcc_rules_with_qfi(&self, qfi: u8) -> Vec<(&str, &[Filter], Option<&QosData>)> {
        self.rules
            .iter()
            .filter(|(_, r)| self.qfis.get(&r.qos) == Some(&qfi))
            .map(|(id, r)| (id.as_str(), r.filters.as_slice(), self.qos.get(&r.qos)))
            .collect()
    }

    /// The QoS of the PCC rule behind QoS rule `rule_id`.
    pub fn qos_of_rule(&self, rule_id: u8) -> Option<&QosData> {
        let (id, _) = self.rule_ids.iter().find(|(_, r)| **r == rule_id)?;
        self.qos.get(&self.rules.get(id)?.qos)
    }

    /// The QoS rules for the PCC rules, by rule ID.
    pub fn rules(&self) -> Vec<Rule> {
        let mut rules: Vec<Rule> = self
            .rules
            .iter()
            .filter_map(|(id, r)| {
                Some(Rule {
                    id: *self.rule_ids.get(id)?,
                    precedence: r.precedence,
                    qfi: *self.qfis.get(&r.qos)?,
                    filters: r.filters.clone(),
                    gate: self.gate(r),
                })
            })
            .collect();
        rules.sort_by_key(|r| r.id);
        rules
    }

    /// Without the QoS flows `qfis` and the PCC rules bound to them, as
    /// when the gNB could not set them up.
    pub fn without_flows(&self, qfis: &[u8]) -> SessionQos {
        let mut s = self.clone();
        let gone: std::collections::BTreeSet<String> = s
            .qfis
            .iter()
            .filter(|(_, q)| qfis.contains(q))
            .map(|(id, _)| id.clone())
            .collect();
        s.rules.retain(|_, r| !gone.contains(&r.qos));
        let rules = &s.rules;
        s.rule_ids.retain(|id, _| rules.contains_key(id));
        s.qos.retain(|id, _| !gone.contains(id));
        s.qfis.retain(|id, _| !gone.contains(id));
        s
    }

    /// Keep only the rules and flows that `new` has as they are here.
    pub fn retain_unchanged(&mut self, new: &SessionQos) {
        let (new_rules, new_flows) = (new.rules(), new.flows());
        let keep_rules: Vec<String> = self
            .rules
            .keys()
            .filter(|id| {
                let rule = self.rules().into_iter().find(|r| Some(&r.id) == self.rule_ids.get(*id));
                rule.is_some_and(|r| new_rules.contains(&r))
            })
            .cloned()
            .collect();
        let keep_qos: Vec<String> = self
            .qfis
            .iter()
            .filter(|(q, qfi)| {
                self.qos
                    .get(*q)
                    .is_some_and(|data| new_flows.contains(&Flow { qfi: **qfi, qos: *data }))
            })
            .map(|(q, _)| q.clone())
            .collect();
        self.rules.retain(|id, _| keep_rules.contains(id));
        self.rule_ids.retain(|id, _| keep_rules.contains(id));
        self.qfis.retain(|q, _| keep_qos.contains(q));
        self.qos.retain(|q, _| keep_qos.contains(q));
    }

    /// What changed from `self` to `new`.
    pub fn diff(&self, new: &SessionQos) -> Diff {
        let (old_flows, new_flows) = (self.flows(), new.flows());
        let (old_rules, new_rules) = (self.rules(), new.rules());
        Diff {
            flows: new_flows.iter().filter(|f| !old_flows.contains(f)).cloned().collect(),
            removed_flows: old_flows
                .iter()
                .filter(|f| !new_flows.iter().any(|n| n.qfi == f.qfi))
                .map(|f| f.qfi)
                .collect(),
            rules: new_rules.iter().filter(|r| !old_rules.contains(r)).cloned().collect(),
            removed_rules: old_rules
                .iter()
                .filter(|r| !new_rules.iter().any(|n| n.id == r.id))
                .cloned()
                .collect(),
        }
    }
}

// ---- NAS (TS 24.501 §9.11.4.12, §9.11.4.13) ----------------------------

/// QoS rule operation codes.
const CREATE: u8 = 0b001;
const DELETE: u8 = 0b010;
const REPLACE: u8 = 0b100;

/// A packet filter's contents from a flow description, from the UE's side:
/// the remote address and ports, the protocol, the UE's ports.
fn packet_filter_contents(f: &FlowDescription) -> Vec<u8> {
    let mut c = Vec::new();
    if let Some((addr, len)) = f.remote {
        let mask = if len == 0 { 0 } else { u32::MAX << (32 - u32::from(len)) };
        c.push(0x10);
        c.extend_from_slice(&addr.octets());
        c.extend_from_slice(&mask.to_be_bytes());
    }
    if let Local::Address(addr) = f.local {
        c.push(0x11);
        c.extend_from_slice(&addr.octets());
        c.extend_from_slice(&[0xff; 4]);
    }
    if let Some(p) = f.protocol {
        c.extend_from_slice(&[0x30, p]);
    }
    let ports = |c: &mut Vec<u8>, single: u8, range: u8, p: Option<(u16, u16)>| match p {
        Some((l, h)) if l == h => {
            c.push(single);
            c.extend_from_slice(&l.to_be_bytes());
        }
        Some((l, h)) => {
            c.push(range);
            c.extend_from_slice(&l.to_be_bytes());
            c.extend_from_slice(&h.to_be_bytes());
        }
        None => {}
    };
    ports(&mut c, 0x40, 0x41, f.local_ports);
    ports(&mut c, 0x50, 0x51, f.remote_ports);
    if c.is_empty() {
        c.push(0x01); // match-all
    }
    c
}

fn direction_bits(d: FlowDirection) -> u8 {
    match d {
        FlowDirection::Downlink => 0b01,
        FlowDirection::Uplink => 0b10,
        FlowDirection::Bidirectional => 0b11,
    }
}

fn qos_rule(rule_id: u8, op: u8, body: &[u8]) -> Vec<u8> {
    // The operation code shares the first octet of the body.
    let mut out = vec![rule_id];
    let len = body.len().max(1);
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out.push(op << 5 | body.first().copied().unwrap_or(0));
    out.extend_from_slice(body.get(1..).unwrap_or_default());
    out
}

/// A QoS rule that creates (or, with `replace`, replaces) `rule`.
fn rule_ie(rule: &Rule, replace: bool) -> Vec<u8> {
    let mut body = vec![(rule.filters.len() as u8) & 0x0f];
    for (i, (f, d)) in rule.filters.iter().enumerate() {
        let contents = packet_filter_contents(f);
        body.push(direction_bits(*d) << 4 | (i as u8 + 1));
        body.push(contents.len() as u8);
        body.extend_from_slice(&contents);
    }
    body.push(rule.precedence);
    body.push(rule.qfi & 0x3f);
    qos_rule(rule.id, if replace { REPLACE } else { CREATE }, &body)
}

/// QoS rules for the UE: those of `rules` (created), or for an update,
/// created or replaced, and those removed deleted.
pub fn qos_rules(rules: &[Rule], replaced: &[u8], removed: &[Rule]) -> Vec<u8> {
    let mut out = Vec::new();
    for r in rules {
        out.extend(rule_ie(r, replaced.contains(&r.id)));
    }
    for r in removed {
        out.extend(qos_rule(r.id, DELETE, &[0]));
    }
    out
}

/// A bit rate in a QoS flow description parameter (TS 24.501
/// §9.11.4.12): unit and value, in kbit/s or Mbit/s.
fn rate_param(bps: u64) -> [u8; 3] {
    let kbps = bps / 1000;
    let (unit, value) = match u16::try_from(kbps) {
        Ok(v) => (0x01, v),
        Err(_) => (0x06, u16::try_from(kbps / 1000).unwrap_or(u16::MAX)),
    };
    let [h, l] = value.to_be_bytes();
    [unit, h, l]
}

/// QoS flow descriptions: `flows` created (or modified, if in
/// `modified`), `removed` deleted.
pub fn flow_descriptions(flows: &[Flow], modified: &[u8], removed: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in flows {
        let mut params = vec![vec![0x01, 1, f.qos.five_qi]];
        if let (Some(g), Some(m)) = (f.qos.gbr, f.qos.mbr) {
            for (id, bps) in [(0x02, g.0), (0x03, g.1), (0x04, m.0), (0x05, m.1)] {
                let mut p = vec![id, 3];
                p.extend_from_slice(&rate_param(bps));
                params.push(p);
            }
        }
        let op = if modified.contains(&f.qfi) { 0b011 } else { 0b001 };
        out.push(f.qfi & 0x3f);
        out.push(op << 5);
        out.push(0x40 | params.len() as u8);
        for p in params {
            out.extend(p);
        }
    }
    for qfi in removed {
        out.extend_from_slice(&[qfi & 0x3f, 0b010 << 5, 0]);
    }
    out
}

/// The address that stands for `assigned` in a flow description, for the
/// UPF: the UE's.
pub fn for_upf(f: &FlowDescription, ue: Ipv4Addr) -> String {
    let mut f = *f;
    if f.local == Local::Assigned {
        f.local = Local::Address(ue);
    }
    f.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn decision(categories_gold: bool) -> Value {
        let mut d = json!({
            "pccRules": {
                "web": {
                    "pccRuleId": "web",
                    "flowInfos": [{ "flowDescription": "permit out 6 from any 443 to assigned", "flowDirection": "DOWNLINK" }],
                    "precedence": 20,
                    "refQosData": ["qos-web"],
                },
            },
            "qosDecs": { "qos-web": { "qosId": "qos-web", "5qi": 6, "arp": { "priorityLevel": 8 } } },
        });
        if categories_gold {
            d["pccRules"]["voice"] = json!({
                "pccRuleId": "voice",
                "flowInfos": [{ "flowDescription": "permit out 17 from 10.201.0.2 5000 to assigned", "flowDirection": "BIDIRECTIONAL" }],
                "precedence": 10,
                "refQosData": ["qos-voice"],
            });
            d["qosDecs"]["qos-voice"] = json!({
                "qosId": "qos-voice", "5qi": 1, "arp": { "priorityLevel": 2 },
                "maxbrUl": "128 Kbps", "maxbrDl": "128 Kbps", "gbrUl": "64 Kbps", "gbrDl": "64 Kbps",
            });
        }
        d
    }

    #[test]
    fn binding_and_updates() {
        let mut s = SessionQos::default();
        let d = s.apply(&decision(true));
        assert_eq!(d.flows.len(), 2);
        let flows = s.flows();
        // BTreeMap order: qos-voice before qos-web.
        assert_eq!(flows.iter().map(|f| f.qfi).collect::<Vec<_>>(), [2, 3]);
        assert_eq!(flows[0].qos.gbr, Some((64_000, 64_000)));
        let rules = s.rules();
        assert_eq!(rules.len(), 2);
        let voice = rules.iter().find(|r| r.qfi == 2).unwrap();
        assert_eq!(voice.precedence, 10);
        assert_eq!(voice.directions(), (true, true));
        let web = rules.iter().find(|r| r.qfi == 3).unwrap();
        assert_eq!(web.directions(), (false, true));

        // The voice rule goes; web keeps its QFI and rule ID.
        let d = s.apply(&json!({ "pccRules": { "voice": null }, "qosDecs": { "qos-voice": null } }));
        assert_eq!(d.removed_flows, [2]);
        assert_eq!(d.removed_rules.len(), 1);
        assert!(d.flows.is_empty() && d.rules.is_empty());
        assert_eq!(s.rules(), std::slice::from_ref(web));
        // Nothing new: no change.
        assert!(s.apply(&json!({ "sessRules": {} })).is_empty());
        // The gNB could not set up QFI 3: the web rule goes with it.
        let without = s.without_flows(&[3]);
        assert!(without.rules().is_empty() && without.flows().is_empty());
        assert_eq!(s.without_flows(&[9]), s);
        // Back: QFI 2 is free again.
        let d = s.apply(&decision(true));
        assert_eq!(d.flows.iter().map(|f| f.qfi).collect::<Vec<_>>(), [2]);
    }

    #[test]
    fn bad_rules_are_left_out() {
        let mut s = SessionQos::default();
        s.apply(&json!({
            "pccRules": {
                "orphan": { "flowInfos": [{ "flowDescription": "permit out 6 from any to assigned" }], "precedence": 5, "refQosData": ["nope"] },
                "range": { "flowInfos": [{ "flowDescription": "permit out 6 from 10.0.0.0/8 to assigned" }], "precedence": 5, "refQosData": ["q"] },
            },
            "qosDecs": { "q": { "5qi": 9 } },
        }));
        assert!(s.rules().is_empty() && s.flows().is_empty());
    }

    #[test]
    fn failures_have_codes() {
        let mut s = SessionQos::default();
        let (_, failed) = s.apply_reporting(&json!({
            "pccRules": {
                "orphan": { "flowInfos": [{ "flowDescription": "permit out 6 from any to assigned" }], "precedence": 5, "refQosData": ["nope"] },
                "noflows": { "flowInfos": [], "precedence": 5, "refQosData": ["q"] },
                "badqos": { "flowInfos": [{ "flowDescription": "permit out 6 from any to assigned" }], "precedence": 5, "refQosData": ["gbr"] },
                "redirect": { "flowInfos": [{ "flowDescription": "permit out 6 from any to assigned" }], "precedence": 5, "refQosData": ["q"], "refTcData": ["tc-r"] },
                "ok": { "flowInfos": [{ "flowDescription": "permit out 6 from any to assigned" }], "precedence": 5, "refQosData": ["q"] },
            },
            "qosDecs": { "q": { "5qi": 9 }, "gbr": { "5qi": 1 } },
            "traffContDecs": { "tc-r": { "tcId": "tc-r", "redirectInfo": { "redirectEnabled": true } } },
        }));
        let codes: BTreeMap<&str, &str> = failed.iter().map(|f| (f.rule.as_str(), f.code)).collect();
        assert_eq!(codes["orphan"], "NO_QOS_FLOW_BOUND");
        assert_eq!(codes["noflows"], "MISS_FLOW_INFO");
        assert_eq!(codes["badqos"], "UNSUCC_QOS_VAL");
        assert_eq!(codes["redirect"], "RES_LIM");
        assert!(!codes.contains_key("ok"));
        assert_eq!(s.pcc_rule_ids(), ["ok"]);
    }

    #[test]
    fn gating_and_arp() {
        let mut s = SessionQos::default();
        let mut d = decision(false);
        d["pccRules"]["web"]["refTcData"] = json!(["tc-web"]);
        d["traffContDecs"] = json!({ "tc-web": { "tcId": "tc-web", "flowStatus": "ENABLED-UPLINK" } });
        d["qosDecs"]["qos-web"]["arp"] =
            json!({ "priorityLevel": 3, "preemptCap": "MAY_PREEMPT", "preemptVuln": "PREEMPTABLE" });
        s.apply(&d);
        assert_eq!(
            s.rules()[0].gate,
            Gate {
                uplink: true,
                downlink: false
            }
        );
        let arp = s.flows()[0].qos.arp;
        assert_eq!((arp.priority, arp.may_preempt, arp.preemptable), (3, true, true));
        // The gate opens: the rule changes, nothing else.
        let diff = s.apply(&json!({ "traffContDecs": { "tc-web": { "tcId": "tc-web", "flowStatus": "ENABLED" } } }));
        assert_eq!(diff.rules.len(), 1);
        assert!(diff.flows.is_empty());
        assert_eq!(s.rules()[0].gate, Gate::OPEN);
    }

    #[test]
    fn refused_changes_are_undone() {
        let mut old = SessionQos::default();
        old.apply(&decision(false));
        // The PCF adds voice and changes web's 5QI.
        let mut sent = old.clone();
        let mut d = decision(true);
        d["qosDecs"]["qos-web"]["5qi"] = json!(7);
        sent.apply(&d);
        // The UE refuses: voice goes, web goes back to 5QI 6.
        let (undone, rules) = sent.refuse(&old, &sent);
        assert_eq!(rules, ["voice", "web"]);
        assert_eq!((undone.rules(), undone.flows()), (old.rules(), old.flows()));
        // A later change to web stands.
        let mut later = sent.clone();
        later.apply(&json!({ "qosDecs": { "qos-web": { "5qi": 8 } } }));
        let (undone, rules) = later.refuse(&old, &sent);
        assert_eq!(rules, ["voice"]);
        assert_eq!(undone.flows()[0].qos.five_qi, 8);
        // A removal stays.
        let mut removed = old.clone();
        removed.apply(&json!({ "pccRules": { "web": null } }));
        let (undone, rules) = removed.refuse(&old, &removed);
        assert!(rules.is_empty() && undone.rules().is_empty());
    }

    #[test]
    fn nas_encodings() {
        let mut s = SessionQos::default();
        s.apply(&decision(true));
        let rules = s.rules();
        let voice = rules.iter().find(|r| r.qfi == 2).unwrap();
        let octets = qos_rules(std::slice::from_ref(voice), &[], &[]);
        assert_eq!(
            octets,
            [
                voice.id, 0x00, 0x13, // ID, length 19
                0x21, // create, DQR 0, one filter
                0x31, 0x0e, // bidirectional, filter 1, 14 octets
                0x10, 10, 201, 0, 2, 0xff, 0xff, 0xff, 0xff, // remote address
                0x30, 17, // protocol
                0x50, 0x13, 0x88, // remote port 5000
                10,   // precedence
                0x02, // QFI
            ]
        );
        let deleted = qos_rules(&[], &[], std::slice::from_ref(voice));
        assert_eq!(deleted, [voice.id, 0x00, 0x01, 0x40]);

        let flows = flow_descriptions(&s.flows()[..1], &[], &[3]);
        assert_eq!(
            flows,
            [
                0x02, 0x20, 0x45, // QFI 2, create, E=1, 5 parameters
                0x01, 1, 1, // 5QI 1
                0x02, 3, 0x01, 0, 64, // GFBR UL 64 kbps
                0x03, 3, 0x01, 0, 64, // GFBR DL
                0x04, 3, 0x01, 0, 128, // MFBR UL
                0x05, 3, 0x01, 0, 128, // MFBR DL
                0x03, 0x40, 0x00, // QFI 3 deleted
            ]
        );
        let f: FlowDescription = "permit out 17 from 10.201.0.2 5000 to assigned".parse().unwrap();
        assert_eq!(
            for_upf(&f, Ipv4Addr::new(10, 45, 0, 2)),
            "permit out 17 from 10.201.0.2 5000 to 10.45.0.2"
        );
    }
}
