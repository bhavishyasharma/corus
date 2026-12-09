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
use std::net::{IpAddr, Ipv4Addr};

use corus_types::flow::{FlowDescription, FlowDirection, Local};
use serde_json::Value;

/// A PCC rule as the SMF applies it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PccRule {
    pub precedence: u8,
    pub filters: Vec<(FlowDescription, FlowDirection)>,
    /// Its QoS data's ID.
    pub qos: String,
    /// Its traffic control data's ID, if any.
    pub traffic_control: Option<String>,
}

/// QoS data (TS 29.512 §5.6.2.8): the QoS of a flow. Bit rates in bit/s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QosData {
    pub five_qi: u8,
    pub arp_priority: u8,
    /// Maximum and guaranteed flow bit rates (uplink, downlink), for GBR.
    pub mbr: Option<(u64, u64)>,
    pub gbr: Option<(u64, u64)>,
}

/// A QoS flow other than the default one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flow {
    pub qfi: u8,
    pub qos: QosData,
}

/// A QoS rule for a PCC rule: its ID, precedence, QFI and filters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub id: u8,
    pub precedence: u8,
    pub qfi: u8,
    pub filters: Vec<(FlowDescription, FlowDirection)>,
    /// The traffic steering policy for its uplink (TS 29.512 §5.6.2.10
    /// `trafficSteeringPolIdUl`): the UPF's Forwarding Policy.
    pub steer_uplink: Option<String>,
    /// Where its uplink is redirected (`redirectInfo`, TS 29.512
    /// §5.6.2.13), if redirection is enabled.
    pub redirect: Option<corus_pfcp::ies::RedirectInformation>,
}

/// Traffic control data (TS 29.512 §5.6.2.10), as far as the UPF's
/// forwarding goes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct TrafficControl {
    steer_uplink: Option<String>,
    redirect: Option<corus_pfcp::ies::RedirectInformation>,
}

/// A `RedirectInformation` (TS 29.512 §5.6.2.13) that is enabled, as
/// PFCP's.
fn redirect_info(v: &Value) -> Option<corus_pfcp::ies::RedirectInformation> {
    use corus_pfcp::ies::redirect_address_type as ty;
    if v["redirectEnabled"].as_bool() != Some(true) {
        return None;
    }
    let address_type = match v["redirectAddressType"].as_str()? {
        "IPV4_ADDR" => ty::IPV4,
        "IPV6_ADDR" => ty::IPV6,
        "URL" => ty::URL,
        "SIP_URI" => ty::SIP_URI,
        _ => return None,
    };
    Some(corus_pfcp::ies::RedirectInformation {
        address_type,
        address: v["redirectServerAddress"].as_str()?.to_string(),
        other: None,
        port: None,
    })
}

impl Rule {
    /// The PFCP PDR IDs of its uplink and downlink SDF filters.
    pub fn pdr_ids(&self) -> (u16, u16) {
        (100 + 2 * u16::from(self.id), 101 + 2 * u16::from(self.id))
    }

    /// Whether its uplink needs a FAR of its own (steered or redirected).
    pub fn own_uplink_far(&self) -> bool {
        self.steer_uplink.is_some() || self.redirect.is_some()
    }

    /// The FAR of its uplink when it has its own; others share FAR 1.
    pub fn uplink_far_id(&self) -> u32 {
        if self.own_uplink_far() {
            100 + u32::from(self.id)
        } else {
            1
        }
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

/// A session's PCC rules and QoS data, and what the SMF bound them to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionQos {
    rules: BTreeMap<String, PccRule>,
    qos: BTreeMap<String, QosData>,
    /// Traffic control data, by its ID.
    traffic_control: BTreeMap<String, TrafficControl>,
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

fn pcc_rule(v: &Value) -> Result<PccRule, String> {
    let precedence = v["precedence"]
        .as_u64()
        .and_then(|p| u8::try_from(p).ok())
        .filter(|p| (1..=254).contains(p))
        .ok_or("precedence must be 1 to 254")?;
    let qos = v["refQosData"][0].as_str().ok_or("no refQosData")?.to_string();
    let traffic_control = v["refTcData"][0].as_str().map(str::to_string);
    let mut filters = Vec::new();
    for f in v["flowInfos"].as_array().ok_or("no flowInfos")? {
        let description: FlowDescription = f["flowDescription"].as_str().ok_or("no flowDescription")?.parse()?;
        description.datapath_supported()?;
        let direction = match f["flowDirection"].as_str() {
            Some(d) => d.parse()?,
            None => FlowDirection::Bidirectional,
        };
        filters.push((description, direction));
    }
    if filters.is_empty() || filters.len() > 15 {
        return Err("a PCC rule needs 1 to 15 flows".into());
    }
    Ok(PccRule {
        precedence,
        filters,
        qos,
        traffic_control,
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
        arp_priority: v["arp"]["priorityLevel"]
            .as_u64()
            .and_then(|p| u8::try_from(p).ok())
            .unwrap_or(8),
        mbr,
        gbr,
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
    /// (TS 29.512 §4.2.3.2). Rules that cannot be applied, or whose QoS
    /// data is missing, are left out and logged. Returns what changed.
    pub fn apply(&mut self, decision: &Value) -> Diff {
        let before = self.clone();
        for (id, v) in decision["qosDecs"].as_object().into_iter().flatten() {
            if v.is_null() {
                self.qos.remove(id);
                continue;
            }
            match qos_data(v) {
                Ok(q) => {
                    self.qos.insert(id.clone(), q);
                }
                Err(e) => tracing::warn!(qos_id = %id, error = %e, "QoS data not applied"),
            }
        }
        for (id, v) in decision["traffContDecs"].as_object().into_iter().flatten() {
            if v.is_null() {
                self.traffic_control.remove(id);
                continue;
            }
            let tc = TrafficControl {
                steer_uplink: v["trafficSteeringPolIdUl"].as_str().map(str::to_string),
                redirect: redirect_info(&v["redirectInfo"]),
            };
            self.traffic_control.insert(id.clone(), tc);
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
                Err(e) => tracing::warn!(pcc_rule = %id, error = %e, "PCC rule not applied"),
            }
        }
        // A rule without its QoS data cannot be bound.
        let qos = &self.qos;
        self.rules.retain(|id, r| {
            let bound = qos.contains_key(&r.qos);
            if !bound {
                tracing::warn!(pcc_rule = %id, qos_id = %r.qos, "PCC rule without its QoS data");
            }
            bound
        });
        // Free the QFIs and rule IDs of what is gone; bind what is new.
        let used_qos: std::collections::BTreeSet<&String> = self.rules.values().map(|r| &r.qos).collect();
        self.qfis.retain(|q, _| used_qos.contains(q));
        let rules = &self.rules;
        self.rule_ids.retain(|r, _| rules.contains_key(r));
        for q in used_qos {
            if !self.qfis.contains_key(q) {
                match free(self.qfis.values().copied(), 2..=63) {
                    Some(qfi) => {
                        self.qfis.insert(q.clone(), qfi);
                    }
                    None => tracing::warn!(qos_id = %q, "no QFI left"),
                }
            }
        }
        for id in self.rules.keys() {
            if !self.rule_ids.contains_key(id)
                && let Some(r) = free(self.rule_ids.values().copied(), 2..=255)
            {
                self.rule_ids.insert(id.clone(), r);
            }
        }
        before.diff(self)
    }

    /// A PCC rule's traffic control data.
    fn traffic_control_of(&self, rule: &PccRule) -> Option<&TrafficControl> {
        self.traffic_control.get(rule.traffic_control.as_ref()?)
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
                    steer_uplink: self.traffic_control_of(r).and_then(|tc| tc.steer_uplink.clone()),
                    redirect: self.traffic_control_of(r).and_then(|tc| tc.redirect.clone()),
                })
            })
            .collect();
        rules.sort_by_key(|r| r.id);
        rules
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
    // IPv4 remote and local addresses with masks (0x10, 0x11); IPv6 ones
    // with prefix lengths (0x21, 0x23).
    match f.remote {
        Some((IpAddr::V4(addr), len)) => {
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - u32::from(len)) };
            c.push(0x10);
            c.extend_from_slice(&addr.octets());
            c.extend_from_slice(&mask.to_be_bytes());
        }
        Some((IpAddr::V6(addr), len)) => {
            c.push(0x21);
            c.extend_from_slice(&addr.octets());
            c.push(len);
        }
        None => {}
    }
    match f.local {
        Local::Address(IpAddr::V4(addr)) => {
            c.push(0x11);
            c.extend_from_slice(&addr.octets());
            c.extend_from_slice(&[0xff; 4]);
        }
        Local::Address(IpAddr::V6(addr)) => {
            c.push(0x23);
            c.extend_from_slice(&addr.octets());
            c.push(128);
        }
        _ => {}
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
/// UPF: the UE's of the remote's family, or its only one if the remote is
/// any. An IPv4v6 UE's filter with any remote stays `assigned`: it is for
/// both families.
pub fn for_upf(f: &FlowDescription, ue: Option<Ipv4Addr>, ue6: Option<std::net::Ipv6Addr>) -> String {
    let mut f = *f;
    if f.local == Local::Assigned {
        let address = match (f.remote, ue, ue6) {
            (Some((IpAddr::V4(_), _)), Some(a), _) | (None, Some(a), None) => Some(IpAddr::V4(a)),
            (Some((IpAddr::V6(_), _)), _, Some(a)) | (None, None, Some(a)) => Some(IpAddr::V6(a)),
            _ => None,
        };
        if let Some(a) = address {
            f.local = Local::Address(a);
        }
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
        // Back: QFI 2 is free again.
        let d = s.apply(&decision(true));
        assert_eq!(d.flows.iter().map(|f| f.qfi).collect::<Vec<_>>(), [2]);
    }

    #[test]
    fn traffic_steering() {
        let mut s = SessionQos::default();
        let mut d = decision(true);
        d["pccRules"]["voice"]["refTcData"] = json!(["tc-sfc"]);
        d["traffContDecs"] = json!({ "tc-sfc": { "tcId": "tc-sfc", "trafficSteeringPolIdUl": "sfc" } });
        s.apply(&d);
        let voice = s.rules().into_iter().find(|r| r.qfi == 2).unwrap();
        assert_eq!(voice.steer_uplink.as_deref(), Some("sfc"));
        assert_eq!(voice.uplink_far_id(), 100 + u32::from(voice.id));
        let web = s.rules().into_iter().find(|r| r.qfi == 3).unwrap();
        assert_eq!((web.uplink_far_id(), web.steer_uplink), (1, None));
        // The steering goes: the rule changes, nothing else.
        let d = s.apply(&json!({ "traffContDecs": { "tc-sfc": { "tcId": "tc-sfc" } } }));
        assert_eq!(d.rules.len(), 1);
        assert_eq!(d.rules[0].steer_uplink, None);
        assert!(!d.rules[0].own_uplink_far());
        assert!(d.flows.is_empty() && d.removed_rules.is_empty());
        // Redirected instead (TS 29.512 redirectInfo): its own FAR again.
        let d = s.apply(
            &json!({ "traffContDecs": { "tc-sfc": { "tcId": "tc-sfc", "redirectInfo": {
            "redirectEnabled": true, "redirectAddressType": "IPV4_ADDR", "redirectServerAddress": "10.201.0.80",
        } } } }),
        );
        let redirect = d.rules[0].redirect.as_ref().unwrap();
        assert_eq!((redirect.address_type, redirect.address.as_str()), (0, "10.201.0.80"));
        assert_eq!(d.rules[0].uplink_far_id(), 100 + u32::from(d.rules[0].id));
        // Disabled: none.
        let d = s.apply(
            &json!({ "traffContDecs": { "tc-sfc": { "tcId": "tc-sfc", "redirectInfo": {
            "redirectEnabled": false, "redirectAddressType": "IPV4_ADDR", "redirectServerAddress": "10.201.0.80",
        } } } }),
        );
        assert_eq!(d.rules[0].redirect, None);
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
            for_upf(&f, Some(Ipv4Addr::new(10, 45, 0, 2)), None),
            "permit out 17 from 10.201.0.2 5000 to 10.45.0.2"
        );
        let ue6: std::net::Ipv6Addr = "fd00:45:0:1::".parse().unwrap();
        let any: FlowDescription = "permit out 17 from any 5000 to assigned".parse().unwrap();
        assert_eq!(
            for_upf(&any, Some(Ipv4Addr::new(10, 45, 0, 2)), Some(ue6)),
            "permit out 17 from any 5000 to assigned",
            "for both families"
        );
        assert_eq!(
            for_upf(&any, None, Some(ue6)),
            "permit out 17 from any 5000 to fd00:45:0:1::"
        );
        let v6: FlowDescription = "permit out 17 from 2001:db8::5 to assigned".parse().unwrap();
        assert_eq!(
            for_upf(&v6, Some(Ipv4Addr::new(10, 45, 0, 2)), Some(ue6)),
            "permit out 17 from 2001:db8::5 to fd00:45:0:1::"
        );
        assert_eq!(
            packet_filter_contents(&v6)[..18],
            [
                [0x21].as_slice(),
                &"2001:db8::5".parse::<std::net::Ipv6Addr>().unwrap().octets(),
                &[128]
            ]
            .concat()[..],
            "IPv6 remote address/prefix length"
        );
    }
}
