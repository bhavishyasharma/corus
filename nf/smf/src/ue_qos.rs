//! QoS the UE asks for (TS 24.501 §6.4.2; TS 23.502 §4.3.3.2, UE
//! requested): the requested QoS rules and QoS flow descriptions of a PDU
//! SESSION MODIFICATION REQUEST go to the PCF as a
//! `UeInitiatedResourceRequest` (RES_MO_RE, TS 29.512), if the PCF asked
//! for that trigger. What the PCF grants reaches the UE in a MODIFICATION
//! COMMAND with the request's PTI; if it grants nothing, the UE gets a
//! MODIFICATION REJECT.
//!
//! One rule operation per request: creating a rule, or deleting one. Other
//! operations, and packet filters this SMF's UPF cannot match, are
//! refused.

use std::net::Ipv4Addr;
use std::sync::Arc;

use corus_nas::gsm::GsmMessage;
use corus_types::flow::{FlowDescription, FlowDirection, Local};
use serde_json::{Value, json};

use crate::Smf;
use crate::gsm::{self, cause};
use crate::session::SmContext;

const REQUESTED_QOS_RULES: u8 = 0x7a;
const REQUESTED_QOS_FLOW_DESCRIPTIONS: u8 = 0x79;

const CREATE: u8 = 0b001;
const DELETE: u8 = 0b010;

/// 5GSM causes (TS 24.501 §9.11.4.2).
const SEMANTIC_ERRORS_IN_PACKET_FILTERS: u8 = 44;
const SYNTACTICAL_ERRORS_IN_PACKET_FILTERS: u8 = 45;
const SEMANTIC_ERROR_IN_THE_QOS_OPERATION: u8 = 83;
const SYNTACTICAL_ERROR_IN_THE_QOS_OPERATION: u8 = 84;

/// A requested QoS rule (TS 24.501 §9.11.4.13).
#[derive(Debug, Clone, PartialEq, Eq)]
struct RequestedRule {
    id: u8,
    op: u8,
    /// Packet filter ID, direction and contents.
    filters: Vec<(u8, FlowDirection, Vec<u8>)>,
    precedence: Option<u8>,
    qfi: Option<u8>,
}

/// A requested QoS flow description (TS 24.501 §9.11.4.12): its QFI, 5QI
/// and guaranteed bit rates (uplink, downlink), in bit/s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RequestedFlow {
    qfi: u8,
    five_qi: Option<u8>,
    gfbr: (Option<u64>, Option<u64>),
}

fn direction(bits: u8) -> Option<FlowDirection> {
    match bits {
        0b01 => Some(FlowDirection::Downlink),
        0b10 => Some(FlowDirection::Uplink),
        0b11 => Some(FlowDirection::Bidirectional),
        _ => None,
    }
}

fn rules(mut b: &[u8]) -> Option<Vec<RequestedRule>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let id = *b.first()?;
        let len = usize::from(u16::from_be_bytes([*b.get(1)?, *b.get(2)?]));
        let body = b.get(3..3 + len)?;
        b = &b[3 + len..];
        let first = *body.first()?;
        let (op, count) = (first >> 5, first & 0x0f);
        let mut rest = &body[1..];
        let mut filters = Vec::new();
        if op == CREATE {
            for _ in 0..count {
                let head = *rest.first()?;
                let n = usize::from(*rest.get(1)?);
                let contents = rest.get(2..2 + n)?.to_vec();
                filters.push((head & 0x0f, direction((head >> 4) & 0x03)?, contents));
                rest = &rest[2 + n..];
            }
        }
        let (precedence, qfi) = match rest {
            [p, q, ..] => (Some(*p), Some(q & 0x3f)),
            _ => (None, None),
        };
        out.push(RequestedRule {
            id,
            op,
            filters,
            precedence,
            qfi,
        });
    }
    Some(out)
}

/// A bit rate parameter: unit and value (TS 24.501 §9.11.4.14 units: 1
/// kbit/s times 4 to the power of (unit - 1) mod 5, times 1000 for each
/// further five).
fn rate(p: &[u8]) -> Option<u64> {
    let (unit, value) = (*p.first()?, u64::from(u16::from_be_bytes([*p.get(1)?, *p.get(2)?])));
    if unit == 0 {
        return None;
    }
    let n = u32::from(unit - 1);
    Some(value * 1000 * 4u64.pow(n % 5) * 1000u64.checked_pow(n / 5)?)
}

fn flows(mut b: &[u8]) -> Option<Vec<RequestedFlow>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let qfi = b.first()? & 0x3f;
        let count = usize::from(b.get(2)? & 0x3f);
        b = &b[3..];
        let mut f = RequestedFlow {
            qfi,
            five_qi: None,
            gfbr: (None, None),
        };
        for _ in 0..count {
            let (id, n) = (*b.first()?, usize::from(*b.get(1)?));
            let p = b.get(2..2 + n)?;
            match id {
                0x01 => f.five_qi = p.first().copied(),
                0x02 => f.gfbr.0 = rate(p),
                0x03 => f.gfbr.1 = rate(p),
                _ => {}
            }
            b = &b[2 + n..];
        }
        out.push(f);
    }
    Some(out)
}

/// A packet filter's contents (TS 24.501 §9.11.4.13), from the UE's side:
/// as a flow description, if it has only what this SMF understands.
fn packet_filter(mut c: &[u8]) -> Option<FlowDescription> {
    let mut f = FlowDescription {
        protocol: None,
        remote: None,
        remote_ports: None,
        local: Local::Assigned,
        local_ports: None,
    };
    let ipv4 = |c: &[u8]| -> Option<(Ipv4Addr, u8)> {
        let addr = Ipv4Addr::new(*c.first()?, *c.get(1)?, *c.get(2)?, *c.get(3)?);
        let mask = u32::from_be_bytes(c.get(4..8)?.try_into().ok()?);
        let len = mask.leading_ones();
        (mask.checked_shl(len).unwrap_or(0) == 0).then_some((addr, len as u8))
    };
    let port = |c: &[u8]| Some(u16::from_be_bytes([*c.first()?, *c.get(1)?]));
    while let Some(&kind) = c.first() {
        c = &c[1..];
        let n = match kind {
            0x01 => 0,
            0x10 | 0x11 => 8,
            0x30 => 1,
            0x40 | 0x50 => 2,
            0x41 | 0x51 => 4,
            _ => return None,
        };
        let v = c.get(..n)?;
        match kind {
            0x10 => f.remote = Some(ipv4(v)?),
            0x11 => {
                let (addr, len) = ipv4(v)?;
                if len != 32 {
                    return None;
                }
                f.local = Local::Address(addr);
            }
            0x30 => f.protocol = Some(v[0]),
            0x40 => f.local_ports = Some((port(v)?, port(v)?)),
            0x41 => f.local_ports = Some((port(v)?, port(&v[2..])?)),
            0x50 => f.remote_ports = Some((port(v)?, port(v)?)),
            0x51 => f.remote_ports = Some((port(v)?, port(&v[2..])?)),
            _ => {}
        }
        c = &c[n..];
    }
    Some(f)
}

/// The `UeInitiatedResourceRequest` for the UE's request, or the 5GSM
/// cause to refuse it with.
fn resource_request(context: &SmContext, request: &GsmMessage) -> Result<Value, u8> {
    if context.sm_policy.is_none() || !context.control.armed("RES_MO_RE") {
        return Err(cause::SERVICE_OPTION_NOT_SUPPORTED);
    }
    let requested = match request.ies.get(REQUESTED_QOS_RULES) {
        Some(b) => rules(b).ok_or(SYNTACTICAL_ERROR_IN_THE_QOS_OPERATION)?,
        None => Vec::new(),
    };
    let descriptions = match request.ies.get(REQUESTED_QOS_FLOW_DESCRIPTIONS) {
        Some(b) => flows(b).ok_or(SYNTACTICAL_ERROR_IN_THE_QOS_OPERATION)?,
        None => Vec::new(),
    };
    let [rule] = requested.as_slice() else {
        return Err(cause::SERVICE_OPTION_NOT_SUPPORTED);
    };
    match rule.op {
        CREATE => {
            if rule.filters.is_empty() {
                return Err(SEMANTIC_ERRORS_IN_PACKET_FILTERS);
            }
            let mut infos = Vec::new();
            for (id, d, contents) in &rule.filters {
                let f = packet_filter(contents).ok_or(SYNTACTICAL_ERRORS_IN_PACKET_FILTERS)?;
                f.datapath_supported().map_err(|_| SEMANTIC_ERRORS_IN_PACKET_FILTERS)?;
                infos.push(json!({
                    "packFiltId": id.to_string(),
                    "packFiltCont": f.to_string(),
                    "flowDirection": d.as_str(),
                }));
            }
            let flow = descriptions
                .iter()
                .find(|f| Some(f.qfi) == rule.qfi && f.qfi != 0)
                .or(descriptions.first());
            let mut qos = json!({
                "5qi": flow.and_then(|f| f.five_qi).unwrap_or(context.policy.five_qi),
            });
            if let Some((Some(ul), Some(dl))) = flow.map(|f| f.gfbr) {
                qos["gbrUl"] = json!(corus_sbi::bitrate::format(ul));
                qos["gbrDl"] = json!(corus_sbi::bitrate::format(dl));
            }
            let mut r = json!({
                "ruleOp": "CREATE_PCC_RULE",
                "packFiltInfo": infos,
                "reqQos": qos,
            });
            if let Some(p) = rule.precedence {
                r["precedence"] = json!(p);
            }
            Ok(r)
        }
        DELETE => {
            let (pcc, filters) = context
                .qos
                .pcc_rule_of(rule.id)
                .ok_or(SEMANTIC_ERROR_IN_THE_QOS_OPERATION)?;
            let infos: Vec<Value> = filters
                .iter()
                .enumerate()
                .map(|(i, (f, d))| {
                    json!({
                        "packFiltId": (i + 1).to_string(),
                        "packFiltCont": f.to_string(),
                        "flowDirection": d.as_str(),
                    })
                })
                .collect();
            Ok(json!({ "ruleOp": "DELETE_PCC_RULE", "pccRuleId": pcc, "packFiltInfo": infos }))
        }
        _ => Err(cause::SERVICE_OPTION_NOT_SUPPORTED),
    }
}

impl Smf {
    /// The UE's PDU SESSION MODIFICATION REQUEST asks for QoS: to the PCF,
    /// in the background. The MODIFICATION REJECT if it is refused at once.
    pub(crate) fn ue_requested_qos(self: &Arc<Self>, reference: &str, request: &GsmMessage) -> Option<Vec<u8>> {
        let context = self.context(reference).ok()?;
        let (psi, pti) = (context.pdu_session_id, request.pti);
        let resource = match resource_request(&context, request) {
            Ok(r) => r,
            Err(cause) => {
                tracing::info!(supi = %context.supi, psi, cause, "UE-requested QoS refused");
                return Some(gsm::modification_reject(psi, pti, cause));
            }
        };
        self.with_context(reference, |c| c.requested_pti = Some(pti));
        let (smf, reference) = (self.clone(), reference.to_string());
        tokio::spawn(async move { smf.ask_pcf_for_ue(&reference, resource).await });
        None
    }

    /// RES_MO_RE to the PCF; what it decides is enforced and told to the
    /// UE, or if nothing changes, the UE's request is rejected.
    async fn ask_pcf_for_ue(self: &Arc<Self>, reference: &str, resource: Value) {
        let Ok(context) = self.context(reference) else { return };
        let (supi, psi) = (&context.supi, context.pdu_session_id);
        let Some(uri) = &context.sm_policy else { return };
        let url = format!("{}/update", uri.trim_end_matches('/'));
        let data = json!({ "repPolicyCtrlReqTriggers": ["RES_MO_RE"], "ueInitResReq": resource });
        tracing::info!(%supi, psi, op = %resource["ruleOp"], "UE-requested QoS to the PCF");
        let decision = match self.client.post::<_, Value>(&url, &data).await {
            Ok(r) => r.body.unwrap_or_default(),
            Err(e) => {
                tracing::warn!(%supi, psi, error = %e, "SM policy update failed");
                Value::Null
            }
        };
        if decision.is_object() {
            let failures = self.enforce(reference, &decision).await;
            if !failures.is_empty() {
                let report = json!({ "ruleReports": crate::policy::rule_reports(&failures) });
                self.update_sm_policy(reference, report, false).await;
            }
        }
        let granted = self.context(reference).is_ok_and(|c| c.qos != context.qos);
        if granted {
            return;
        }
        let mut pti = None;
        self.with_context(reference, |c| pti = c.requested_pti.take());
        let Some(pti) = pti else { return };
        tracing::info!(%supi, psi, "UE-requested QoS not granted; modification rejected");
        let reject = gsm::modification_reject(psi, pti, cause::REQUEST_REJECTED_UNSPECIFIED);
        if let Err(e) = self.n1n2_transfer(&context, Some(reject), None).await {
            tracing::warn!(%supi, psi, error = %e, "modification reject: N1N2 transfer failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requested_rule_and_flow_decode() {
        // Rule 0, create, one bidirectional filter: protocol 17 to remote
        // 10.1.2.3/32 port 5060; precedence 10, QFI 0.
        let contents = [0x10, 10, 1, 2, 3, 255, 255, 255, 255, 0x30, 17, 0x50, 0x13, 0xc4];
        let mut body = vec![CREATE << 5 | 1, 0x31, contents.len() as u8];
        body.extend_from_slice(&contents);
        body.extend_from_slice(&[10, 0]);
        let mut ie = vec![0, 0, body.len() as u8];
        ie.extend(body);
        let r = rules(&ie).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].op, CREATE);
        assert_eq!(r[0].precedence, Some(10));
        let (id, d, c) = &r[0].filters[0];
        assert_eq!((*id, *d), (1, FlowDirection::Bidirectional));
        let f = packet_filter(c).unwrap();
        assert_eq!(f.remote, Some((Ipv4Addr::new(10, 1, 2, 3), 32)));
        assert_eq!(f.protocol, Some(17));
        assert_eq!(f.remote_ports, Some((5060, 5060)));
        assert_eq!(f.local, Local::Assigned);

        // QFI 0, create, three parameters: 5QI 1, GFBR 64 kbit/s up, 2 Mbit/s down.
        let flow = [
            0,
            CREATE << 5,
            0x40 | 3,
            0x01,
            1,
            1,
            0x02,
            3,
            0x01,
            0,
            64,
            0x03,
            3,
            0x06,
            0,
            2,
        ];
        let f = flows(&flow).unwrap();
        assert_eq!(f[0].five_qi, Some(1));
        assert_eq!(f[0].gfbr, (Some(64_000), Some(2_000_000)));
    }

    #[test]
    fn encoded_filters_read_back() {
        let f: FlowDescription = "permit out 17 from 10.9.8.7 4000 to assigned".parse().unwrap();
        let rule = crate::qos::Rule {
            id: 3,
            precedence: 7,
            qfi: 2,
            filters: vec![(f, FlowDirection::Uplink)],
            gate: crate::qos::Gate::OPEN,
        };
        let ie = crate::qos::qos_rules(&[rule], &[], &[]);
        let r = rules(&ie).unwrap();
        assert_eq!(packet_filter(&r[0].filters[0].2), Some(f));
        assert_eq!(r[0].filters[0].1, FlowDirection::Uplink);
        assert_eq!((r[0].precedence, r[0].qfi), (Some(7), Some(2)));
    }
}
