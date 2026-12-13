//! SM policy from the PCF (Npcf_SMPolicyControl, TS 29.512; TS 23.502
//! §4.3.2.2.1 step 7): the SMF opens an SM policy association for each PDU
//! session with the subscribed Session-AMBR and default QoS, and applies
//! the session rule the PCF authorises. Without a PCF (none configured or
//! found through the NRF), or if it cannot be reached, the SMF applies its
//! local policy: the subscription (TS 23.503 §6.2.1). The PCF can change
//! the decision later (`UpdateNotify`, TS 29.512 §4.2.3.2), which the SMF
//! applies with a network-requested PDU session modification
//! ([`crate::pdu_session`]).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use corus_nas::types::SNssai;
use serde_json::{Value, json};

use crate::Smf;
use crate::subscription::SessionPolicy;

const BASE_PATH: &str = "/npcf-smpolicycontrol/v1";

fn bitrate(kbps: u32) -> String {
    corus_sbi::bitrate::format(u64::from(kbps) * 1000)
}

fn kbps(rate: &Value) -> Option<u32> {
    let bps = corus_sbi::bitrate::parse(rate.as_str()?)?;
    Some(u32::try_from(bps / 1000).unwrap_or(u32::MAX))
}

/// The subscribed Session-AMBR (`Ambr`) of a policy.
pub fn subs_sess_ambr(p: &SessionPolicy) -> Value {
    json!({ "uplink": bitrate(p.ambr_uplink_kbps), "downlink": bitrate(p.ambr_downlink_kbps) })
}

/// The subscribed default QoS (`SubscribedDefaultQos`) of a policy.
pub fn subs_def_qos(p: &SessionPolicy) -> Value {
    json!({ "5qi": p.five_qi, "arp": p.arp.to_json() })
}

/// What a PDU session is, for the PCF.
#[derive(Debug, Clone)]
pub struct SessionInfo<'a> {
    pub supi: &'a str,
    pub pdu_session_id: u8,
    pub dnn: &'a str,
    pub slice: SNssai,
    /// The UE's address, which the PCF binds to itself at the BSF.
    pub ue_ipv4: std::net::Ipv4Addr,
    /// Where the PCF would notify the SMF of policy changes.
    pub notification_uri: String,
}

/// What the PCF asked of the SMF besides the rules themselves: the policy
/// control request triggers to report (TS 29.512 §4.2.4), when to ask
/// again (`revalidationTime`), which PCC rules to report once allocated
/// (`lastReqRuleData`), and the PCC rules held back by their condition data
/// (`conds`).
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct PolicyControl {
    pub triggers: BTreeSet<String>,
    pub revalidation: Option<DateTime<Utc>>,
    /// PCC rules to report with SUCC_RES_ALLO once their resources are
    /// allocated, not yet reported.
    pub allocation_wanted: BTreeSet<String>,
    /// The session rule's ID.
    pub session_rule: Option<String>,
    /// Condition data by ID.
    conds: BTreeMap<String, Value>,
    /// PCC rules with condition data, as the PCF gave them, by ID.
    conditional: BTreeMap<String, Value>,
    /// Bumped with each decision, so that a timer set for an earlier one
    /// does nothing.
    pub generation: u64,
}

/// A time in a decision (`DateTime`, TS 29.571).
fn time(v: &Value) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(v.as_str()?)
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

impl PolicyControl {
    pub fn armed(&self, trigger: &str) -> bool {
        self.triggers.contains(trigger)
    }

    /// Take in a decision (all of it at creation, the changes in an
    /// update), and return it with the PCC rules whose condition data does
    /// not hold at `now` taken out (`null`: removed if they were in force).
    pub fn take(&mut self, decision: &Value, now: DateTime<Utc>) -> Value {
        self.generation += 1;
        match decision.get("policyCtrlReqTriggers") {
            Some(Value::Null) => self.triggers.clear(),
            Some(Value::Array(t)) => {
                self.triggers = t.iter().filter_map(|v| v.as_str()).map(str::to_string).collect();
            }
            _ => {}
        }
        if let Some(t) = decision.get("revalidationTime") {
            self.revalidation = time(t);
        }
        if let Some(Value::Array(data)) = decision.get("lastReqRuleData") {
            self.allocation_wanted = data
                .iter()
                .filter(|d| {
                    d["reqData"]
                        .as_array()
                        .is_some_and(|r| r.iter().any(|x| x == "SUCC_RES_ALLO"))
                })
                .flat_map(|d| d["refPccRuleIds"].as_array().cloned().unwrap_or_default())
                .filter_map(|r| r.as_str().map(str::to_string))
                .collect();
        }
        if let Some(id) = decision["sessRules"]
            .as_object()
            .and_then(|r| r.iter().find(|(_, v)| !v.is_null()))
            .map(|(id, _)| id.clone())
        {
            self.session_rule = Some(id);
        }
        let mut changed_conds = BTreeSet::new();
        match decision.get("conds") {
            Some(Value::Null) => {
                changed_conds.extend(self.conds.keys().cloned());
                self.conds.clear();
            }
            Some(Value::Object(c)) => {
                for (id, v) in c {
                    changed_conds.insert(id.clone());
                    if v.is_null() {
                        self.conds.remove(id);
                    } else {
                        self.conds.insert(id.clone(), v.clone());
                    }
                }
            }
            _ => {}
        }
        let mut out = decision.clone();
        for (id, v) in decision["pccRules"].as_object().into_iter().flatten() {
            if v.get("refCondData").is_some_and(|c| !c.is_null()) {
                self.conditional.insert(id.clone(), v.clone());
                out["pccRules"][id] = self.in_force(v, now);
            } else {
                self.conditional.remove(id);
            }
        }
        // Rules whose condition data changed.
        for (id, v) in &self.conditional {
            let cond = v["refCondData"].as_str().unwrap_or_default();
            if changed_conds.contains(cond) && decision["pccRules"].get(id).is_none() {
                out["pccRules"][id] = self.in_force(v, now);
            }
        }
        out
    }

    /// A conditional PCC rule if its condition data holds at `now`, else
    /// `null`. Condition data that is missing holds nowhere.
    fn in_force(&self, rule: &Value, now: DateTime<Utc>) -> Value {
        let holds = rule["refCondData"]
            .as_str()
            .and_then(|c| self.conds.get(c))
            .is_some_and(|c| {
                time(&c["activationTime"]).is_none_or(|t| t <= now)
                    && time(&c["deactivationTime"]).is_none_or(|t| t > now)
            });
        if holds { rule.clone() } else { Value::Null }
    }

    /// The conditional PCC rules as they are at `now`: a decision to apply
    /// when a condition's time comes.
    pub fn due(&self, now: DateTime<Utc>) -> Value {
        let rules: serde_json::Map<String, Value> = self
            .conditional
            .iter()
            .map(|(id, v)| (id.clone(), self.in_force(v, now)))
            .collect();
        json!({ "pccRules": rules })
    }

    /// When the next condition comes into or out of force, after `now`.
    pub fn next_condition(&self, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        self.conditional
            .values()
            .filter_map(|r| self.conds.get(r["refCondData"].as_str()?))
            .flat_map(|c| [time(&c["activationTime"]), time(&c["deactivationTime"])])
            .flatten()
            .filter(|t| *t > now)
            .min()
    }
}

/// Rule reports (`RuleReport`, TS 29.512) for PCC rules not enforced: one per
/// failure code.
pub fn rule_reports(failures: &[crate::qos::Failure]) -> Vec<Value> {
    let mut by_code: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for f in failures {
        by_code.entry(f.code).or_default().push(&f.rule);
    }
    by_code
        .into_iter()
        .map(|(code, rules)| json!({ "pccRuleIds": rules, "ruleStatus": "INACTIVE", "failureCode": code }))
        .collect()
}

/// The policy in an `SmPolicyDecision`'s session rule (TS 29.512
/// §5.6.2.7; one is expected), with `current` for what it leaves out.
pub fn decided(decision: &Value, current: SessionPolicy) -> SessionPolicy {
    let rule = decision["sessRules"]
        .as_object()
        .and_then(|rules| rules.values().next())
        .cloned()
        .unwrap_or_default();
    let ambr = &rule["authSessAmbr"];
    let qos = &rule["authDefQos"];
    SessionPolicy {
        ambr_uplink_kbps: kbps(&ambr["uplink"]).unwrap_or(current.ambr_uplink_kbps),
        ambr_downlink_kbps: kbps(&ambr["downlink"]).unwrap_or(current.ambr_downlink_kbps),
        five_qi: qos["5qi"]
            .as_u64()
            .and_then(|v| u8::try_from(v).ok())
            .unwrap_or(current.five_qi),
        arp: crate::qos::Arp::from_json(&qos["arp"], current.arp),
        up_security: current.up_security,
    }
}

impl Smf {
    /// The PCF to use: configured, or else discovered through the NRF.
    /// `None` if there is none.
    async fn pcf_api_root(&self) -> Option<String> {
        if let Some(root) = &self.config.pcf_api_root {
            return Some(root.trim_end_matches('/').to_string());
        }
        match self
            .nrf
            .as_ref()?
            .discover_api_root("PCF", "SMF", "npcf-smpolicycontrol")
            .await
        {
            Ok(root) => root,
            Err(e) => {
                tracing::warn!(error = %e, "PCF discovery failed");
                None
            }
        }
    }

    /// Open an SM policy association: its resource URI, the authorised
    /// policy and the whole decision (for its PCC rules), or `None` if the
    /// local policy applies (no PCF, or it failed).
    pub(crate) async fn create_sm_policy(
        &self,
        session: &SessionInfo<'_>,
        subscribed: Option<SessionPolicy>,
    ) -> Option<(String, SessionPolicy, Value)> {
        let root = self.pcf_api_root().await?;
        let mut slice = json!({ "sst": session.slice.sst });
        if let Some(sd) = session.slice.sd {
            slice["sd"] = json!(hex::encode(sd));
        }
        let mut context = json!({
            "supi": session.supi,
            "pduSessionId": session.pdu_session_id,
            "pduSessionType": "IPV4",
            "dnn": session.dnn,
            "notificationUri": session.notification_uri,
            "sliceInfo": slice,
            "ipv4Address": session.ue_ipv4.to_string(),
            "accessType": "3GPP_ACCESS",
            "ratType": "NR",
        });
        if let Some(s) = subscribed {
            context["subsSessAmbr"] = subs_sess_ambr(&s);
            context["subsDefQos"] = subs_def_qos(&s);
        }
        let url = format!("{root}{BASE_PATH}/sm-policies");
        let response = match self.client.post::<_, Value>(&url, &context).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(supi = session.supi, error = %e, "SM policy association failed; local policy applies");
                return None;
            }
        };
        let Some(location) = response
            .headers
            .get(http::header::LOCATION)
            .and_then(|l| l.to_str().ok())
            .map(str::to_string)
        else {
            tracing::warn!(supi = session.supi, "SM policy association without a Location");
            return None;
        };
        let decision = response.body.unwrap_or_default();
        let fallback = subscribed.unwrap_or(SessionPolicy {
            ambr_uplink_kbps: 1_000_000,
            ambr_downlink_kbps: 1_000_000,
            five_qi: crate::gsm::DEFAULT_5QI,
            arp: crate::qos::Arp::default(),
            up_security: None,
        });
        let policy = decided(&decision, fallback);
        tracing::info!(
            supi = session.supi,
            psi = session.pdu_session_id,
            ambr_uplink_kbps = policy.ambr_uplink_kbps,
            ambr_downlink_kbps = policy.ambr_downlink_kbps,
            five_qi = policy.five_qi,
            "SM policy from the PCF"
        );
        Some((location, policy, decision))
    }

    /// Npcf_SMPolicyControl_Update (TS 29.512 §4.2.4): tell the PCF what
    /// happened (`SmPolicyUpdateContextData`: the triggers met, rule
    /// reports), and enforce the decision it answers with. With
    /// `report_failures`, rules of that decision that cannot be enforced are
    /// reported in another update; not when this one was itself a report,
    /// so that the two cannot go back and forth.
    ///
    /// Boxed, with a named type: enforcing the answer can lead back here.
    pub(crate) fn update_sm_policy<'a>(
        self: &'a Arc<Self>,
        reference: &'a str,
        data: Value,
        report_failures: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(self.update_sm_policy_now(reference, data, report_failures))
    }

    async fn update_sm_policy_now(self: &Arc<Self>, reference: &str, data: Value, report_failures: bool) {
        let Ok(context) = self.context(reference) else { return };
        let Some(uri) = &context.sm_policy else { return };
        let (supi, psi) = (&context.supi, context.pdu_session_id);
        let url = format!("{}/update", uri.trim_end_matches('/'));
        tracing::info!(%supi, psi, triggers = %data["repPolicyCtrlReqTriggers"], "SM policy update to the PCF");
        let decision = match self.client.post::<_, Value>(&url, &data).await {
            Ok(r) => r.body.unwrap_or_default(),
            Err(e) => {
                tracing::warn!(%supi, psi, error = %e, "SM policy update failed");
                return;
            }
        };
        if !decision.is_object() {
            return;
        }
        let failures = self.enforce(reference, &decision).await;
        if report_failures && !failures.is_empty() {
            let report = json!({ "ruleReports": rule_reports(&failures) });
            self.update_sm_policy(reference, report, false).await;
        }
    }

    /// Report PCC rules no longer enforced (the gNB or the UE did not take
    /// them): rule reports, INACTIVE, RES_ALLO_FAIL (TS 29.512 §4.2.4).
    pub(crate) async fn report_rules_failed(self: &Arc<Self>, reference: &str, rules: Vec<String>) {
        if rules.is_empty() {
            return;
        }
        let failures: Vec<crate::qos::Failure> = rules
            .into_iter()
            .map(|rule| crate::qos::Failure {
                rule,
                code: "RES_ALLO_FAIL",
                reason: String::new(),
            })
            .collect();
        let data = json!({ "ruleReports": rule_reports(&failures) });
        self.update_sm_policy(reference, data, true).await;
    }

    /// Ask the PCF again at the decision's `revalidationTime`, with
    /// RE_TIMEOUT, and apply its conditional PCC rules as their times come.
    pub(crate) fn schedule(self: &Arc<Self>, reference: &str) {
        let Ok(c) = self.context(reference) else { return };
        let control = &c.control;
        let now = Utc::now();
        let generation = control.generation;
        let at = |t: DateTime<Utc>| (t - now).to_std().unwrap_or_default();
        if let Some(t) = control.revalidation.filter(|_| control.armed("RE_TIMEOUT")) {
            let (smf, reference, wait) = (self.clone(), reference.to_string(), at(t));
            tokio::spawn(async move {
                tokio::time::sleep(wait).await;
                let current = smf
                    .context(&reference)
                    .is_ok_and(|c| c.control.generation == generation);
                if current {
                    smf.with_context(&reference, |c| c.control.revalidation = None);
                    let data = json!({ "repPolicyCtrlReqTriggers": ["RE_TIMEOUT"] });
                    smf.update_sm_policy(&reference, data, true).await;
                }
            });
        }
        if let Some(t) = control.next_condition(now) {
            let (smf, reference, wait) = (self.clone(), reference.to_string(), at(t));
            tokio::spawn(async move {
                tokio::time::sleep(wait).await;
                let Ok(c) = smf.context(&reference) else { return };
                if c.control.generation != generation {
                    return;
                }
                tracing::info!(supi = %c.supi, psi = c.pdu_session_id, "PCC rule conditions changed");
                let due = c.control.due(Utc::now());
                smf.policy_decided(reference, due).await;
            });
        }
    }

    /// Delete an SM policy association (TS 29.512 §4.2.5), as the session
    /// ends.
    pub(crate) async fn delete_sm_policy(&self, uri: &str) {
        let url = format!("{}/delete", uri.trim_end_matches('/'));
        if let Err(e) = self.client.post::<_, Value>(&url, &json!({})).await {
            tracing::warn!(%uri, error = %e, "deleting the SM policy association failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_and_conditions() {
        let now: DateTime<Utc> = "2026-12-11T10:00:00Z".parse().unwrap();
        let mut c = PolicyControl::default();
        let rule = json!({ "pccRuleId": "night", "refCondData": "c1", "precedence": 5 });
        let decision = json!({
            "sessRules": { "s1": { "sessRuleId": "s1" } },
            "policyCtrlReqTriggers": ["RE_TIMEOUT", "QOS_NOTIF"],
            "revalidationTime": "2026-12-11T11:00:00Z",
            "lastReqRuleData": [{ "refPccRuleIds": ["voice"], "reqData": ["SUCC_RES_ALLO"] }],
            "conds": { "c1": { "condId": "c1", "activationTime": "2026-12-11T10:30:00Z", "deactivationTime": "2026-12-11T12:00:00Z" } },
            "pccRules": { "night": rule, "web": { "pccRuleId": "web" } },
        });
        let taken = c.take(&decision, now);
        assert!(c.armed("QOS_NOTIF") && !c.armed("SCNN_CH"));
        assert_eq!(c.revalidation, Some("2026-12-11T11:00:00Z".parse().unwrap()));
        assert!(c.allocation_wanted.contains("voice"));
        assert_eq!(c.session_rule.as_deref(), Some("s1"));
        assert!(taken["pccRules"]["night"].is_null(), "not yet in force");
        assert_eq!(taken["pccRules"]["web"]["pccRuleId"], "web");
        let at = c.next_condition(now).unwrap();
        assert_eq!(at, "2026-12-11T10:30:00Z".parse::<DateTime<Utc>>().unwrap());
        assert_eq!(c.due(at)["pccRules"]["night"], rule);
        assert_eq!(c.next_condition(at), Some("2026-12-11T12:00:00Z".parse().unwrap()));
        // The condition goes: so does the rule.
        let taken = c.take(&json!({ "conds": { "c1": null } }), at);
        assert!(taken["pccRules"]["night"].is_null());
        // The triggers go.
        c.take(&json!({ "policyCtrlReqTriggers": null }), now);
        assert!(c.triggers.is_empty());
    }

    #[test]
    fn reports_by_code() {
        let f = |rule: &str, code| crate::qos::Failure {
            rule: rule.into(),
            code,
            reason: String::new(),
        };
        let reports = rule_reports(&[
            f("a", "RES_ALLO_FAIL"),
            f("b", "MISS_FLOW_INFO"),
            f("c", "RES_ALLO_FAIL"),
        ]);
        assert_eq!(reports.len(), 2);
        assert_eq!(
            reports[1],
            json!({ "pccRuleIds": ["a", "c"], "ruleStatus": "INACTIVE", "failureCode": "RES_ALLO_FAIL" })
        );
    }

    #[test]
    fn bit_rates() {
        assert_eq!(bitrate(1_000_000), "1 Gbps");
        assert_eq!(kbps(&json!("100 Mbps")), Some(100_000));
        assert_eq!(kbps(&json!("fast")), None);
    }
}
