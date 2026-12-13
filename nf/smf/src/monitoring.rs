//! Usage monitoring (TS 29.512, ADR 0017): the PCF's usage monitoring
//! data (`umDecs`) for the session (its session rule's `refUmData`) and for
//! PCC rules (theirs). Each key has a monitoring URR on the PDRs it covers,
//! with its volume and time threshold (time without traffic for the
//! inactivity time not counted).
//!
//! The SMF counts each key's usage since its last report to the PCF, from
//! the UPF's reports, queries and removals, at the anchor and at an uplink
//! classifier. When a key's threshold is reached, the SMF reports to the
//! PCF (US_RE, if the PCF armed it): `accuUsageReports` with the usage (the
//! volume, and the time for a key monitored by time), the usage before and
//! after the monitoring time if it passed. The key is then
//! disarmed until the PCF provides it again. The PCF may also ask for a
//! report now (`lastReqUsageData`). A key that goes is reported with its
//! last usage, and at the end of the session every key's last usage goes in
//! the SM policy delete request.
//!
//! At the monitoring time, the usage so far is taken (Query URR) and kept
//! apart; the next threshold applies from then.
//!
//! Thresholds are enforced at the anchor; the classifier's usage counts
//! when it reaches the SMF (its URRs report periodically), so a threshold
//! crossed by it is seen at the next report.

use std::sync::Arc;

use corus_pfcp::ies::VolumeMeasurement;
use serde_json::{Value, json};

use crate::Smf;
use crate::qos::{Limit, SessionQos, UsageMonitoring};
use crate::session::{self, SmContext, UrrUsage};

/// A monitoring key's state.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Monitored {
    /// The usage since the last report to the PCF; since the monitoring
    /// time once it passed.
    #[serde(with = "crate::kept::volume")]
    pub used: VolumeMeasurement,
    /// The usage before the monitoring time, once it passed.
    #[serde(default, with = "crate::kept::opt_volume")]
    pub before: Option<VolumeMeasurement>,
    /// The time counted, in seconds, likewise (H6b).
    #[serde(default)]
    pub seconds: u64,
    #[serde(default)]
    pub before_seconds: Option<u64>,
    /// Whether its threshold is armed.
    pub armed: bool,
}

impl Monitored {
    /// The threshold in force: the next one once the monitoring time
    /// passed (if there is one); none if disarmed.
    fn threshold(&self, m: &UsageMonitoring) -> Limit {
        match (self.armed, self.before) {
            (false, _) => Limit::default(),
            (true, Some(_)) if !m.next.is_empty() => m.next,
            (true, _) => m.threshold,
        }
    }

    fn reached(&self, m: &UsageMonitoring) -> bool {
        let t = self.threshold(m);
        !t.is_empty() && t.reached(self.used.uplink_octets, self.used.downlink_octets, self.seconds)
    }

    /// Count `measured` more.
    fn count(&mut self, measured: &session::Measured) {
        self.used = session::add(&self.used, &measured.volume);
        self.seconds += measured.seconds.unwrap_or(0);
    }

    /// Keep what was counted apart, at the monitoring time.
    fn split(&mut self) {
        self.before = Some(self.used);
        self.before_seconds = Some(self.seconds);
        self.used = VolumeMeasurement::default();
        self.seconds = 0;
    }

    /// Its `AccuUsageReport` (TS 29.512), with the time if `timed`, and the
    /// count started again.
    fn report(&mut self, key: &str, timed: bool) -> Value {
        let volume = |v: &VolumeMeasurement| (v.uplink_octets + v.downlink_octets, v.uplink_octets, v.downlink_octets);
        let mut r = json!({ "refUmIds": key });
        let (now, next) = match self.before.take() {
            Some(before) => (before, Some(self.used)),
            None => (self.used, None),
        };
        let (total, ul, dl) = volume(&now);
        r["volUsage"] = json!(total);
        r["volUsageUplink"] = json!(ul);
        r["volUsageDownlink"] = json!(dl);
        if let Some(next) = next {
            let (total, ul, dl) = volume(&next);
            r["nextVolUsage"] = json!(total);
            r["nextVolUsageUplink"] = json!(ul);
            r["nextVolUsageDownlink"] = json!(dl);
        }
        if timed {
            match self.before_seconds.take() {
                Some(before) => {
                    r["timeUsage"] = json!(before);
                    r["nextTimeUsage"] = json!(self.seconds);
                }
                None => r["timeUsage"] = json!(self.seconds),
            }
        }
        self.before_seconds = None;
        self.used = VolumeMeasurement::default();
        self.seconds = 0;
        r
    }
}

/// Add monitoring URRs' usage to their keys in `c`: the keys whose
/// thresholds it reached, disarmed (so reported once).
pub(crate) fn add(c: &mut SmContext, usage: &[UrrUsage]) -> Vec<String> {
    let mut reached = Vec::new();
    for (id, v) in usage {
        let Some(key) = c.qos.monitoring_urrs().get(id).cloned() else {
            continue;
        };
        let st = c.monitored.entry(key.clone()).or_default();
        st.count(v);
        if let Some(m) = c.qos.monitoring(&key)
            && st.reached(m)
        {
            st.armed = false;
            reached.push(key);
        }
    }
    reached
}

/// The last reports of every key in use in `c`, with `usage` (from the
/// PFCP session's deletion): for the SM policy delete request.
pub fn final_reports(c: &SmContext, usage: &[UrrUsage]) -> Vec<Value> {
    let mut c = c.clone();
    add(&mut c, usage);
    let keys: Vec<String> = c.qos.monitoring_urrs().values().cloned().collect();
    keys.iter()
        .map(|k| {
            let timed = c.qos.monitoring(k).is_some_and(UsageMonitoring::timed);
            c.monitored.entry(k.clone()).or_default().report(k, timed)
        })
        .collect()
}

impl Smf {
    /// Monitoring URRs' usage, from the UPF, for the session with
    /// `local_seid` (its anchor's or classifier's).
    pub fn usage_monitored(self: &Arc<Self>, local_seid: u64, usage: &[UrrUsage]) {
        let reference = self
            .contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|(_, c)| c.has_seid(local_seid))
            .map(|(r, _)| r.clone());
        if let Some(reference) = reference {
            self.add_monitored(&reference, usage);
        }
    }

    /// Monitoring URRs' usage for the session `reference`: keys whose
    /// thresholds it reached are reported to the PCF, if it armed US_RE.
    pub(crate) fn add_monitored(self: &Arc<Self>, reference: &str, usage: &[UrrUsage]) {
        let mut armed = false;
        let mut reached = Vec::new();
        self.with_context(reference, |c| {
            reached = add(c, usage);
            armed = c.control.armed("US_RE");
        });
        if armed && !reached.is_empty() {
            let (smf, reference) = (self.clone(), reference.to_string());
            tokio::spawn(async move { smf.report_monitored(&reference, reached, true).await });
        }
    }

    /// Report keys `keys` to the PCF (US_RE, `accuUsageReports`); with
    /// `disarm` (their thresholds were reached), their URRs disarmed until
    /// it provides them again.
    async fn report_monitored(self: &Arc<Self>, reference: &str, keys: Vec<String>, disarm: bool) {
        let mut reports = Vec::new();
        let mut context = None;
        self.with_context(reference, |c| {
            for k in &keys {
                let timed = c.qos.monitoring(k).is_some_and(UsageMonitoring::timed);
                reports.push(c.monitored.entry(k.clone()).or_default().report(k, timed));
            }
            context = Some(c.clone());
        });
        let Some(c) = context else { return };
        if disarm {
            for urr in keys.iter().filter_map(|k| c.qos.monitoring_urr(k)) {
                if let Err(e) = session::set_monitoring(self.n4(c.upf), c.upf_seid, urr, Limit::default()).await {
                    tracing::warn!(supi = %c.supi, error = %e, "disarming a monitoring URR failed");
                }
            }
        }
        tracing::info!(supi = %c.supi, psi = c.pdu_session_id, ?keys, "usage monitoring report to the PCF");
        let data = json!({ "repPolicyCtrlReqTriggers": ["US_RE"], "accuUsageReports": reports });
        self.update_sm_policy(reference, data, true).await;
    }

    /// The session's monitoring keys from the start: armed, with their
    /// monitoring times watched.
    pub(crate) fn monitoring_started(self: &Arc<Self>, reference: &str) {
        let Ok(c) = self.context(reference) else { return };
        let keys: Vec<String> = c.qos.monitoring_urrs().values().cloned().collect();
        self.with_context(reference, |c| {
            for k in &keys {
                c.monitored.entry(k.clone()).or_default().armed = true;
            }
        });
        for k in keys {
            self.watch_monitoring_time(reference, &c.qos, &k);
        }
    }

    /// After a decision (`old` the QoS before it): keys that went are
    /// reported with their last usage (`gone`, from their URRs' removal);
    /// keys it `provided` are armed again, at the UPF too; and a report is
    /// sent now if it asked for one.
    pub(crate) async fn monitoring_changed(
        self: &Arc<Self>,
        reference: &str,
        old: &SessionQos,
        gone: &[UrrUsage],
        provided: &[String],
        requested: Option<Vec<String>>,
    ) {
        let Ok(c) = self.context(reference) else { return };
        // Keys that went: their last usage reported, if US_RE is armed.
        let went: Vec<String> = old
            .monitoring_urrs()
            .values()
            .filter(|k| c.qos.monitoring_urr(k).is_none())
            .cloned()
            .collect();
        if !went.is_empty() {
            let mut reports = Vec::new();
            self.with_context(reference, |c| {
                for (id, v) in gone {
                    if let Some(k) = old.monitoring_urrs().get(id) {
                        c.monitored.entry(k.clone()).or_default().count(v);
                    }
                }
                for k in &went {
                    if let Some(mut st) = c.monitored.remove(k) {
                        let timed = old.monitoring(k).is_some_and(UsageMonitoring::timed);
                        reports.push(st.report(k, timed));
                    }
                }
            });
            if c.control.armed("US_RE") && !reports.is_empty() {
                let data = json!({ "repPolicyCtrlReqTriggers": ["US_RE"], "accuUsageReports": reports });
                let (smf, reference) = (self.clone(), reference.to_string());
                tokio::spawn(async move { smf.update_sm_policy(&reference, data, true).await });
            }
        }
        // Keys provided: armed again.
        for k in provided {
            let (Some(urr), Some(m)) = (c.qos.monitoring_urr(k), c.qos.monitoring(k)) else {
                continue;
            };
            let mut threshold = Limit::default();
            self.with_context(reference, |c| {
                let st = c.monitored.entry(k.clone()).or_default();
                st.armed = true;
                threshold = st.threshold(m);
            });
            // A URR new with this decision has its threshold already.
            if old.monitoring_urr(k) == Some(urr)
                && let Err(e) = session::set_monitoring(self.n4(c.upf), c.upf_seid, urr, threshold).await
            {
                tracing::warn!(supi = %c.supi, error = %e, "arming a monitoring URR failed");
            }
            self.watch_monitoring_time(reference, &c.qos, k);
        }
        if let Some(asked) = requested {
            self.usage_requested(reference, asked).await;
        }
    }

    /// The PCF asked for a report now (`lastReqUsageData`): of keys
    /// `asked`, or of all if none are named. Their usage so far is taken
    /// (Query URR) and reported; they stay armed.
    async fn usage_requested(self: &Arc<Self>, reference: &str, asked: Vec<String>) {
        let Ok(c) = self.context(reference) else { return };
        let keys: Vec<String> = c
            .qos
            .monitoring_urrs()
            .values()
            .filter(|k| asked.is_empty() || asked.contains(k))
            .cloned()
            .collect();
        if keys.is_empty() {
            return;
        }
        let urrs: Vec<u32> = keys.iter().filter_map(|k| c.qos.monitoring_urr(k)).collect();
        let mut usage = Vec::new();
        match session::query_all(self.n4(c.upf), c.upf_seid, &urrs).await {
            Ok((total, more)) => {
                self.add_usage(c.local_seid, &total);
                usage.extend(more);
            }
            Err(e) => tracing::warn!(supi = %c.supi, error = %e, "querying the monitoring URRs failed"),
        }
        // At an uplink classifier too (ADR 0016).
        if let (Some(edge), Some(b)) = (c.edge, &c.breakout) {
            let at_edge: Vec<u32> = urrs.iter().filter(|u| b.urrs.contains(u)).copied().collect();
            if !at_edge.is_empty() {
                match session::query_all(self.n4(edge.upf), edge.upf_seid, &at_edge).await {
                    Ok((total, more)) => {
                        self.add_usage(c.local_seid, &total);
                        usage.extend(more);
                    }
                    Err(e) => {
                        tracing::warn!(supi = %c.supi, error = %e, "querying the classifier's monitoring URRs failed")
                    }
                }
            }
        }
        self.with_context(reference, |c| {
            add(c, &usage);
        });
        self.report_monitored(reference, keys, false).await;
    }

    /// At key `key`'s monitoring time, if it is ahead: the usage so far
    /// taken and kept apart, and the next threshold armed.
    fn watch_monitoring_time(self: &Arc<Self>, reference: &str, qos: &SessionQos, key: &str) {
        let Some(at) = qos.monitoring(key).and_then(|m| m.monitoring_time) else {
            return;
        };
        let Ok(wait) = (at - chrono::Utc::now()).to_std() else {
            tracing::info!(um = key, "a monitoring time already past; ignored");
            return;
        };
        let (smf, reference, key) = (self.clone(), reference.to_string(), key.to_string());
        tokio::spawn(async move {
            tokio::time::sleep(wait).await;
            smf.monitoring_time(&reference, &key, at).await;
        });
    }

    async fn monitoring_time(self: &Arc<Self>, reference: &str, key: &str, at: chrono::DateTime<chrono::Utc>) {
        let Ok(c) = self.context(reference) else { return };
        let (Some(urr), Some(m)) = (c.qos.monitoring_urr(key), c.qos.monitoring(key)) else {
            return;
        };
        // Only for the monitoring time still in force, once.
        if m.monitoring_time != Some(at) || c.monitored.get(key).is_some_and(|s| s.before.is_some()) {
            return;
        }
        let usage = match session::query_all(self.n4(c.upf), c.upf_seid, &[urr]).await {
            Ok((total, usage)) => {
                self.add_usage(c.local_seid, &total);
                usage
            }
            Err(e) => {
                tracing::warn!(supi = %c.supi, error = %e, "querying a monitoring URR failed");
                Vec::new()
            }
        };
        let mut threshold = Limit::default();
        self.with_context(reference, |c| {
            let st = c.monitored.entry(key.to_string()).or_default();
            for (_, v) in usage.iter().filter(|(id, _)| *id == urr) {
                st.count(v);
            }
            st.split();
            threshold = st.threshold(m);
        });
        tracing::info!(supi = %c.supi, um = key, "monitoring time: the next threshold applies");
        if let Err(e) = session::set_monitoring(self.n4(c.upf), c.upf_seid, urr, threshold).await {
            tracing::warn!(supi = %c.supi, error = %e, "arming the next threshold failed");
        }
    }
}

/// Monitoring URRs whose threshold should be set at creation, from `qos`.
pub fn thresholds(qos: &SessionQos, ids: &[u32]) -> Vec<session::MonitoringUrr> {
    ids.iter()
        .filter_map(|id| {
            let m = qos.monitoring(qos.monitoring_urrs().get(id)?);
            Some((
                *id,
                m.map(|m| m.threshold).unwrap_or_default(),
                m.and_then(|m| m.inactivity),
            ))
        })
        .collect()
}
