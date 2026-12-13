//! Converged charging of PDU sessions (Nchf_ConvergedCharging, TS 32.291;
//! TS 32.255 §5.2): the SMF opens a charging session at the CHF with each
//! PDU session, reports its usage as the UPF reports it, and closes it with
//! the last usage when the session ends.
//!
//! Usage is reported per rating group (ADR 0017): the default rating
//! group's for traffic no PCC rule's charging data puts under another, and
//! per service where the charging data asks for it.
//!
//! Online charging, per rating group: units are asked for the default
//! rating group (the CHF decides whether it is charged online) and for
//! those of online charging data. A grant of volume or time goes to the
//! UPF as the rating group's URR's volume or time quota. With a quota
//! threshold, the UPF reports when the rest of the quota is down to it
//! (VOLTH, TIMTH) and the SMF asks for more while traffic goes on; at the
//! quota's validity time it reports and asks again; when the quota is used
//! up (the UPF stops that traffic and reports VOLQU or TIMQU), it asks for
//! more. With a quota holding time, the UPF reports when there was no
//! traffic for that long (QUHTI): the SMF reports it (QHT) and gives the
//! quota back, and asks for units when traffic starts again (START). Each of these concerns
//! the rating group alone. When the CHF asks (re-authorisation, at
//! `notifyUri`), all are asked again. A CHF that refuses at the start
//! keeps the session from being established; one that grants the default
//! rating group nothing more, or aborts, has it released. Another rating
//! group granted nothing more gets a zero quota: its traffic stops.
//!
//! Offline charging (the CHF grants no quota): usage is reported, and
//! changes of the charging conditions (Session-AMBR, default QoS) close
//! the usage so far. Without a CHF, sessions are not charged. If the CHF
//! cannot be reached, the failure handling decides (TS 32.290).

use corus_pfcp::ies::VolumeMeasurement;
use corus_sbi::client::{ClientError, SbiResponse};
use serde_json::{Value, json};

use crate::Smf;
use crate::config::FailureHandling;
use crate::qos::ChargingKey;
use crate::session::SmContext;

const BASE_PATH: &str = "/nchf-convergedcharging/v3";

/// Usage of a charging key (ADR 0017).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Used {
    pub key: ChargingKey,
    #[serde(with = "crate::kept::volume")]
    pub usage: VolumeMeasurement,
    /// Seconds, for a key charged by time (H6b).
    #[serde(default)]
    pub seconds: Option<u64>,
}

/// How long before a request to the CHF is sent again (RETRY_AND_TERMINATE).
const RETRY_WAIT: std::time::Duration = std::time::Duration::from_millis(500);

/// A PDU session's charging session at the CHF.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Charging {
    pub uri: String,
    /// The next invocation sequence number.
    pub sequence: u64,
    /// The session's Charging ID, unique among the SMF's sessions.
    pub id: u32,
    /// The volume quotas in force, by rating group (ADR 0017); none for
    /// offline charging.
    #[serde(default)]
    pub quotas: std::collections::BTreeMap<u32, Quota>,
    /// Rating groups (other than the default) the CHF granted nothing
    /// more: their traffic is stopped, and they are not asked for until a
    /// re-authorisation.
    #[serde(default)]
    pub stopped: std::collections::BTreeSet<u32>,
    /// Rating groups whose quota went back at its holding time (H6b):
    /// their traffic passes, and the UPF reports when it starts again, for
    /// units to be asked.
    #[serde(default)]
    pub held: std::collections::BTreeSet<u32>,
    /// Usage not reported yet: of charging URRs removed, or at an uplink
    /// classifier that went (ADR 0017). It goes with the next request.
    #[serde(default)]
    pub unreported: Vec<Used>,
}

/// A grant (`MultipleUnitInformation`): volume and time (H6b), each with
/// a threshold; a validity time; a quota holding time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Granted {
    pub volume: Option<u64>,
    /// Ask for more when this much volume is left (`volumeQuotaThreshold`).
    pub threshold: Option<u64>,
    /// Seconds (`grantedUnit.time`).
    #[serde(default)]
    pub time: Option<u64>,
    /// Ask for more when this many seconds are left (`timeQuotaThreshold`).
    #[serde(default)]
    pub time_threshold: Option<u64>,
    /// Ask again after this many seconds (`validityTime`).
    pub validity: Option<u32>,
    /// With no traffic for this many seconds, the quota goes back
    /// (`quotaHoldingTime`).
    #[serde(default)]
    pub holding: Option<u64>,
}

impl Granted {
    /// When, in traffic since the grant, the volume threshold is reached.
    pub fn threshold_at(&self) -> Option<u64> {
        Some(self.volume?.saturating_sub(self.threshold?))
    }

    /// When, in seconds since the grant, the time threshold is reached.
    pub fn time_threshold_at(&self) -> Option<u64> {
        Some(self.time?.saturating_sub(self.time_threshold?))
    }

    /// The quota at the UPF.
    pub fn at_upf(&self) -> crate::session::UrrQuota {
        crate::session::UrrQuota {
            volume: self.volume,
            volume_threshold: self.threshold_at(),
            time: self.time,
            time_threshold: self.time_threshold_at(),
            holding: self.holding,
            start: false,
        }
    }
}

/// The quota in force: what was granted, the traffic and time since, and
/// whether the thresholds were reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Quota {
    pub granted: Granted,
    pub used: u64,
    #[serde(default)]
    pub used_seconds: u64,
    pub threshold_reported: bool,
    #[serde(default)]
    pub time_threshold_reported: bool,
    /// Bumped with each grant, so that the validity timer of an earlier one
    /// does nothing.
    pub generation: u64,
}

impl Quota {
    pub fn new(granted: Granted, generation: u64) -> Self {
        Quota {
            granted,
            used: 0,
            used_seconds: 0,
            threshold_reported: false,
            time_threshold_reported: false,
            generation,
        }
    }

    /// How much more traffic until the volume threshold, if it is still
    /// ahead.
    pub fn to_threshold(&self) -> Option<u64> {
        let at = self.granted.threshold_at()?;
        (!self.threshold_reported && self.used < at).then(|| at - self.used)
    }

    /// How many more seconds until the time threshold, if it is still
    /// ahead.
    pub fn to_time_threshold(&self) -> Option<u64> {
        let at = self.granted.time_threshold_at()?;
        (!self.time_threshold_reported && self.used_seconds < at).then(|| at - self.used_seconds)
    }

    /// Count `octets` and `seconds` more: whether a threshold was crossed.
    pub fn count(&mut self, octets: u64, seconds: u64) -> bool {
        let (volume_ahead, time_ahead) = (self.to_threshold().is_some(), self.to_time_threshold().is_some());
        self.used += octets;
        self.used_seconds += seconds;
        let mut crossed = false;
        if volume_ahead && self.to_threshold().is_none() {
            self.threshold_reported = true;
            crossed = true;
        }
        if time_ahead && self.to_time_threshold().is_none() {
            self.time_threshold_reported = true;
            crossed = true;
        }
        crossed
    }

    /// Whether the volume or the time is used up.
    pub fn exhausted(&self) -> bool {
        self.granted.volume.is_some_and(|v| self.used >= v) || self.granted.time.is_some_and(|t| self.used_seconds >= t)
    }
}

/// What the CHF granted for the next stretch of usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grant {
    /// A quota: volume, time, or both.
    Units(Granted),
    /// No quota: offline charging.
    Unlimited,
    /// Nothing more: the session is to end.
    Terminate,
}

/// How opening the charging session went.
#[derive(Debug, Clone)]
pub enum Opened {
    /// The charging session, and the grants per rating group asked for.
    Charged(Charging, Vec<(u32, Grant)>),
    /// No CHF, or it failed and the session goes on (CONTINUE).
    NotCharged,
    /// The CHF refused, or failed and the session may not go on.
    Refused,
}

/// The grant for rating group `rating_group` in a response.
fn grant(response: &Value, rating_group: u32) -> Grant {
    let unit = response["multipleUnitInformation"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|u| u["ratingGroup"].as_u64() == Some(u64::from(rating_group)));
    let Some(unit) = unit else { return Grant::Unlimited };
    let (volume, time) = (
        unit["grantedUnit"]["totalVolume"].as_u64(),
        unit["grantedUnit"]["time"].as_u64(),
    );
    if volume.is_some() || time.is_some() {
        let below = |t: &str, of: Option<u64>| unit[t].as_u64().filter(|t| *t > 0 && of.is_some_and(|of| *t < of));
        return Grant::Units(Granted {
            volume,
            threshold: below("volumeQuotaThreshold", volume),
            time,
            time_threshold: below("timeQuotaThreshold", time),
            validity: unit["validityTime"]
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .filter(|v| *v > 0),
            holding: unit["quotaHoldingTime"].as_u64().filter(|h| *h > 0),
        });
    }
    let terminate = unit["finalUnitIndication"]["finalUnitAction"] == "TERMINATE";
    match unit["resultCode"].as_str() {
        Some("QUOTA_LIMIT_REACHED" | "END_USER_SERVICE_DENIED" | "END_USER_SERVICE_REJECTED") => Grant::Terminate,
        _ if terminate => Grant::Terminate,
        _ => Grant::Unlimited,
    }
}

/// The grants for rating groups `asked` in a response.
fn grants(response: &Value, asked: &[u32]) -> Vec<(u32, Grant)> {
    asked.iter().map(|rg| (*rg, grant(response, *rg))).collect()
}

/// Whether the CHF answered and refused (as opposed to failing).
fn refused(e: &ClientError) -> bool {
    matches!(e, ClientError::Problem(p) if p.status == http::StatusCode::FORBIDDEN)
}

/// What a request for `context` says: its usage, if any (with the
/// trigger), the rating groups units are asked for, and at the start,
/// where the CHF notifies.
struct Request<'a> {
    charging_id: u32,
    sequence: u64,
    /// Usage per key, and the trigger.
    used: Option<(&'a [Used], &'a str)>,
    ask: &'a [u32],
    notify_uri: Option<&'a str>,
}

/// A `ChargingDataRequest` for `context`.
fn request(smf: &Smf, context: &SmContext, r: Request<'_>) -> Value {
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    // One entry per rating group with usage or asked for, the default one
    // first (and alone if there is neither); per service within it where
    // reported so.
    let default = context.qos.default_rating_group();
    type Sum = (VolumeMeasurement, Option<u64>);
    let mut groups: std::collections::BTreeMap<(bool, u32), std::collections::BTreeMap<Option<u32>, Sum>> =
        std::collections::BTreeMap::new();
    for rg in r.ask {
        groups.entry((*rg != default, *rg)).or_default();
    }
    for u in r.used.map(|(u, _)| u).unwrap_or_default() {
        let group = groups
            .entry((u.key.rating_group != default, u.key.rating_group))
            .or_default();
        let sum = group.entry(u.key.service_id).or_default();
        sum.0 = crate::session::add(&sum.0, &u.usage);
        if let Some(s) = u.seconds {
            sum.1 = Some(sum.1.unwrap_or(0) + s);
        }
    }
    if groups.is_empty() {
        groups.entry((false, default)).or_default();
    }
    let units: Vec<Value> = groups
        .into_iter()
        .map(|((_, rating_group), services)| {
            let mut unit = json!({ "ratingGroup": rating_group });
            if r.ask.contains(&rating_group) {
                unit["requestedUnit"] = json!({});
            }
            if let Some((_, trigger)) = r.used {
                let mut services: Vec<(Option<u32>, Sum)> = services.into_iter().collect();
                if services.is_empty() {
                    services.push((None, Default::default()));
                }
                let containers: Vec<Value> = services
                    .into_iter()
                    .map(|(service, (u, seconds))| {
                        let mut c = json!({
                            "localSequenceNumber": r.sequence,
                            "triggers": [{ "triggerType": trigger, "triggerCategory": "IMMEDIATE_REPORT" }],
                            "triggerTimestamp": now,
                            "uplinkVolume": u.uplink_octets,
                            "downlinkVolume": u.downlink_octets,
                            "totalVolume": u.uplink_octets + u.downlink_octets,
                        });
                        if let Some(s) = service {
                            c["serviceId"] = json!(s);
                        }
                        if let Some(t) = seconds {
                            c["time"] = json!(t);
                        }
                        c
                    })
                    .collect();
                unit["usedUnitContainer"] = json!(containers);
            }
            unit
        })
        .collect();
    let mut slice = json!({ "sst": context.s_nssai.sst });
    if let Some(sd) = context.s_nssai.sd {
        slice["sd"] = json!(hex::encode(sd));
    }
    let mut body = json!({
        "subscriberIdentifier": context.supi,
        "nfConsumerIdentification": {
            "nodeFunctionality": "SMF",
            "nFName": smf.nf_instance_id,
        },
        "invocationTimeStamp": now,
        "invocationSequenceNumber": r.sequence,
        "chargingId": r.charging_id,
        "multipleUnitUsage": units,
        "pDUSessionChargingInformation": {
            "chargingId": r.charging_id,
            "pduSessionInformation": {
                "pduSessionID": context.pdu_session_id,
                "networkSlicingInfo": { "sNSSAI": slice },
                "dnnId": context.dnn,
                "pduType": crate::policy::pdu_session_type_name(context.pdu_session_type),
                "sscMode": crate::gsm::ssc_mode_name(context.ssc_mode),
                "ratType": "NR",
                "pduAddress": pdu_address(context),
            },
        },
    });
    if let Some(cc) = &context.charging_characteristics {
        // The subscription's (TS 32.255): the home network's choice.
        let info = &mut body["pDUSessionChargingInformation"]["pduSessionInformation"];
        info["chargingCharacteristics"] = json!(cc);
        info["chargingCharacteristicsSelectionMode"] = json!("HOME_DEFAULT");
    }
    if let Some(uri) = r.notify_uri {
        body["notifyUri"] = json!(uri);
    }
    body
}

impl Smf {
    /// The CHF to use: configured, or else discovered through the NRF.
    async fn chf_api_root(&self) -> Option<String> {
        if let Some(root) = &self.config.chf_api_root {
            return Some(root.trim_end_matches('/').to_string());
        }
        match self
            .nrf
            .as_ref()?
            .discover_api_root("CHF", "SMF", "nchf-convergedcharging")
            .await
        {
            Ok(root) => root,
            Err(e) => {
                tracing::warn!(error = %e, "CHF discovery failed");
                None
            }
        }
    }

    /// POST to the CHF; with RETRY_AND_TERMINATE, once more if it failed
    /// (not if it refused).
    async fn post_chf(&self, url: &str, body: &Value) -> Result<SbiResponse<Value>, ClientError> {
        match self.client.post::<_, Value>(url, body).await {
            Err(e) if !refused(&e) && self.config.charging_failure_handling == FailureHandling::RetryAndTerminate => {
                tracing::warn!(%url, error = %e, "CHF request failed; sent again");
                tokio::time::sleep(RETRY_WAIT).await;
                self.client.post::<_, Value>(url, body).await
            }
            other => other,
        }
    }

    /// A new Charging ID.
    fn charging_id(&self) -> u32 {
        self.next_charging_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    /// Open the session's charging session, with the CHF to notify at
    /// `notify_uri`, asking for units for rating groups `ask`: it and the
    /// first grants; or why not.
    pub(crate) async fn open_charging(&self, context: &SmContext, notify_uri: &str, ask: &[u32]) -> Opened {
        let Some(root) = self.chf_api_root().await else {
            return Opened::NotCharged;
        };
        let id = self.charging_id();
        let body = request(
            self,
            context,
            Request {
                charging_id: id,
                sequence: 0,
                used: None,
                ask,
                notify_uri: Some(notify_uri),
            },
        );
        match self.post_chf(&format!("{root}{BASE_PATH}/chargingdata"), &body).await {
            Ok(response) => {
                let Some(uri) = response
                    .headers
                    .get(http::header::LOCATION)
                    .and_then(|l| l.to_str().ok())
                    .map(str::to_string)
                else {
                    tracing::warn!(supi = %context.supi, "charging session without a Location");
                    return self.failed_open();
                };
                let g = grants(&response.body.unwrap_or_default(), ask);
                tracing::info!(supi = %context.supi, psi = context.pdu_session_id, charging_id = id, grants = ?g, "charging session opened");
                let charging = Charging {
                    uri,
                    sequence: 1,
                    id,
                    quotas: Default::default(),
                    stopped: Default::default(),
                    held: Default::default(),
                    unreported: Vec::new(),
                };
                Opened::Charged(charging, g)
            }
            Err(e) if refused(&e) => {
                tracing::warn!(supi = %context.supi, error = %e, "the CHF refused the session");
                Opened::Refused
            }
            Err(e) => {
                tracing::warn!(supi = %context.supi, error = %e, "CHF failed");
                self.failed_open()
            }
        }
    }

    fn failed_open(&self) -> Opened {
        match self.config.charging_failure_handling {
            FailureHandling::Continue => Opened::NotCharged,
            _ => Opened::Refused,
        }
    }

    /// Report usage to the CHF (with its trigger), if any, and ask for
    /// units for rating groups `ask`. What the CHF granted them; or the
    /// default rating group's Terminate if the session is to end (the CHF
    /// refused, or failed and failure handling says so).
    pub(crate) async fn charge(
        &self,
        context: &SmContext,
        charging: &Charging,
        used: Option<(&[Used], &str)>,
        ask: &[u32],
    ) -> Vec<(u32, Grant)> {
        let body = request(
            self,
            context,
            Request {
                charging_id: charging.id,
                sequence: charging.sequence,
                used,
                ask,
                notify_uri: None,
            },
        );
        let end = vec![(context.qos.default_rating_group(), Grant::Terminate)];
        match self.post_chf(&format!("{}/update", charging.uri), &body).await {
            Ok(response) => grants(&response.body.unwrap_or_default(), ask),
            Err(e) if refused(&e) => {
                tracing::warn!(supi = %context.supi, error = %e, "the CHF refused");
                end
            }
            Err(e) => {
                tracing::warn!(supi = %context.supi, error = %e, "charging update failed");
                match self.config.charging_failure_handling {
                    // Carry on without quota management.
                    FailureHandling::Continue => ask.iter().map(|rg| (*rg, Grant::Unlimited)).collect(),
                    _ => end,
                }
            }
        }
    }

    /// Close the charging session with the last usage.
    pub(crate) async fn close_charging(&self, context: &SmContext, charging: &Charging, usage: &[Used]) {
        let body = request(
            self,
            context,
            Request {
                charging_id: charging.id,
                sequence: charging.sequence,
                used: Some((usage, "FINAL")),
                ask: &[],
                notify_uri: None,
            },
        );
        match self
            .client
            .post::<_, Value>(&format!("{}/release", charging.uri), &body)
            .await
        {
            Ok(_) => tracing::info!(supi = %context.supi, psi = context.pdu_session_id, "charging session closed"),
            Err(e) => tracing::warn!(supi = %context.supi, error = %e, "closing the charging session failed"),
        }
    }
}

/// TS 32.291 PDUAddress: the UE's IPv4 address and IPv6 prefix.
fn pdu_address(context: &crate::session::SmContext) -> serde_json::Value {
    let mut out = serde_json::json!({});
    if let Some(a) = context.ue_ipv4 {
        out["pduIPv4Address"] = serde_json::json!(a.to_string());
    }
    if let Some(p) = context.ue_ipv6 {
        out["pduIPv6AddresswithPrefix"] = serde_json::json!(format!("{p}/64"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant_1(v: &Value) -> Grant {
        grant(v, 1)
    }

    #[test]
    fn grants() {
        assert_eq!(
            grant_1(&json!({ "multipleUnitInformation": [{ "ratingGroup": 1, "grantedUnit": { "totalVolume": 5 } }] })),
            Grant::Units(Granted {
                volume: Some(5),
                ..Default::default()
            })
        );
        assert_eq!(
            grant_1(&json!({ "multipleUnitInformation": [{
                "ratingGroup": 1, "grantedUnit": { "totalVolume": 100 },
                "volumeQuotaThreshold": 20, "validityTime": 60,
            }] })),
            Grant::Units(Granted {
                volume: Some(100),
                threshold: Some(20),
                validity: Some(60),
                ..Default::default()
            })
        );
        assert_eq!(
            grant_1(&json!({ "multipleUnitInformation": [{
                "ratingGroup": 1, "grantedUnit": { "time": 600 },
                "timeQuotaThreshold": 60, "quotaHoldingTime": 30,
            }] })),
            Grant::Units(Granted {
                time: Some(600),
                time_threshold: Some(60),
                holding: Some(30),
                ..Default::default()
            })
        );
        assert_eq!(
            grant_1(&json!({ "multipleUnitInformation": [{ "ratingGroup": 1, "resultCode": "QUOTA_LIMIT_REACHED" }] })),
            Grant::Terminate
        );
        assert_eq!(
            grant_1(
                &json!({ "multipleUnitInformation": [{ "ratingGroup": 1, "resultCode": "QUOTA_MANAGEMENT_NOT_APPLICABLE" }] })
            ),
            Grant::Unlimited
        );
        assert_eq!(grant_1(&json!({})), Grant::Unlimited);
    }

    #[test]
    fn thresholds() {
        let mut q = Quota::new(
            Granted {
                volume: Some(100),
                threshold: Some(20),
                ..Default::default()
            },
            1,
        );
        q.used = 30;
        assert_eq!(q.granted.threshold_at(), Some(80));
        assert_eq!(q.to_threshold(), Some(50));
        q.used = 80;
        assert_eq!(q.to_threshold(), None);
        q.used = 10;
        q.threshold_reported = true;
        assert_eq!(q.to_threshold(), None);
    }

    #[test]
    fn time_thresholds() {
        let mut q = Quota::new(
            Granted {
                time: Some(600),
                time_threshold: Some(60),
                ..Default::default()
            },
            1,
        );
        assert!(!q.count(0, 500), "below 540 s");
        assert!(q.count(0, 40), "540 s: the threshold");
        assert!(!q.exhausted());
        q.count(0, 60);
        assert!(q.exhausted());
    }
}
