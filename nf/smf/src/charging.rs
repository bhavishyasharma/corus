//! Converged charging of PDU sessions (Nchf_ConvergedCharging, TS 32.291;
//! TS 32.255 §5.2): the SMF opens a charging session at the CHF with each
//! PDU session, reports its usage as the UPF reports it, and closes it with
//! the last usage when the session ends.
//!
//! Online charging: the CHF grants volume, which goes to the UPF as URR 1's
//! volume quota; when the UPF has used it up (it stops forwarding and
//! reports VOLQU), the SMF reports the usage and asks for more. A CHF that
//! refuses at the start keeps the session from being established; one that
//! grants nothing more has it released. Offline charging (the CHF grants
//! no quota): usage is reported. Without a CHF, sessions are not charged;
//! if the CHF cannot be reached, the session goes on uncharged.

use corus_pfcp::ies::VolumeMeasurement;
use serde_json::{Value, json};

use crate::Smf;
use crate::session::SmContext;

const BASE_PATH: &str = "/nchf-convergedcharging/v3";

/// The rating group of all of a session's traffic.
const RATING_GROUP: u64 = 1;

/// A PDU session's charging session at the CHF.
#[derive(Debug, Clone)]
pub struct Charging {
    pub uri: String,
    /// The next invocation sequence number.
    pub sequence: u64,
}

/// What the CHF granted for the next stretch of usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grant {
    /// A volume quota, in octets.
    Volume(u64),
    /// No quota: offline charging.
    Unlimited,
    /// Nothing more: the session is to end.
    Terminate,
}

fn grant(response: &Value) -> Grant {
    let unit = response["multipleUnitInformation"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|u| u["ratingGroup"].as_u64() == Some(RATING_GROUP));
    let Some(unit) = unit else { return Grant::Unlimited };
    if let Some(volume) = unit["grantedUnit"]["totalVolume"].as_u64() {
        return Grant::Volume(volume);
    }
    let terminate = unit["finalUnitIndication"]["finalUnitAction"] == "TERMINATE";
    match unit["resultCode"].as_str() {
        Some("QUOTA_LIMIT_REACHED" | "END_USER_SERVICE_DENIED" | "END_USER_SERVICE_REJECTED") => Grant::Terminate,
        _ if terminate => Grant::Terminate,
        _ => Grant::Unlimited,
    }
}

/// A `ChargingDataRequest` for `context`: usage used, if any, and whether
/// units are asked for.
fn request(
    smf: &Smf,
    context: &SmContext,
    sequence: u64,
    used: Option<(&VolumeMeasurement, &str)>,
    ask: bool,
) -> Value {
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let mut unit = json!({ "ratingGroup": RATING_GROUP });
    if ask {
        unit["requestedUnit"] = json!({});
    }
    if let Some((u, trigger)) = used {
        unit["usedUnitContainer"] = json!([{
            "localSequenceNumber": sequence,
            "triggers": [{ "triggerType": trigger, "triggerCategory": "IMMEDIATE_REPORT" }],
            "triggerTimestamp": now,
            "uplinkVolume": u.uplink_octets,
            "downlinkVolume": u.downlink_octets,
            "totalVolume": u.uplink_octets + u.downlink_octets,
        }]);
    }
    let mut slice = json!({ "sst": context.s_nssai.sst });
    if let Some(sd) = context.s_nssai.sd {
        slice["sd"] = json!(hex::encode(sd));
    }
    json!({
        "subscriberIdentifier": context.supi,
        "nfConsumerIdentification": {
            "nodeFunctionality": "SMF",
            "nFName": smf.nf_instance_id,
        },
        "invocationTimeStamp": now,
        "invocationSequenceNumber": sequence,
        "chargingId": context.local_seid as u32,
        "multipleUnitUsage": [unit],
        "pDUSessionChargingInformation": {
            "chargingId": context.local_seid as u32,
            "pduSessionInformation": {
                "pduSessionID": context.pdu_session_id,
                "networkSlicingInfo": { "sNSSAI": slice },
                "dnnId": context.dnn,
                "pduType": crate::policy::pdu_session_type_name(context.pdu_session_type),
                "ratType": "NR",
                "pduAddress": pdu_address(context),
            },
        },
    })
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

    /// Open the session's charging session: it and the first grant, or
    /// `None` if the session is not charged (no CHF, or it failed).
    pub(crate) async fn open_charging(&self, context: &SmContext) -> Option<(Charging, Grant)> {
        let root = self.chf_api_root().await?;
        let body = request(self, context, 0, None, true);
        match self
            .client
            .post::<_, Value>(&format!("{root}{BASE_PATH}/chargingdata"), &body)
            .await
        {
            Ok(response) => {
                let uri = response
                    .headers
                    .get(http::header::LOCATION)
                    .and_then(|l| l.to_str().ok())
                    .map(str::to_string)?;
                let g = grant(&response.body.unwrap_or_default());
                tracing::info!(supi = %context.supi, psi = context.pdu_session_id, grant = ?g, "charging session opened");
                Some((Charging { uri, sequence: 1 }, g))
            }
            Err(e) => {
                tracing::warn!(supi = %context.supi, error = %e, "CHF failed; the session is not charged");
                None
            }
        }
    }

    /// Report usage to the CHF; with `exhausted` (the quota is used up),
    /// ask for more. What the CHF granted, if it was asked.
    pub(crate) async fn charge(
        &self,
        context: &SmContext,
        charging: &Charging,
        usage: &VolumeMeasurement,
        exhausted: bool,
    ) -> Option<Grant> {
        let trigger = if exhausted { "QUOTA_EXHAUSTED" } else { "TIME_LIMIT" };
        let body = request(self, context, charging.sequence, Some((usage, trigger)), exhausted);
        match self
            .client
            .post::<_, Value>(&format!("{}/update", charging.uri), &body)
            .await
        {
            Ok(response) => exhausted.then(|| grant(&response.body.unwrap_or_default())),
            Err(e) => {
                tracing::warn!(supi = %context.supi, error = %e, "charging update failed");
                // Failure handling: carry on (TS 32.290 §5.2.2.2).
                exhausted.then_some(Grant::Unlimited)
            }
        }
    }

    /// Close the charging session with the last usage.
    pub(crate) async fn close_charging(&self, context: &SmContext, charging: &Charging, usage: &VolumeMeasurement) {
        let body = request(self, context, charging.sequence, Some((usage, "FINAL")), false);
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

    #[test]
    fn grants() {
        assert_eq!(
            grant(&json!({ "multipleUnitInformation": [{ "ratingGroup": 1, "grantedUnit": { "totalVolume": 5 } }] })),
            Grant::Volume(5)
        );
        assert_eq!(
            grant(&json!({ "multipleUnitInformation": [{ "ratingGroup": 1, "resultCode": "QUOTA_LIMIT_REACHED" }] })),
            Grant::Terminate
        );
        assert_eq!(
            grant(
                &json!({ "multipleUnitInformation": [{ "ratingGroup": 1, "resultCode": "QUOTA_MANAGEMENT_NOT_APPLICABLE" }] })
            ),
            Grant::Unlimited
        );
        assert_eq!(grant(&json!({})), Grant::Unlimited);
    }
}
