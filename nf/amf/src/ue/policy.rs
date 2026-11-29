//! Access and mobility policy from the PCF (Npcf_AMPolicyControl, TS
//! 29.507; TS 23.502 §4.2.2.2.2 step 16): at registration the AMF opens an
//! AM policy association for the UE and applies the authorised UE-AMBR and
//! RFSP index; the association ends with the UE's context. Without a PCF
//! the subscription applies as is.

use serde_json::{Value, json};

use super::Ue;

const BASE_PATH: &str = "/npcf-am-policy-control/v1";

/// The UE's AM policy association and what it authorised.
#[derive(Debug, Clone)]
pub struct AmPolicy {
    /// The association's resource URI.
    pub uri: String,
    /// RAT/Frequency Selection Priority, for the gNB.
    pub rfsp: Option<u16>,
    /// UE-AMBR (uplink, downlink) in bit/s.
    pub ue_ambr: Option<(u64, u64)>,
}

/// What changed in the UE's AM policy (a `PolicyUpdate`, TS 29.507
/// §5.6.2.4).
#[derive(Debug, Clone, Copy)]
pub struct AmPolicyUpdate {
    pub rfsp: Option<u16>,
    pub ue_ambr: Option<(u64, u64)>,
}

fn bitrate(rate: &Value) -> Option<u64> {
    corus_sbi::bitrate::parse(rate.as_str()?)
}

impl Ue {
    /// Open the UE's AM policy association, if there is a PCF and there is
    /// none yet.
    pub(super) async fn create_am_policy(&mut self) {
        if self.am_policy.is_some() {
            return;
        }
        let Some(supi) = self.supi.clone() else { return };
        let Some(root) = self.amf.pcf_api_root().await else {
            return;
        };
        let plmn = self.amf.config.guami.plmn();
        let mut request = json!({
            "notificationUri": format!("{}/namf-callback/v1/am-policy/{supi}", self.amf.sbi_api_root()),
            "supi": supi,
            "accessType": "3GPP_ACCESS",
            "ratType": "NR",
            "servingPlmn": { "mcc": plmn.mcc, "mnc": plmn.mnc },
            "suppFeat": "0",
        });
        if let Some((uplink, downlink)) = self.subscription.as_ref().and_then(|s| s.ue_ambr) {
            request["ueAmbr"] = json!({
                "uplink": corus_sbi::bitrate::format(uplink),
                "downlink": corus_sbi::bitrate::format(downlink),
            });
        }
        let url = format!("{root}{BASE_PATH}/policies");
        let response = match self.amf.client.post::<_, Value>(&url, &request).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(%supi, error = %e, "AM policy association failed; the subscription applies");
                return;
            }
        };
        let Some(uri) = response
            .headers
            .get(http::header::LOCATION)
            .and_then(|l| l.to_str().ok())
            .map(str::to_string)
        else {
            tracing::warn!(%supi, "AM policy association without a Location");
            return;
        };
        let policy = response.body.unwrap_or_default();
        let am_policy = AmPolicy {
            uri,
            rfsp: policy["rfsp"].as_u64().and_then(|r| u16::try_from(r).ok()),
            ue_ambr: bitrate(&policy["ueAmbr"]["uplink"]).zip(bitrate(&policy["ueAmbr"]["downlink"])),
        };
        tracing::info!(%supi, rfsp = ?am_policy.rfsp, ue_ambr = ?am_policy.ue_ambr, "AM policy from the PCF");
        self.am_policy = Some(am_policy);
    }

    /// Apply a policy update from the PCF. Each loop of the UE's task does,
    /// as it receives one; in CM-CONNECTED the gNB is told too
    /// ([`Ue::send_am_policy`]), in CM-IDLE the next context setup carries
    /// it.
    pub(super) fn apply_am_policy(&mut self, update: AmPolicyUpdate) {
        let Some(policy) = self.am_policy.as_mut() else {
            return;
        };
        if update.rfsp.is_some() {
            policy.rfsp = update.rfsp;
        }
        if update.ue_ambr.is_some() {
            policy.ue_ambr = update.ue_ambr;
        }
        tracing::info!(supi = ?self.supi, rfsp = ?policy.rfsp, ue_ambr = ?policy.ue_ambr, "AM policy updated by the PCF");
    }

    /// Give the gNB the UE's new RFSP index and UE-AMBR (UE CONTEXT
    /// MODIFICATION REQUEST, TS 23.502 §4.16.2.2 step 3).
    pub(super) async fn send_am_policy(&mut self, update: AmPolicyUpdate) -> super::Step<()> {
        if update.rfsp.is_none() && update.ue_ambr.is_none() {
            return Ok(());
        }
        let pdu = crate::ngap::ue_context_modification_request(
            self.amf_ue_ngap_id,
            self.ran_ue_ngap_id,
            update.rfsp,
            update.ue_ambr,
        );
        self.send_ngap(&pdu).await
    }

    /// Delete the UE's AM policy association (TS 29.507 §4.2.4).
    pub(super) async fn delete_am_policy(&mut self) {
        let Some(policy) = self.am_policy.take() else { return };
        if let Err(e) = self.amf.client.delete::<Value>(&policy.uri).await {
            tracing::warn!(uri = %policy.uri, error = %e, "deleting the AM policy association failed");
        }
    }
}
