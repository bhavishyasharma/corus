//! Network slice selection with the NSSF (Nnssf_NSSelection, TS 29.531;
//! TS 23.502 §4.2.2.2.3): at registration the AMF asks the NSSF which of
//! the UE's requested and subscribed S-NSSAIs it may use in its tracking
//! area, and tells the UE which were refused (Rejected NSSAI, TS 24.501
//! §9.11.3.46). Without an NSSF, or if it cannot be asked, the AMF selects
//! the slices itself.

use corus_nas::types::SNssai;
use serde_json::{Value, json};

use super::{Ue, snssai_json};

/// Rejected S-NSSAI causes (TS 24.501 §9.11.3.46).
const NOT_AVAILABLE_IN_PLMN: u8 = 0;
const NOT_AVAILABLE_IN_REGISTRATION_AREA: u8 = 1;

/// What the NSSF selected.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Selection {
    pub allowed: Vec<SNssai>,
    /// Requested S-NSSAIs refused, each with its cause.
    pub rejected: Vec<(SNssai, u8)>,
}

fn snssai(v: &Value) -> Option<SNssai> {
    let sst = u8::try_from(v["sst"].as_u64()?).ok()?;
    let sd = match v["sd"].as_str() {
        Some(sd) => Some(hex::decode(sd).ok()?.try_into().ok()?),
        None => None,
    };
    Some(SNssai::new(sst, sd))
}

impl Selection {
    /// From an `AuthorizedNetworkSliceInfo`.
    pub fn from_json(v: &Value) -> Self {
        let allowed = v["allowedNssaiList"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|a| a["accessType"] == "3GPP_ACCESS")
            .flat_map(|a| a["allowedSnssaiList"].as_array().into_iter().flatten())
            .filter_map(|s| snssai(&s["allowedSnssai"]))
            .collect();
        let rejected = |name: &str, cause: u8| -> Vec<(SNssai, u8)> {
            v[name]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(snssai)
                .map(|s| (s, cause))
                .collect()
        };
        let mut all = rejected("rejectedNssaiInPlmn", NOT_AVAILABLE_IN_PLMN);
        all.extend(rejected("rejectedNssaiInTa", NOT_AVAILABLE_IN_REGISTRATION_AREA));
        Selection { allowed, rejected: all }
    }

    /// The Rejected NSSAI IE's value, if any S-NSSAI was rejected: for
    /// each, its length and cause in one octet, then the S-NSSAI.
    pub fn rejected_ie(&self) -> Option<Vec<u8>> {
        if self.rejected.is_empty() {
            return None;
        }
        let mut out = Vec::new();
        for (s, cause) in &self.rejected {
            let mut value = vec![s.sst];
            if let Some(sd) = s.sd {
                value.extend_from_slice(&sd);
            }
            out.push((value.len() as u8) << 4 | (cause & 0x0f));
            out.extend(value);
        }
        Some(out)
    }
}

fn percent(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

impl Ue {
    /// Ask the NSSF for the UE's slices, if there is one and the UE's
    /// subscription is known.
    pub(super) async fn select_slices(&mut self) {
        self.slice_selection = None;
        let Some(subscription) = &self.subscription else { return };
        let Some(root) = self.amf.nssf_api_root("nnssf-nsselection").await else {
            return;
        };
        let plain = |s: &SNssai| SNssai::new(s.sst, s.sd);
        let requested: Vec<Value> = self
            .requested_nssai
            .as_ref()
            .map(|r| r.0.iter().map(|s| snssai_json(&plain(s))).collect())
            .unwrap_or_default();
        let subscribed: Vec<Value> = subscription
            .default_slices
            .iter()
            .map(|s| json!({ "subscribedSnssai": snssai_json(s), "defaultIndication": true }))
            .chain(
                subscription
                    .other_slices
                    .iter()
                    .map(|s| json!({ "subscribedSnssai": snssai_json(s), "defaultIndication": false })),
            )
            .collect();
        let info = json!({ "subscribedNssai": subscribed, "requestedNssai": requested });
        let mut url = format!(
            "{root}/nnssf-nsselection/v2/network-slice-information?nf-type=AMF&nf-id={}&slice-info-request-for-registration={}",
            self.amf.nf_instance_id,
            percent(&info.to_string())
        );
        if let Some(super::Location { tai: (plmn, tac), .. }) = &self.tai {
            let tai = json!({ "plmnId": { "mcc": plmn.mcc, "mnc": plmn.mnc }, "tac": format!("{tac:06x}") });
            url.push_str(&format!("&tai={}", percent(&tai.to_string())));
        }
        match self.amf.client.get::<Value>(&url).await {
            Ok(response) => {
                let selection = Selection::from_json(&response.body.unwrap_or_default());
                tracing::info!(
                    supi = ?self.supi,
                    allowed = ?selection.allowed,
                    rejected = ?selection.rejected,
                    "slices from the NSSF"
                );
                self.slice_selection = Some(selection);
            }
            Err(e) => tracing::warn!(supi = ?self.supi, error = %e, "NSSF selection failed; selecting slices here"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_the_nssf() {
        let s = Selection::from_json(&json!({
            "allowedNssaiList": [{ "allowedSnssaiList": [{ "allowedSnssai": { "sst": 1 } }], "accessType": "3GPP_ACCESS" }],
            "rejectedNssaiInPlmn": [{ "sst": 2 }],
            "rejectedNssaiInTa": [{ "sst": 1, "sd": "000001" }],
        }));
        assert_eq!(s.allowed, [SNssai::new(1, None)]);
        assert_eq!(
            s.rejected_ie().unwrap(),
            [0x10, 2, 0x41, 1, 0, 0, 1],
            "SST 2 not in the PLMN; 1:000001 not in the registration area"
        );
        assert_eq!(Selection::default().rejected_ie(), None);
    }
}
