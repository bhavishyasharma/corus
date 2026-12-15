//! The user plane security policy of a PDU session (TS 33.501 §6.6.1, TS
//! 23.501 §5.10.3): whether the gNB integrity protects and ciphers its user
//! plane, from the subscription (`upSecurity`, TS 29.503) or else the DNN's
//! configuration, and the UE's integrity protection maximum data rate (TS
//! 24.501 §9.11.4.7). It goes to the gNB as the Security Indication (TS
//! 38.413 §9.3.1.27).

use corus_ngap::{
    ConfidentialityProtectionIndication, IntegrityProtectionIndication, MaximumIntegrityProtectedDataRate,
    SecurityIndication,
};
use serde::Deserialize;
use serde_json::Value;

/// How much a protection is wanted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protection {
    Required,
    Preferred,
    NotNeeded,
}

impl Protection {
    /// From `UpIntegrity` or `UpConfidentiality` (TS 29.571).
    pub(crate) fn from_sbi(v: &Value) -> Option<Self> {
        match v.as_str()? {
            "REQUIRED" => Some(Protection::Required),
            "PREFERRED" => Some(Protection::Preferred),
            "NOT_NEEDED" => Some(Protection::NotNeeded),
            _ => None,
        }
    }

    /// As `UpIntegrity` or `UpConfidentiality` (TS 29.571).
    pub fn sbi(self) -> &'static str {
        match self {
            Protection::Required => "REQUIRED",
            Protection::Preferred => "PREFERRED",
            Protection::NotNeeded => "NOT_NEEDED",
        }
    }

    /// The NGAP enumeration (integrity and confidentiality share it).
    fn ngap(self) -> u8 {
        match self {
            Protection::Required => IntegrityProtectionIndication::REQUIRED,
            Protection::Preferred => IntegrityProtectionIndication::PREFERRED,
            Protection::NotNeeded => IntegrityProtectionIndication::NOT_NEEDED,
        }
    }
}

/// Integrity and confidentiality, as wanted for a DNN.
pub type Policy = (Protection, Protection);

/// The subscription's `upSecurity` (TS 29.571 `UpSecurity`), if any.
pub fn from_subscription(up_security: &Value) -> Option<Policy> {
    Some((
        Protection::from_sbi(&up_security["upIntegr"])?,
        Protection::from_sbi(&up_security["upConfid"])?,
    ))
}

/// The UE's integrity protection maximum data rate per direction (TS
/// 24.501 §9.11.4.7).
#[cfg(test)]
const RATE_64_KBPS: u8 = 0x00;
const RATE_NULL: u8 = 0x01;
const RATE_FULL: u8 = 0xff;

/// A session's user plane security.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UpSecurity {
    pub integrity: Protection,
    pub confidentiality: Protection,
    /// The UE integrity protects the uplink at its full rate (else at 64
    /// kbit/s).
    pub full_rate_ul: bool,
}

impl Default for UpSecurity {
    fn default() -> Self {
        UpSecurity {
            integrity: Protection::NotNeeded,
            confidentiality: Protection::Preferred,
            full_rate_ul: true,
        }
    }
}

impl UpSecurity {
    /// The policy for a UE that asked with `rate` (uplink, downlink): `None`
    /// if integrity protection is required and the UE cannot do it (NULL,
    /// TS 23.501 §5.10.3); preferred integrity is dropped then.
    pub fn for_ue((integrity, confidentiality): Policy, rate: [u8; 2]) -> Option<Self> {
        let null = rate.contains(&RATE_NULL);
        let integrity = match (integrity, null) {
            (Protection::Required, true) => return None,
            (Protection::Preferred, true) => Protection::NotNeeded,
            (p, _) => p,
        };
        Some(UpSecurity {
            integrity,
            confidentiality,
            // Reserved values count as 64 kbit/s.
            full_rate_ul: rate[0] == RATE_FULL,
        })
    }

    /// The Security Indication for the gNB: with the maximum integrity
    /// protected uplink rate when integrity is required or preferred.
    pub fn indication(&self) -> SecurityIndication {
        let rate = (self.integrity != Protection::NotNeeded).then_some(MaximumIntegrityProtectedDataRate(
            if self.full_rate_ul {
                MaximumIntegrityProtectedDataRate::MAXIMUM_UE_RATE
            } else {
                MaximumIntegrityProtectedDataRate::BITRATE64KBS
            },
        ));
        SecurityIndication {
            integrity_protection_indication: IntegrityProtectionIndication(self.integrity.ngap()),
            confidentiality_protection_indication: ConfidentialityProtectionIndication(self.confidentiality.ngap()),
            maximum_integrity_protected_data_rate_ul: rate,
            ie_extensions: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn policy_and_the_ue() {
        let sub = from_subscription(&json!({ "upIntegr": "REQUIRED", "upConfid": "PREFERRED" })).unwrap();
        assert_eq!(sub, (Protection::Required, Protection::Preferred));
        assert!(from_subscription(&json!({})).is_none());

        // Required but the UE cannot: no session.
        assert_eq!(UpSecurity::for_ue(sub, [RATE_NULL, RATE_NULL]), None);
        // Preferred and the UE cannot: not needed, no rate.
        let s = UpSecurity::for_ue((Protection::Preferred, Protection::Preferred), [RATE_NULL, RATE_FULL]).unwrap();
        assert_eq!(s.integrity, Protection::NotNeeded);
        assert_eq!(s.indication().maximum_integrity_protected_data_rate_ul, None);
        assert!(!UpSecurity::for_ue(sub, [0x42, RATE_FULL]).unwrap().full_rate_ul);
        // Required at 64 kbit/s.
        let s = UpSecurity::for_ue(sub, [RATE_64_KBPS, RATE_64_KBPS]).unwrap();
        let i = s.indication();
        assert_eq!(
            i.integrity_protection_indication.0,
            IntegrityProtectionIndication::REQUIRED
        );
        assert_eq!(
            i.maximum_integrity_protected_data_rate_ul,
            Some(MaximumIntegrityProtectedDataRate(
                MaximumIntegrityProtectedDataRate::BITRATE64KBS
            ))
        );
    }
}
