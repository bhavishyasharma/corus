//! Network slice selection (TS 23.501 §5.15.5.2.1, TS 29.531 §5.2.2.2.3):
//! which of a UE's slices it may use where it is, and why the others not.

use std::collections::HashMap;

use serde_json::{Value, json};

use crate::config::Config;

/// An S-NSSAI; the SD in lower-case hex.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Slice {
    pub sst: u8,
    pub sd: Option<String>,
}

impl Slice {
    pub fn new(sst: u8, sd: Option<&str>) -> Self {
        Slice {
            sst,
            sd: sd.map(str::to_ascii_lowercase),
        }
    }

    /// From a TS 29.571 `Snssai`.
    pub fn from_json(v: &Value) -> Option<Self> {
        let sst = u8::try_from(v["sst"].as_u64()?).ok()?;
        let sd = match v.get("sd") {
            None | Some(Value::Null) => None,
            Some(sd) => {
                let sd = sd.as_str()?;
                (sd.len() == 6 && sd.bytes().all(|b| b.is_ascii_hexdigit())).then_some(sd)?;
                Some(sd)
            }
        };
        Some(Slice::new(sst, sd))
    }

    pub fn to_json(&self) -> Value {
        match &self.sd {
            Some(sd) => json!({ "sst": self.sst, "sd": sd }),
            None => json!({ "sst": self.sst }),
        }
    }
}

/// A TAC from a TS 29.571 `Tai` in `plmn`, if it is in it.
pub fn tac(tai: &Value, mcc: &str, mnc: &str) -> Option<u32> {
    if tai["plmnId"]["mcc"] != mcc || tai["plmnId"]["mnc"] != mnc {
        return None;
    }
    u32::from_str_radix(tai["tac"].as_str()?, 16).ok()
}

/// What the PLMN offers: the configured slices and where, and what the AMFs
/// report they support in each TA.
#[derive(Debug, Default)]
pub struct Availability {
    /// By NF instance: (TAC, the slices it supports there).
    pub reported: HashMap<String, Vec<(u32, Vec<Slice>)>>,
}

impl Availability {
    /// Whether `slice` is offered in the PLMN at all.
    pub fn supported(config: &Config, slice: &Slice) -> bool {
        config
            .slices
            .iter()
            .any(|s| Slice::new(s.sst, s.sd.as_deref()) == *slice)
    }

    /// Whether `slice` is offered in TA `tac`: configured there, and if any
    /// AMF reported what it supports there, supported by one.
    pub fn available(&self, config: &Config, slice: &Slice, tac: Option<u32>) -> bool {
        let configured = config.slices.iter().any(|s| {
            Slice::new(s.sst, s.sd.as_deref()) == *slice
                && (s.tacs.is_empty() || tac.is_some_and(|t| s.tacs.contains(&t)))
        });
        let Some(tac) = tac else { return configured };
        let mut reports = self.reported.values().flatten().filter(|(t, _)| *t == tac).peekable();
        if reports.peek().is_none() {
            return configured;
        }
        configured && reports.any(|(_, slices)| slices.contains(slice))
    }
}

/// What the AMF asks for at registration (`SliceInfoForRegistration`).
#[derive(Debug, Clone, Default)]
pub struct Registration {
    pub requested: Vec<Slice>,
    /// The subscribed S-NSSAIs, and whether each is a default one.
    pub subscribed: Vec<(Slice, bool)>,
    pub tac: Option<u32>,
}

impl Registration {
    pub fn from_json(v: &Value) -> Self {
        let requested = v["requestedNssai"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Slice::from_json)
            .collect();
        let subscribed = v["subscribedNssai"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| {
                Some((
                    Slice::from_json(&s["subscribedSnssai"])?,
                    s["defaultIndication"] == true,
                ))
            })
            .collect();
        Registration {
            requested,
            subscribed,
            tac: None,
        }
    }
}

/// The NSSF's answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Decision {
    pub allowed: Vec<Slice>,
    pub configured: Vec<Slice>,
    /// Requested S-NSSAIs not subscribed or not offered in the PLMN.
    pub rejected_in_plmn: Vec<Slice>,
    /// Requested S-NSSAIs subscribed and offered in the PLMN, but not in
    /// the UE's TA.
    pub rejected_in_ta: Vec<Slice>,
}

impl Decision {
    /// `AuthorizedNetworkSliceInfo` (TS 29.531 §6.1.6.2.2).
    pub fn to_json(&self) -> Value {
        let list = |slices: &[Slice]| Value::Array(slices.iter().map(Slice::to_json).collect());
        let mut out = json!({});
        if !self.allowed.is_empty() {
            out["allowedNssaiList"] = json!([{
                "allowedSnssaiList": self.allowed.iter().map(|s| json!({ "allowedSnssai": s.to_json() })).collect::<Vec<_>>(),
                "accessType": "3GPP_ACCESS",
            }]);
        }
        if !self.configured.is_empty() {
            out["configuredNssai"] = Value::Array(
                self.configured
                    .iter()
                    .map(|s| json!({ "configuredSnssai": s.to_json() }))
                    .collect(),
            );
        }
        if !self.rejected_in_plmn.is_empty() {
            out["rejectedNssaiInPlmn"] = list(&self.rejected_in_plmn);
        }
        if !self.rejected_in_ta.is_empty() {
            out["rejectedNssaiInTa"] = list(&self.rejected_in_ta);
        }
        out
    }
}

/// The Allowed NSSAI: the requested S-NSSAIs that are subscribed and
/// available in the UE's TA; with none of those, the default subscribed
/// ones that are. The Configured NSSAI: the subscribed S-NSSAIs the PLMN
/// offers.
pub fn for_registration(config: &Config, availability: &Availability, r: &Registration) -> Decision {
    let subscribed = |s: &Slice| r.subscribed.iter().any(|(x, _)| x == s);
    let available = |s: &Slice| availability.available(config, s, r.tac);
    let mut d = Decision::default();
    for s in &r.requested {
        if !subscribed(s) || !Availability::supported(config, s) {
            d.rejected_in_plmn.push(s.clone());
        } else if !available(s) {
            d.rejected_in_ta.push(s.clone());
        } else if !d.allowed.contains(s) {
            d.allowed.push(s.clone());
        }
    }
    if d.allowed.is_empty() {
        d.allowed = r
            .subscribed
            .iter()
            .filter(|(s, default)| *default && available(s))
            .map(|(s, _)| s.clone())
            .collect();
    }
    d.configured = r
        .subscribed
        .iter()
        .map(|(s, _)| s.clone())
        .filter(|s| Availability::supported(config, s))
        .collect();
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        Config::from_toml(
            r#"
            [[slices]]
            sst = 1
            [[slices]]
            sst = 1
            sd = "000001"
            tacs = [2]
            "#,
        )
        .unwrap()
    }

    fn slice(sd: Option<&str>) -> Slice {
        Slice::new(1, sd)
    }

    fn registration(requested: &[Slice], tac: u32) -> Registration {
        Registration {
            requested: requested.to_vec(),
            subscribed: vec![(slice(None), true), (slice(Some("000001")), false)],
            tac: Some(tac),
        }
    }

    #[test]
    fn allowed_and_rejected() {
        let (c, a) = (config(), Availability::default());
        // In TA 1 the second slice is not offered.
        let d = for_registration(&c, &a, &registration(&[slice(None), slice(Some("000001"))], 1));
        assert_eq!(d.allowed, [slice(None)]);
        assert_eq!(d.rejected_in_ta, [slice(Some("000001"))]);
        assert!(d.rejected_in_plmn.is_empty());
        assert_eq!(d.configured.len(), 2);
        // In TA 2 it is.
        let d = for_registration(&c, &a, &registration(&[slice(Some("000001"))], 2));
        assert_eq!(d.allowed, [slice(Some("000001"))]);
        // Not subscribed or not offered at all: rejected in the PLMN; the
        // defaults are allowed.
        let d = for_registration(&c, &a, &registration(&[Slice::new(2, None)], 1));
        assert_eq!(d.rejected_in_plmn, [Slice::new(2, None)]);
        assert_eq!(d.allowed, [slice(None)]);
        // Nothing requested: the defaults.
        let d = for_registration(&c, &a, &registration(&[], 2));
        assert_eq!(d.allowed, [slice(None)]);
    }

    #[test]
    fn amf_reports_narrow_availability() {
        let c = config();
        let mut a = Availability::default();
        a.reported.insert("amf-1".into(), vec![(2, vec![slice(None)])]);
        // The AMF in TA 2 does not support the second slice.
        let d = for_registration(&c, &a, &registration(&[slice(Some("000001"))], 2));
        assert_eq!(d.rejected_in_ta, [slice(Some("000001"))]);
        assert_eq!(d.allowed, [slice(None)]);
        // No report for TA 1: the configuration alone.
        assert!(a.available(&c, &slice(None), Some(1)));
    }

    #[test]
    fn json() {
        let d = Decision {
            allowed: vec![slice(None)],
            configured: vec![slice(None)],
            rejected_in_plmn: vec![],
            rejected_in_ta: vec![slice(Some("000001"))],
        };
        assert_eq!(
            d.to_json(),
            json!({
                "allowedNssaiList": [{ "allowedSnssaiList": [{ "allowedSnssai": { "sst": 1 } }], "accessType": "3GPP_ACCESS" }],
                "configuredNssai": [{ "configuredSnssai": { "sst": 1 } }],
                "rejectedNssaiInTa": [{ "sst": 1, "sd": "000001" }],
            })
        );
        assert_eq!(
            Slice::from_json(&json!({ "sst": 1, "sd": "00000A" })),
            Some(slice(Some("00000a")))
        );
        assert_eq!(Slice::from_json(&json!({ "sst": 300 })), None);
        let tai = json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "000002" });
        assert_eq!(tac(&tai, "001", "01"), Some(2));
        assert_eq!(tac(&tai, "999", "01"), None);
    }
}
