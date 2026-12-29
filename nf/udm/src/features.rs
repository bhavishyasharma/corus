//! The optional features of the UDM's services that it supports (TS 29.503
//! §6.1.8, §6.2.8, §6.4.8; Nudm_UEAU has none), and what of the
//! subscription data a consumer does not get for a feature it does not
//! support. How the two sides agree on them is TS 29.500 §6.6.2
//! ([`corus_sbi::features`]).

use corus_sbi::features::Features;
use serde_json::Value;

/// Features of Nudm_SDM (table 6.1.8-1). Not supported: transparent
/// containers for steering of roaming (7) and UE parameters updates (12),
/// shared session management data (9), `nfChangeFilter` (10),
/// `LimitedSubscriptions` (13), SNPN IDs (14, 19), `UeConSmfDataSubFilter`
/// (15: the filter is taken, but changes outside it are notified too),
/// data migration (23) and `PCPDEIVID` (25).
pub mod sdm {
    use super::Features;

    pub const SHARED_DATA: u32 = 1;
    pub const IMMEDIATE_REPORT: u32 = 2;
    pub const PATCH_REPORT: u32 = 3;
    pub const NSSAA: u32 = 4;
    pub const CAG: u32 = 5;
    pub const SHARED_DATA_TREATMENT: u32 = 6;
    pub const NSAC: u32 = 8;
    pub const NSSRG: u32 = 11;
    pub const TEMP_SLICE: u32 = 16;
    pub const EXPECTED_BEHAVIOUR_MAP: u32 = 17;
    pub const SHARED_DATA_EXT: u32 = 18;
    pub const ODB_EXEMPTED_DNN: u32 = 20;
    pub const MULTI_SUPI_TO_GPSI: u32 = 21;
    pub const CAG_VALIDITY: u32 = 22;
    pub const RAT_USAGE_CONTROL: u32 = 24;

    pub const SUPPORTED: Features = Features::of(&[
        SHARED_DATA,
        IMMEDIATE_REPORT,
        PATCH_REPORT,
        NSSAA,
        CAG,
        SHARED_DATA_TREATMENT,
        NSAC,
        NSSRG,
        TEMP_SLICE,
        EXPECTED_BEHAVIOUR_MAP,
        SHARED_DATA_EXT,
        ODB_EXEMPTED_DNN,
        MULTI_SUPI_TO_GPSI,
        CAG_VALIDITY,
        RAT_USAGE_CONTROL,
    ]);
}

/// Features of Nudm_UECM (table 6.2.8-1). A registration is not refused
/// for shared data the consumer does not support (1, 3): it gets the data
/// combined. Not supported: an answer to a deregistration notification
/// (5), data migration (6).
pub mod uecm {
    use super::Features;

    pub const SHARED_DATA: u32 = 1;
    pub const PATCH_REPORT: u32 = 2;
    pub const SHARED_DATA_TREATMENT: u32 = 3;
    pub const CAG: u32 = 4;

    pub const SUPPORTED: Features = Features::of(&[SHARED_DATA, PATCH_REPORT, SHARED_DATA_TREATMENT, CAG]);
}

/// Features of Nudm_EE (table 6.4.8-1).
pub mod ee {
    use super::Features;

    pub const PATCH_REPORT: u32 = 1;
    /// Group members can be left out of a subscription, and are when they
    /// leave the group.
    pub const DGEM: u32 = 3;
    /// The answer to a subscription has the immediate reports of another NF.
    pub const IERSR: u32 = 4;

    pub const SUPPORTED: Features = Features::of(&[PATCH_REPORT, DGEM, IERSR]);
}

/// Features of Nudm_PP (table 6.5.8-1). Not supported: `MembersData` (3),
/// of 5G VN groups.
pub mod pp {
    use super::Features;

    pub const PATCH_REPORT: u32 = 1;
    pub const EXPECTED_BEHAVIOUR_MAP: u32 = 2;

    pub const SUPPORTED: Features = Features::of(&[PATCH_REPORT, EXPECTED_BEHAVIOUR_MAP]);
}

/// The features of each service, for the UDM's NF profile.
pub const OF_SERVICES: &[(&str, Features)] = &[
    ("nudm-sdm", sdm::SUPPORTED),
    ("nudm-uecm", uecm::SUPPORTED),
    ("nudm-ee", ee::SUPPORTED),
    ("nudm-pp", pp::SUPPORTED),
];

/// Take from the provisioned data `doc` of the UDR's `resource` what the
/// consumer does not support, with the features `used`.
pub(crate) fn withhold(resource: &str, doc: &mut Value, used: Features) {
    match resource {
        "am-data" => {
            without(doc, "splmnRatUsageControl", used.has(sdm::RAT_USAGE_CONTROL));
            without(doc, "cagData", used.has(sdm::CAG));
            if let Some(cag) = doc.get_mut("cagData") {
                without(cag, "conditionalCagInfos", used.has(sdm::CAG_VALIDITY));
            }
            if let Some(nssai) = doc.get_mut("nssai") {
                withhold_slices(nssai, used);
                // There is always a default one, or no NSSAI.
                let some = nssai["defaultSingleNssais"].as_array().is_some_and(|l| !l.is_empty());
                without(doc, "nssai", some);
            }
            withhold_common(doc, used);
        }
        "sm-data" => {
            for entry in doc.as_array_mut().into_iter().flatten() {
                withhold_common(entry, used);
            }
        }
        _ => {}
    }
}

/// The same of `SharedData`.
pub(crate) fn withhold_shared(doc: &mut Value, used: Features) {
    without(doc, "treatmentInstructions", used.has(sdm::SHARED_DATA_TREATMENT));
    if let Some(am) = doc.get_mut("sharedAmData") {
        withhold("am-data", am, used);
    }
}

fn withhold_common(doc: &mut Value, used: Features) {
    without(doc, "expectedUeBehaviourData", used.has(sdm::EXPECTED_BEHAVIOUR_MAP));
    without(doc, "odbExemptedDnnData", used.has(sdm::ODB_EXEMPTED_DNN));
}

/// Remove `attribute` unless it is `supported`.
fn without(doc: &mut Value, attribute: &str, supported: bool) {
    if !supported && let Some(doc) = doc.as_object_mut() {
        doc.remove(attribute);
    }
}

/// Of an `Nssai`: the slices subject to slice-specific authentication are
/// only for a consumer with `Nssaa`. One without `Nssrg` gets those it can
/// use together: the default ones, and those that share all their NSSRGs
/// (TS 23.501 §5.15.12).
fn withhold_slices(nssai: &mut Value, used: Features) {
    let additional = nssai["additionalSnssaiData"].clone();
    let of_slice = |slice: &Value| {
        additional
            .as_object()
            .into_iter()
            .flatten()
            .find(|(key, _)| names(key, slice))
            .map_or(&Value::Null, |(_, data)| data)
    };
    let groups = |slice: &Value| {
        of_slice(slice)["subscribedNsSrgList"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    };
    let mut of_defaults = Vec::new();
    for group in nssai["defaultSingleNssais"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(groups)
    {
        if !of_defaults.contains(&group) {
            of_defaults.push(group);
        }
    }
    let keep = |slice: &Value, default: bool| {
        let subject = of_slice(slice)["requiredAuthnAuthz"] == true;
        let together = default || of_defaults.iter().all(|g| groups(slice).contains(g));
        (used.has(sdm::NSSAA) || !subject) && (used.has(sdm::NSSRG) || together)
    };
    let mut kept = Vec::new();
    for (list, default) in [("defaultSingleNssais", true), ("singleNssais", false)] {
        if let Some(slices) = nssai.get_mut(list).and_then(Value::as_array_mut) {
            slices.retain(|slice| keep(slice, default));
            kept.extend(slices.iter().cloned());
        }
    }
    let others = nssai["singleNssais"].as_array().is_some_and(|l| !l.is_empty());
    without(nssai, "singleNssais", others);
    without(nssai, "suppressNssrgInd", used.has(sdm::NSSRG));
    if let Some(additional) = nssai.get_mut("additionalSnssaiData").and_then(Value::as_object_mut) {
        for data in additional.values_mut() {
            for (attribute, feature) in [
                ("requiredAuthnAuthz", sdm::NSSAA),
                ("subscribedUeSliceMbr", sdm::NSAC),
                ("nsacMode", sdm::NSAC),
                ("subscribedNsSrgList", sdm::NSSRG),
                ("validTimePeriod", sdm::TEMP_SLICE),
                ("validTimePeriodList", sdm::TEMP_SLICE),
            ] {
                without(data, attribute, used.has(feature));
            }
        }
        additional.retain(|key, data| {
            kept.iter().any(|slice| names(key, slice)) && data.as_object().is_some_and(|d| !d.is_empty())
        });
        let some = !additional.is_empty();
        without(nssai, "additionalSnssaiData", some);
    }
}

/// Whether the key of a map by slice (`01`, `01-00000a`) is `slice`'s.
fn names(key: &str, slice: &Value) -> bool {
    let Some(sst) = slice["sst"].as_u64() else {
        return false;
    };
    let own = match slice["sd"].as_str() {
        Some(sd) => format!("{sst:02x}-{sd}"),
        None => format!("{sst:02x}"),
    };
    key.eq_ignore_ascii_case(&own)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn am() -> Value {
        json!({
            "nssai": {
                "defaultSingleNssais": [{ "sst": 1 }],
                "singleNssais": [{ "sst": 1, "sd": "00000A" }, { "sst": 2 }, { "sst": 3 }],
                "suppressNssrgInd": true,
                "additionalSnssaiData": {
                    "01": { "subscribedNsSrgList": ["1"] },
                    "01-00000a": { "requiredAuthnAuthz": true, "subscribedNsSrgList": ["1", "2"] },
                    "02": { "subscribedNsSrgList": ["2"], "nsacMode": "VPLMN" },
                    "03": { "subscribedNsSrgList": ["1"], "onDemand": true, "validTimePeriod": {} },
                },
            },
            "cagData": { "cagInfos": {}, "conditionalCagInfos": {} },
            "expectedUeBehaviourData": {}, "odbExemptedDnnData": {}, "splmnRatUsageControl": [],
            "rfspIndex": 3,
        })
    }

    fn withheld(used: Features) -> Value {
        let mut doc = am();
        withhold("am-data", &mut doc, used);
        doc
    }

    #[test]
    fn everything_for_a_consumer_with_every_feature() {
        assert_eq!(withheld(sdm::SUPPORTED), am());
    }

    #[test]
    fn a_consumer_without_features() {
        assert_eq!(
            withheld(Features::NONE),
            json!({
                "nssai": {
                    "defaultSingleNssais": [{ "sst": 1 }],
                    "singleNssais": [{ "sst": 3 }],
                    "additionalSnssaiData": { "03": { "onDemand": true } },
                },
                "rfspIndex": 3,
            })
        );
    }

    #[test]
    fn one_feature_at_a_time() {
        // Slice-specific authentication, but no NSSRGs: the slices that can
        // be used with the default one.
        let nssai = withheld(Features::of(&[sdm::NSSAA]))["nssai"].clone();
        assert_eq!(
            nssai["singleNssais"],
            json!([{ "sst": 1, "sd": "00000A" }, { "sst": 3 }])
        );
        assert_eq!(
            nssai["additionalSnssaiData"]["01-00000a"],
            json!({ "requiredAuthnAuthz": true })
        );
        let nssai = withheld(Features::of(&[sdm::NSSRG]))["nssai"].clone();
        assert_eq!(nssai["singleNssais"], json!([{ "sst": 2 }, { "sst": 3 }]));
        assert_eq!(nssai["suppressNssrgInd"], true);
        assert_eq!(
            withheld(Features::of(&[sdm::CAG]))["cagData"],
            json!({ "cagInfos": {} })
        );

        // No default slice left: no NSSAI.
        let mut doc = json!({ "nssai": {
            "defaultSingleNssais": [{ "sst": 1 }],
            "additionalSnssaiData": { "01": { "requiredAuthnAuthz": true } },
        } });
        withhold("am-data", &mut doc, Features::NONE);
        assert_eq!(doc, json!({}));

        let mut shared = json!({ "sharedAmData": am(), "treatmentInstructions": {} });
        withhold_shared(&mut shared, Features::of(&[sdm::SHARED_DATA]));
        assert_eq!(shared, json!({ "sharedAmData": withheld(Features::NONE) }));
    }
}
