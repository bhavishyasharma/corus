//! NF Sets (TS 23.501 §5.21.3; ADR 0024): the NF Set IDs of TS 23.003
//! §28.12, and the sets this NF belongs to, which its NRF registration
//! announces (`nfSetIdList`, `nfSetRecoveryTimeList`, TS 29.510
//! §6.1.6.2.2).
//!
//! An NF's sets come from two places: what the NF derives itself (an
//! AMF's from its GUAMI), which its profile carries from the start, and
//! what its operator names in `managedNFProfile.nfSetIdList` (TS 28.541),
//! which the NF host sets here as the managed objects change. A set's
//! recovery time is given only where the NF knows it (TS 23.527 §6.2.3:
//! "may include"): when the set's shared contexts began.

use std::collections::BTreeMap;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use serde_json::{Value, json};

/// An NF Set ID (TS 23.003 §28.12):
/// `set<Set ID>.<nftype>set.5gc.mnc<MNC>.mcc<MCC>`.
pub fn nf_set_id(nf_type: &str, set: &str, mcc: &str, mnc: &str) -> String {
    format!("set{set}.{}set.5gc.mnc{mnc:0>3}.mcc{mcc}", nf_type.to_ascii_lowercase())
}

/// An AMF Set's NF Set ID (TS 23.003 §28.12): its Set ID is
/// `<AMF Set ID>-region<AMF Region ID>`, encoded as TS 29.571 has them
/// (`AmfSetId` three hexadecimal digits, `AmfRegionId` two).
pub fn amf_set_id(region_id: u8, set_id: u16, mcc: &str, mnc: &str) -> String {
    nf_set_id("AMF", &format!("{set_id:03x}-region{region_id:02x}"), mcc, mnc)
}

/// Whether `id` is an NF Set ID (TS 29.571 `NfSetId`): `set<Set ID>`, the
/// NF type's label, `5gc`, an optional `nid<NID>`, `mnc` and `mcc` labels.
pub fn is_nf_set_id(id: &str) -> bool {
    let labels: Vec<&str> = id.split('.').collect();
    let (set, rest) = match labels.split_first() {
        Some((set, rest)) => (set, rest),
        None => return false,
    };
    let Some(set_id) = set.strip_prefix("set") else {
        return false;
    };
    let digits = |l: &str, prefix: &str| {
        l.strip_prefix(prefix)
            .is_some_and(|d| d.len() == 3 && d.bytes().all(|b| b.is_ascii_digit()))
    };
    let set_ok = !set_id.is_empty()
        && set_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && set_id.as_bytes().last().is_some_and(u8::is_ascii_alphanumeric);
    let tail_ok = match rest {
        [nf, core, mnc, mcc] => nf.ends_with("set") && *core == "5gc" && digits(mnc, "mnc") && digits(mcc, "mcc"),
        [nf, core, nid, mnc, mcc] => {
            nf.ends_with("set")
                && *core == "5gc"
                && nid
                    .strip_prefix("nid")
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_hexdigit()))
                && digits(mnc, "mnc")
                && digits(mcc, "mcc")
        }
        _ => false,
    };
    set_ok && tail_ok
}

/// Whether two NF Set IDs name the same set: letters' case is not
/// significant, and an AMF Set's former Set ID `<AMF Set ID>.region<AMF
/// Region ID>` is the current `<AMF Set ID>-region<AMF Region ID>`
/// (TS 23.003 §28.12).
pub fn same_nf_set(a: &str, b: &str) -> bool {
    let norm = |s: &str| s.to_ascii_lowercase().replacen(".region", "-region", 1);
    norm(a) == norm(b)
}

/// The NF type an NF Set ID names (TS 23.003 §28.12): its label before
/// `5gc`, without `set`, in capitals ("AMF" for `amfset`).
pub fn nf_type_of(id: &str) -> Option<String> {
    let labels: Vec<&str> = id.split('.').collect();
    let core = labels.iter().position(|l| l.eq_ignore_ascii_case("5gc"))?;
    let nf = labels.get(core.checked_sub(1)?)?.to_ascii_uppercase();
    let nf = nf.strip_suffix("SET").filter(|t| !t.is_empty())?;
    Some(nf.to_string())
}

#[derive(Debug, Default)]
struct Sets {
    /// From `managedNFProfile.nfSetIdList`.
    managed: Vec<String>,
    /// Recovery times of sets, by NF Set ID.
    recovery: BTreeMap<String, DateTime<Utc>>,
}

static SETS: RwLock<Sets> = RwLock::new(Sets {
    managed: Vec::new(),
    recovery: BTreeMap::new(),
});
static GENERATION: AtomicU64 = AtomicU64::new(0);

/// The sets the operator names for this NF (`managedNFProfile.nfSetIdList`);
/// returns whether they changed.
pub fn set_managed(ids: Vec<String>) -> bool {
    let mut sets = SETS.write().unwrap_or_else(|e| e.into_inner());
    if sets.managed == ids {
        return false;
    }
    sets.managed = ids;
    GENERATION.fetch_add(1, Ordering::Relaxed);
    true
}

/// The recovery time of a set this NF belongs to; returns whether it
/// changed.
pub fn set_recovery_time(id: &str, at: DateTime<Utc>) -> bool {
    let mut sets = SETS.write().unwrap_or_else(|e| e.into_inner());
    if sets.recovery.get(id) == Some(&at) {
        return false;
    }
    sets.recovery.insert(id.to_string(), at);
    GENERATION.fetch_add(1, Ordering::Relaxed);
    true
}

/// The recovery time of a set this NF belongs to, if it is known.
pub fn recovery_time(id: &str) -> Option<DateTime<Utc>> {
    let sets = SETS.read().unwrap_or_else(|e| e.into_inner());
    sets.recovery.iter().find(|(k, _)| same_nf_set(k, id)).map(|(_, v)| *v)
}

/// How many times the sets have changed: a registration compares it.
pub(crate) fn generation() -> u64 {
    GENERATION.load(Ordering::Relaxed)
}

/// Set a profile's (JSON) `nfSetIdList`, the NF's `own` sets and the
/// managed ones, and `nfSetRecoveryTimeList`, for those of them whose
/// recovery time is known. Either is left out when empty (`minItems`,
/// `minProperties` 1).
pub(crate) fn apply(doc: &mut Value, own: &[String]) {
    let sets = SETS.read().unwrap_or_else(|e| e.into_inner());
    let mut ids: Vec<String> = Vec::new();
    for id in own.iter().chain(&sets.managed) {
        if !ids.iter().any(|i| same_nf_set(i, id)) {
            ids.push(id.clone());
        }
    }
    let recovery: serde_json::Map<String, Value> = ids
        .iter()
        .filter_map(|id| {
            let at = sets.recovery.iter().find(|(k, _)| same_nf_set(k, id))?.1;
            Some((
                id.clone(),
                json!(at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
            ))
        })
        .collect();
    let Some(o) = doc.as_object_mut() else { return };
    if ids.is_empty() {
        o.remove("nfSetIdList");
    } else {
        o.insert("nfSetIdList".into(), json!(ids));
    }
    if recovery.is_empty() {
        o.remove("nfSetRecoveryTimeList");
    } else {
        o.insert("nfSetRecoveryTimeList".into(), Value::Object(recovery));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_ids_as_ts_23_003_has_them() {
        // TS 23.003 §28.12, examples 2 and 3.
        assert_eq!(nf_set_id("PCF", "12", "345", "012"), "set12.pcfset.5gc.mnc012.mcc345");
        assert_eq!(
            amf_set_id(0x48, 1, "345", "12"),
            "set001-region48.amfset.5gc.mnc012.mcc345"
        );
        for good in [
            "setxyz.smfset.5gc.mnc012.mcc345",
            "set001-region48.amfset.5gc.mnc012.mcc345",
            "setxyz.smfset.5gc.nid000007ed9d5.mnc012.mcc345",
        ] {
            assert!(is_nf_set_id(good), "{good}");
        }
        for bad in [
            "xyz.smfset.5gc.mnc012.mcc345",
            "set.smfset.5gc.mnc012.mcc345",
            "setxyz-.smfset.5gc.mnc012.mcc345",
            "setxyz.smf.5gc.mnc012.mcc345",
            "setxyz.smfset.5gc.mnc12.mcc345",
            "setxyz.smfset.mnc012.mcc345",
        ] {
            assert!(!is_nf_set_id(bad), "{bad}");
        }
    }

    #[test]
    fn the_nf_type_a_set_id_names() {
        assert_eq!(
            nf_type_of("set001-region48.amfset.5gc.mnc012.mcc345").as_deref(),
            Some("AMF")
        );
        assert_eq!(
            nf_type_of("set001.region48.AMFSET.5gc.mnc012.mcc345").as_deref(),
            Some("AMF")
        );
        assert_eq!(
            nf_type_of("setxyz.smfset.5gc.nid000007ed9d5.mnc012.mcc345").as_deref(),
            Some("SMF")
        );
        assert_eq!(nf_type_of("setxyz.set.5gc.mnc012.mcc345"), None);
        assert_eq!(nf_type_of("example.com"), None);
    }

    #[test]
    fn the_same_set_whatever_the_case_or_the_former_amf_encoding() {
        assert!(same_nf_set(
            "SET001-Region48.amfset.5gc.mnc012.mcc345",
            "set001-region48.amfset.5gc.mnc012.mcc345"
        ));
        assert!(same_nf_set(
            "set001.region48.amfset.5gc.mnc012.mcc345",
            "set001-region48.amfset.5gc.mnc012.mcc345"
        ));
        assert!(!same_nf_set(
            "set002-region48.amfset.5gc.mnc012.mcc345",
            "set001-region48.amfset.5gc.mnc012.mcc345"
        ));
    }

    #[test]
    fn a_profile_names_its_own_and_its_managed_sets() {
        let amf = amf_set_id(1, 1, "001", "01");
        let other = nf_set_id("AMF", "spare", "001", "01");
        set_managed(vec![other.clone(), amf.to_uppercase()]);
        let at = DateTime::parse_from_rfc3339("2026-12-23T10:00:00Z").unwrap().to_utc();
        set_recovery_time(&amf, at);
        let mut doc = json!({ "nfType": "AMF" });
        apply(&mut doc, std::slice::from_ref(&amf));
        assert_eq!(doc["nfSetIdList"], json!([amf, other]), "the same set once");
        assert_eq!(
            doc["nfSetRecoveryTimeList"],
            json!({ amf.clone(): "2026-12-23T10:00:00.000Z" })
        );
        set_managed(Vec::new());
        let mut doc = json!({ "nfType": "AMF", "nfSetIdList": [other] });
        apply(&mut doc, &[]);
        assert!(doc.get("nfSetIdList").is_none(), "{doc}");
    }
}
