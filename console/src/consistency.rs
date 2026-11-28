//! Rules across one subscriber's documents that no single schema states,
//! without which the core would refuse the subscriber's sessions.

use std::collections::{BTreeMap, BTreeSet};

use corus_subscriber_store::resource::{AM_DATA, SM_DATA, SMF_SELECTION_DATA};
use serde_json::Value;

/// An S-NSSAI as (SST, SD in lower-case hex).
type Slice = (u64, Option<String>);

fn slice(v: &Value) -> Option<Slice> {
    Some((v["sst"].as_u64()?, v["sd"].as_str().map(str::to_ascii_lowercase)))
}

/// The key of SMF selection data: `01` or `01-00000a` (TS 29.503 §6.1.6.2.4).
fn slice_key(k: &str) -> Option<Slice> {
    let (sst, sd) = match k.split_once('-') {
        Some((sst, sd)) => (sst, Some(sd.to_ascii_lowercase())),
        None => (k, None),
    };
    Some((u64::from_str_radix(sst, 16).ok()?, sd))
}

fn show(s: &Slice) -> String {
    match &s.1 {
        Some(sd) => format!("{}:{sd}", s.0),
        None => s.0.to_string(),
    }
}

/// Problems with a subscriber's documents, by resource name, as
/// (JSON pointer prefixed with the resource, reason).
pub fn check(docs: &BTreeMap<String, Value>) -> Vec<(String, String)> {
    let mut problems = Vec::new();
    let subscribed: Option<BTreeSet<Slice>> = docs.get(AM_DATA).map(|am| {
        ["defaultSingleNssais", "singleNssais"]
            .iter()
            .flat_map(|k| am["nssai"][k].as_array().into_iter().flatten())
            .filter_map(slice)
            .collect()
    });
    let sm_slices: Vec<(usize, Option<Slice>, Vec<String>)> = docs
        .get(SM_DATA)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
        .map(|(i, e)| {
            let dnns = e["dnnConfigurations"]
                .as_object()
                .map(|m| m.keys().map(|k| k.to_ascii_lowercase()).collect())
                .unwrap_or_default();
            (i, slice(&e["singleNssai"]), dnns)
        })
        .collect();
    if let Some(subscribed) = &subscribed {
        for (i, s, _) in &sm_slices {
            if let Some(s) = s.as_ref().filter(|s| !subscribed.contains(s)) {
                problems.push((
                    format!("{SM_DATA}/{i}/singleNssai"),
                    format!("slice {} is not subscribed in {AM_DATA}", show(s)),
                ));
            }
        }
    }
    let selection = docs
        .get(SMF_SELECTION_DATA)
        .and_then(|d| d["subscribedSnssaiInfos"].as_object());
    for (key, info) in selection.into_iter().flatten() {
        let pointer = format!("{SMF_SELECTION_DATA}/subscribedSnssaiInfos/{key}");
        let Some(s) = slice_key(key) else {
            problems.push((pointer, "not an S-NSSAI key such as 01 or 01-00000a".into()));
            continue;
        };
        if subscribed.as_ref().is_some_and(|sub| !sub.contains(&s)) {
            problems.push((
                pointer.clone(),
                format!("slice {} is not subscribed in {AM_DATA}", show(&s)),
            ));
        }
        // Each DNN the SMF may be selected for needs session data, or the
        // SMF refuses the session (5GSM cause #33).
        if docs.contains_key(SM_DATA) {
            for (j, d) in info["dnnInfos"].as_array().into_iter().flatten().enumerate() {
                let Some(dnn) = d["dnn"].as_str() else { continue };
                let configured = sm_slices
                    .iter()
                    .any(|(_, ss, dnns)| ss.as_ref() == Some(&s) && dnns.contains(&dnn.to_ascii_lowercase()));
                if !configured {
                    problems.push((
                        format!("{pointer}/dnnInfos/{j}/dnn"),
                        format!("DNN {dnn} in slice {} has no configuration in {SM_DATA}", show(&s)),
                    ));
                }
            }
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn docs(am: Value, sel: Value, sm: Value) -> BTreeMap<String, Value> {
        BTreeMap::from([
            (AM_DATA.to_string(), am),
            (SMF_SELECTION_DATA.to_string(), sel),
            (SM_DATA.to_string(), sm),
        ])
    }

    #[test]
    fn consistent() {
        let d = docs(
            json!({ "nssai": { "defaultSingleNssais": [{ "sst": 1, "sd": "00000A" }] } }),
            json!({ "subscribedSnssaiInfos": { "01-00000a": { "dnnInfos": [{ "dnn": "internet" }] } } }),
            json!([{ "singleNssai": { "sst": 1, "sd": "00000a" }, "dnnConfigurations": { "Internet": {} } }]),
        );
        assert_eq!(check(&d), vec![]);
    }

    #[test]
    fn unsubscribed_slices_and_unconfigured_dnns() {
        let d = docs(
            json!({ "nssai": { "defaultSingleNssais": [{ "sst": 1 }] } }),
            json!({ "subscribedSnssaiInfos": { "01": { "dnnInfos": [{ "dnn": "ims" }] }, "02": {} } }),
            json!([{ "singleNssai": { "sst": 3 }, "dnnConfigurations": {} }]),
        );
        let p: Vec<String> = check(&d).into_iter().map(|(p, _)| p).collect();
        assert_eq!(
            p,
            [
                "sm-data/0/singleNssai",
                "smf-selection-subscription-data/subscribedSnssaiInfos/01/dnnInfos/0/dnn",
                "smf-selection-subscription-data/subscribedSnssaiInfos/02",
            ]
        );
    }
}
