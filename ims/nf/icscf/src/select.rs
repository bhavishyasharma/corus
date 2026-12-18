//! S-CSCF selection (TS 23.228 §5.2.2.3, TS 29.562
//! `ScscfSelectionAssistanceInformation`).

use serde_json::Value;

use crate::config::KnownScscf;

/// The S-CSCFs to try, in order:
/// - the names the HSS gives, if any;
/// - else the known S-CSCFs with every mandatory capability, those with
///   more of the optional ones first;
/// - with no assistance at all, every known S-CSCF.
pub fn candidates(assistance: &Value, known: &[KnownScscf]) -> Vec<String> {
    let names: Vec<String> = assistance["scscfNames"]
        .as_array()
        .map(|n| n.iter().filter_map(|n| n.as_str().map(str::to_owned)).collect())
        .unwrap_or_default();
    if !names.is_empty() {
        return names;
    }
    let list = |name: &str| -> Vec<i64> {
        assistance["scscfCapabilityList"][name]
            .as_array()
            .map(|l| l.iter().filter_map(Value::as_i64).collect())
            .unwrap_or_default()
    };
    let mandatory = list("mandatoryCapabilityList");
    let optional = list("optionalCapabilityList");
    let mut able: Vec<(usize, usize, &KnownScscf)> = known
        .iter()
        .enumerate()
        .filter(|(_, s)| mandatory.iter().all(|c| s.capabilities.contains(c)))
        .map(|(i, s)| (optional.iter().filter(|c| s.capabilities.contains(c)).count(), i, s))
        .collect();
    able.sort_by_key(|(matched, index, _)| (std::cmp::Reverse(*matched), *index));
    able.into_iter().map(|(_, _, s)| s.name.clone()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn known() -> Vec<KnownScscf> {
        [("sip:a", vec![1]), ("sip:b", vec![1, 2, 3]), ("sip:c", vec![2])]
            .into_iter()
            .map(|(name, capabilities)| KnownScscf {
                name: name.into(),
                capabilities,
            })
            .collect()
    }

    #[test]
    fn selection() {
        assert_eq!(candidates(&json!({ "scscfNames": ["sip:x"] }), &known()), ["sip:x"]);
        let by_caps = json!({ "scscfCapabilityList": {
            "mandatoryCapabilityList": [1], "optionalCapabilityList": [3] } });
        assert_eq!(candidates(&by_caps, &known()), ["sip:b", "sip:a"]);
        assert_eq!(candidates(&json!({}), &known()), ["sip:a", "sip:b", "sip:c"]);
        let none = json!({ "scscfCapabilityList": { "mandatoryCapabilityList": [9] } });
        assert!(candidates(&none, &known()).is_empty());
    }
}
