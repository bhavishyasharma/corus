//! Negotiation of a service's optional features (TS 29.500 §6.6.2).
//!
//! A consumer says which features it supports in its request, as
//! `SupportedFeatures` (TS 29.571): a query parameter of a GET or PATCH,
//! an attribute of a resource it creates. Those the producer supports too
//! are in use, and the producer answers with them.

use std::collections::HashMap;
use std::fmt;

use corus_sbi_models::NnrfNfManagementNfProfile as NfProfile;
use serde_json::{Value, json};

/// A set of a service's features, by their numbers in its specification
/// (1 to 64).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Features(u64);

impl Features {
    pub const NONE: Features = Features(0);

    pub const fn of(numbers: &[u32]) -> Self {
        let mut bits = 0;
        let mut i = 0;
        while i < numbers.len() {
            bits |= 1 << (numbers[i] - 1);
            i += 1;
        }
        Features(bits)
    }

    /// Of a `SupportedFeatures` string: hexadecimal, feature 1 the lowest
    /// bit of the last digit. Features beyond 64 are not known here, and
    /// anything else than such a string has none.
    pub fn parse(features: &str) -> Self {
        if !features.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Features::NONE;
        }
        let known = &features[features.len().saturating_sub(16)..];
        Features(u64::from_str_radix(known, 16).unwrap_or(0))
    }

    pub const fn has(self, number: u32) -> bool {
        self.0 >> (number - 1) & 1 == 1
    }

    pub const fn and(self, other: Features) -> Self {
        Features(self.0 & other.0)
    }

    /// The features in use for a request with these query parameters, of
    /// those this service has; `None` if the consumer names none.
    pub fn of_query(query: &HashMap<String, String>, ours: Features) -> Option<Self> {
        // `supportedFeatures` in older versions of some services.
        let theirs = query
            .get("supported-features")
            .or_else(|| query.get("supportedFeatures"))?;
        Some(Features::parse(theirs).and(ours))
    }

    /// The features in use for a resource with a `supportedFeatures`
    /// attribute; `None` without one.
    pub fn of_resource(resource: &Value, ours: Features) -> Option<Self> {
        Some(Features::parse(resource["supportedFeatures"].as_str()?).and(ours))
    }

    /// Put the features in use in the resource a consumer creates, in
    /// place of those it says it supports. Without any it says nothing of
    /// features, and neither does the answer.
    pub fn negotiate(resource: &mut Value, ours: Features) -> Self {
        let Some(used) = Features::of_resource(resource, ours) else {
            return Features::NONE;
        };
        resource["supportedFeatures"] = json!(used);
        used
    }
}

/// As `SupportedFeatures`.
impl fmt::Display for Features {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:x}", self.0)
    }
}

impl serde::Serialize for Features {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// `profile` with the features each named service supports (`NFService`
/// `supportedFeatures`, TS 29.510 §6.1.6.2.3), for consumers to select it
/// by.
pub fn advertise(profile: &NfProfile, services: &[(&str, Features)]) -> NfProfile {
    let mut doc = serde_json::to_value(profile).expect("a profile serializes");
    for service in doc["nfServices"].as_array_mut().into_iter().flatten() {
        if let Some((_, features)) = services.iter().find(|(name, _)| service["serviceName"] == **name) {
            service["supportedFeatures"] = json!(features);
        }
    }
    serde_json::from_value(doc).expect("the profile fits the NFProfile model")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_features() {
        let f = Features::parse("a03");
        for (number, has) in [(1, true), (2, true), (3, false), (10, true), (12, true), (64, false)] {
            assert_eq!(f.has(number), has, "{number}");
        }
        assert_eq!(f, Features::of(&[1, 2, 10, 12]));
        assert_eq!(f.to_string(), "a03");
        assert_eq!(f.and(Features::of(&[2, 3])).to_string(), "2");
        // Longer than is known, and not features at all.
        assert_eq!(Features::parse("1000000000000000008"), Features::of(&[4]));
        for none in ["", "0", "x1", "é"] {
            assert_eq!(Features::parse(none), Features::NONE, "{none}");
        }
        assert_eq!(Features::NONE.to_string(), "0");
    }

    #[test]
    fn the_features_in_use_are_those_of_both() {
        let ours = Features::of(&[1, 4]);
        let mut resource = json!({ "supportedFeatures": "B" });
        assert_eq!(Features::negotiate(&mut resource, ours), ours);
        assert_eq!(resource, json!({ "supportedFeatures": "9" }));
        let mut silent = json!({});
        assert_eq!(Features::negotiate(&mut silent, ours), Features::NONE);
        assert_eq!(silent, json!({}));
        let query = HashMap::from([("supported-features".to_string(), "2".to_string())]);
        assert_eq!(Features::of_query(&query, ours), Some(Features::NONE));
        assert_eq!(Features::of_query(&HashMap::new(), ours), None);
    }
}
