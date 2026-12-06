//! Resource and operation level scopes (TS 29.501 §6.7.3; TS 33.501
//! §13.4.1.1): an API's operations may name, besides the API's own scope
//! (its service name), additional scopes such as
//! `namf-comm:n1-n2-messages`. The table comes from the APIs' OpenAPI
//! (`cargo xtask codegen`).
//!
//! The OpenAPI also lets a token with only the service's scope through, so
//! a producer requires an operation's additional scopes only where its
//! operator restricts the service's operations ([`OperationRules`], the
//! service's `allowedOperationsPerNfType` and `allowedOperationsPerNfInstance`,
//! TS 29.510 §6.1.6.2.3); the NRF then grants them to each consumer as
//! those say.

use std::collections::{BTreeMap, BTreeSet};

use uuid::Uuid;

#[rustfmt::skip]
mod generated;

/// The scopes `method` on `path` (the request's, from the API name on)
/// requires: all of one alternative. None if the operation has no
/// additional scopes.
pub fn required(method: &str, path: &str) -> Option<&'static [&'static [&'static str]]> {
    let mut segments = path.trim_start_matches('/').split('/');
    let api = segments.next()?;
    let _version = segments.next()?;
    let rest: Vec<&str> = segments.filter(|s| !s.is_empty()).collect();
    generated::OPERATIONS
        .iter()
        .filter(|(a, m, _, _)| *a == api && m.eq_ignore_ascii_case(method))
        .filter(|(_, _, template, _)| matches(template, &rest))
        // A literal segment beats a variable one: `/ue-authentications/deregister`
        // before `/ue-authentications/{authCtxId}`.
        .max_by_key(|(_, _, template, _)| template.split('/').filter(|s| !s.starts_with('{')).count())
        .map(|(_, _, _, alternatives)| *alternatives)
        // An operation's scope that widens it is not one it requires.
        .filter(|alternatives| !alternatives.iter().all(|a| a.iter().all(|s| widens(s))))
}

fn matches(template: &str, path: &[&str]) -> bool {
    let template: Vec<&str> = template
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    template.len() == path.len()
        && template
            .iter()
            .zip(path)
            .all(|(t, p)| (t.starts_with('{') && t.ends_with('}')) || t == p)
}

/// Every additional scope of a service: its operations' and its
/// API-wide ones.
pub fn of_service(service: &str) -> BTreeSet<&'static str> {
    generated::OPERATIONS
        .iter()
        .filter(|(a, ..)| *a == service)
        .flat_map(|(_, _, _, alternatives)| alternatives.iter().flat_map(|a| a.iter().copied()))
        .chain(
            generated::WIDENING
                .iter()
                .filter(|(a, _)| *a == service)
                .map(|(_, s)| *s),
        )
        .collect()
}

/// Whether `scope` is API-wide: one that widens what an operation gives
/// (such as `nnrf-disc:nf-instances:read-complete-profile`), not one an
/// operation requires.
pub fn widens(scope: &str) -> bool {
    generated::WIDENING.iter().any(|(_, s)| *s == scope) || WIDENING_OPERATION_SCOPES.contains(&scope)
}

/// Operation scopes that widen what the operation gives, which the OpenAPI
/// cannot tell from the scopes an operation requires: a subscription to
/// complete profiles (TS 29.510 §5.2.2.5.2).
const WIDENING_OPERATION_SCOPES: &[&str] = &[SUBS_COMPLETE_PROFILE];

/// The scope that lets an SCP subscribe to complete NF profiles (TS 29.510
/// §5.2.2.5.2).
pub const SUBS_COMPLETE_PROFILE: &str = "nnrf-nfm:subscriptions:subs-complete-profile";

/// The scope that lets an SCP discover complete NF profiles (TS 29.510
/// §5.3.2.2.2).
pub const READ_COMPLETE_PROFILE: &str = "nnrf-disc:nf-instances:read-complete-profile";

/// Whether `scope` is an additional scope of `service`'s.
pub fn is_additional(service: &str, scope: &str) -> bool {
    scope.strip_prefix(service).is_some_and(|rest| rest.starts_with(':'))
}

/// The operator's restriction of a service's operations (TS 29.510
/// `NFService`): which additional scopes each consumer is allowed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OperationRules {
    /// `allowedOperationsPerNfType`.
    pub per_nf_type: BTreeMap<String, BTreeSet<String>>,
    /// `allowedOperationsPerNfInstance`.
    pub per_nf_instance: BTreeMap<Uuid, BTreeSet<String>>,
    /// `allowedOperationsPerNfInstanceOverrides`: an instance's scopes
    /// replace its type's, rather than add to them.
    pub instance_overrides: bool,
}

impl OperationRules {
    /// The additional scopes a consumer is allowed.
    pub fn allowed(&self, nf_type: &str, nf_instance: Uuid) -> BTreeSet<String> {
        let by_type = self.per_nf_type.get(nf_type).cloned().unwrap_or_default();
        match self.per_nf_instance.get(&nf_instance) {
            Some(by_instance) if self.instance_overrides => by_instance.clone(),
            Some(by_instance) => by_type.union(by_instance).cloned().collect(),
            None => by_type,
        }
    }

    /// From a service's JSON (an `NFService`, or the `managedNFProfile`'s
    /// `nfServiceList` entry). None if it has no rules.
    pub fn from_service(service: &serde_json::Value) -> Result<Option<Self>, String> {
        // TS 28.541 types the maps as strings: their JSON, then.
        let map = |name: &str| -> Result<Option<BTreeMap<String, BTreeSet<String>>>, String> {
            let value = match &service[name] {
                serde_json::Value::Null => return Ok(None),
                serde_json::Value::String(s) => {
                    serde_json::from_str(s).map_err(|e| format!("{name} is not a JSON object: {e}"))?
                }
                v => v.clone(),
            };
            serde_json::from_value(value)
                .map(Some)
                .map_err(|e| format!("{name} must map to lists of scopes: {e}"))
        };
        let per_nf_type = map("allowedOperationsPerNfType")?;
        let per_nf_instance = map("allowedOperationsPerNfInstance")?;
        if per_nf_type.is_none() && per_nf_instance.is_none() {
            return Ok(None);
        }
        let per_nf_instance = per_nf_instance
            .unwrap_or_default()
            .into_iter()
            .map(|(id, scopes)| {
                id.parse::<Uuid>()
                    .map(|id| (id, scopes))
                    .map_err(|_| format!("allowedOperationsPerNfInstance: {id:?} is not an NF Instance ID"))
            })
            .collect::<Result<_, _>>()?;
        let instance_overrides = match &service["allowedOperationsPerNfInstanceOverrides"] {
            serde_json::Value::Null => false,
            serde_json::Value::Bool(b) => *b,
            _ => return Err("allowedOperationsPerNfInstanceOverrides must be true or false".into()),
        };
        Ok(Some(OperationRules {
            per_nf_type: per_nf_type.unwrap_or_default(),
            per_nf_instance,
            instance_overrides,
        }))
    }

    /// The `NFService` attributes that carry them (TS 29.510).
    pub fn to_service(&self, service: &mut serde_json::Value) {
        let Some(o) = service.as_object_mut() else {
            return;
        };
        for k in [
            "allowedOperationsPerNfType",
            "allowedOperationsPerNfInstance",
            "allowedOperationsPerNfInstanceOverrides",
        ] {
            o.remove(k);
        }
        if !self.per_nf_type.is_empty() {
            o.insert("allowedOperationsPerNfType".into(), serde_json::json!(self.per_nf_type));
        }
        if !self.per_nf_instance.is_empty() {
            o.insert(
                "allowedOperationsPerNfInstance".into(),
                serde_json::json!(self.per_nf_instance),
            );
            o.insert(
                "allowedOperationsPerNfInstanceOverrides".into(),
                serde_json::json!(self.instance_overrides),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operations_are_found_by_path() {
        assert_eq!(
            required("POST", "/namf-comm/v1/ue-contexts/imsi-001010000000001/n1-n2-messages"),
            Some(&[&["namf-comm:n1-n2-messages"][..]][..])
        );
        assert_eq!(
            required("post", "/nausf-auth/v1/ue-authentications/deregister"),
            Some(&[&["nausf-auth:ue-authentications"][..]][..])
        );
        assert_eq!(
            required("PUT", "/nnrf-nfm/v1/nf-instances/4947a69a-f61b-4bc1-b9da-47c9c5d14b64"),
            Some(&[&["nnrf-nfm:nf-instance:write"][..]][..])
        );
        // Subscribing to complete profiles widens a subscription: no
        // operation requires it.
        assert_eq!(required("POST", "/nnrf-nfm/v1/subscriptions"), None);
        assert!(widens(SUBS_COMPLETE_PROFILE));
        // Discovery has none of its own.
        assert_eq!(required("GET", "/nnrf-disc/v1/nf-instances"), None);
        assert_eq!(required("GET", "/namf-comm/v1/nowhere"), None);
        assert!(of_service("namf-comm").contains("namf-comm:ue-contexts:mobility"));
        assert!(of_service("nnrf-disc").contains(READ_COMPLETE_PROFILE));
        assert!(widens(READ_COMPLETE_PROFILE) && !widens("namf-comm:n1-n2-messages"));
        assert!(is_additional("namf-comm", "namf-comm:n1-n2-messages"));
        assert!(!is_additional("namf-comm", "namf-comm"));
        assert!(!is_additional("namf-comm", "namf-commx:y"));
    }

    #[test]
    fn rules_allow_by_type_and_instance() {
        let id = Uuid::new_v4();
        let rules = OperationRules::from_service(&serde_json::json!({
            "allowedOperationsPerNfType": "{\"SMF\": [\"namf-comm:n1-n2-messages\"]}",
            "allowedOperationsPerNfInstance": { id.to_string(): ["namf-comm:ue-contexts:assign-ebi"] },
        }))
        .unwrap()
        .unwrap();
        assert_eq!(rules.allowed("SMF", id).len(), 2);
        assert_eq!(rules.allowed("SMF", Uuid::new_v4()).len(), 1);
        assert!(rules.allowed("AMF", Uuid::new_v4()).is_empty());
        let overriding = OperationRules {
            instance_overrides: true,
            ..rules.clone()
        };
        assert_eq!(
            overriding.allowed("SMF", id).into_iter().collect::<Vec<_>>(),
            ["namf-comm:ue-contexts:assign-ebi"]
        );
        let mut service = serde_json::json!({ "serviceName": "namf-comm" });
        rules.to_service(&mut service);
        assert_eq!(OperationRules::from_service(&service).unwrap(), Some(rules));
        assert_eq!(OperationRules::from_service(&serde_json::json!({})).unwrap(), None);
        assert!(OperationRules::from_service(&serde_json::json!({ "allowedOperationsPerNfType": 3 })).is_err());
    }
}
