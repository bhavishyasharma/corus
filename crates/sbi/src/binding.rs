//! Binding indications (TS 29.500 §6.12, §5.2.3.2.5–6; ADR 0024): an NF
//! tells the NF it creates a resource or subscription at which NF
//! instances or NF set can serve requests about it, so that, the one it
//! knows gone, another can be selected.
//!
//! - [`BINDING`] (`3gpp-Sbi-Binding`): a comma-delimited list of Binding
//!   Indications, in a request (for callbacks, notifications and the
//!   sender's other services, by `scope`) or in a response (for the
//!   resource created).
//! - [`ROUTING_BINDING`] (`3gpp-Sbi-Routing-Binding`): one Routing Binding
//!   Indication, in a request, by which the client or the SCP (re)selects
//!   the server. It carries the binding level and entities only.

use chrono::{DateTime, Utc};

/// `3gpp-Sbi-Binding` (TS 29.500 §5.2.3.2.6).
pub const BINDING: &str = "3gpp-sbi-binding";
/// `3gpp-Sbi-Routing-Binding` (TS 29.500 §5.2.3.2.5).
pub const ROUTING_BINDING: &str = "3gpp-sbi-routing-binding";

/// The binding level (`bl`): the preferred binding entity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Level {
    NfInstance,
    NfSet,
    NfServiceInstance,
    NfServiceSet,
}

impl Level {
    fn as_str(self) -> &'static str {
        match self {
            Level::NfInstance => "nf-instance",
            Level::NfSet => "nf-set",
            Level::NfServiceInstance => "nfservice-instance",
            Level::NfServiceSet => "nfservice-set",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "nf-instance" => Level::NfInstance,
            "nf-set" => Level::NfSet,
            "nfservice-instance" => Level::NfServiceInstance,
            "nfservice-set" => Level::NfServiceSet,
            _ => return None,
        })
    }
}

/// `scope` (TS 29.500 §5.2.3.2.6): what a Binding Indication in a request
/// applies to. Absent, it is [`CALLBACK`].
pub const OTHER_SERVICE: &str = "other-service";
pub const SUBSCRIPTION_EVENTS: &str = "subscription-events";
pub const CALLBACK: &str = "callback";

/// The parameters a Routing Binding Indication may carry besides `bl`.
const ROUTING_PARAMS: &[&str] = &[
    "nfinst",
    "nfset",
    "nfservinst",
    "nfserviceset",
    "servname",
    "backupamfinst",
    "backupnf",
    "callback-uri-prefix",
];

/// One Binding Indication: its level and parameters, in order (`scope`
/// and `servname` may repeat).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Binding {
    pub level: Level,
    pub params: Vec<(String, String)>,
}

/// The binding of a resource to the NF instance `nf_instance_id` in the NF
/// set `nf_set`, as a consumer keeps it; `None` without a set.
pub fn bound(nf_instance_id: &str, nf_set: Option<&str>) -> Option<Binding> {
    Some(Binding::instance_in_set(nf_instance_id.parse().ok()?, nf_set?))
}

impl Binding {
    /// A binding to an NF instance that is in an NF set: the instance
    /// preferred, any of the set able to serve.
    pub fn instance_in_set(nf_instance: uuid::Uuid, nf_set: &str) -> Self {
        Binding {
            level: Level::NfInstance,
            params: vec![
                ("nfinst".into(), nf_instance.to_string()),
                ("nfset".into(), nf_set.into()),
            ],
        }
    }

    /// With another parameter.
    pub fn with(mut self, name: &str, value: impl Into<String>) -> Self {
        self.params.push((name.into(), value.into()));
        self
    }

    /// With `recoverytime`: the recovery time of the highest-level entity
    /// bound to (TS 29.500 §5.2.3.2.6, TS 23.527 §6.1).
    pub fn with_recovery_time(self, at: DateTime<Utc>) -> Self {
        self.with(
            "recoverytime",
            format!("\"{}\"", at.format("%a, %d %b %Y %H:%M:%S GMT")),
        )
    }

    fn param(&self, name: &str) -> Option<&str> {
        self.params.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    pub fn nf_instance(&self) -> Option<uuid::Uuid> {
        self.param("nfinst")?.parse().ok()
    }

    pub fn nf_set(&self) -> Option<&str> {
        self.param("nfset")
    }

    /// The services it names (`servname`).
    pub fn service_names(&self) -> impl Iterator<Item = &str> {
        self.params
            .iter()
            .filter(|(n, _)| n == "servname")
            .map(|(_, v)| v.as_str())
    }

    /// Whether it applies to `scope` (a request's Binding Indication;
    /// without a scope it applies to callbacks).
    pub fn applies_to(&self, scope: &str) -> bool {
        let mut scopes = self.params.iter().filter(|(n, _)| n == "scope").peekable();
        if scopes.peek().is_none() {
            return scope == CALLBACK;
        }
        scopes.any(|(_, v)| v == scope)
    }

    /// `recoverytime`, if given.
    pub fn recovery_time(&self) -> Option<DateTime<Utc>> {
        let v = self.param("recoverytime")?.trim_matches('"');
        DateTime::parse_from_rfc2822(v).ok().map(|t| t.to_utc())
    }

    /// As one Binding Indication of a `3gpp-Sbi-Binding` header.
    pub fn to_header(&self) -> String {
        let mut out = format!("bl={}", self.level.as_str());
        for (n, v) in &self.params {
            out.push_str(&format!("; {n}={v}"));
        }
        out
    }

    /// As a `3gpp-Sbi-Routing-Binding` header: the level and the binding
    /// entities, without what applies only to storing it (`scope`,
    /// `recoverytime`, `nr`, groups).
    pub fn to_routing(&self) -> String {
        let mut out = format!("bl={}", self.level.as_str());
        for (n, v) in self.params.iter().filter(|(n, _)| ROUTING_PARAMS.contains(&n.as_str())) {
            out.push_str(&format!("; {n}={v}"));
        }
        out
    }

    /// One Binding Indication (or a Routing Binding Indication).
    pub fn parse(s: &str) -> Result<Self, String> {
        let mut level = None;
        let mut params = Vec::new();
        for part in split_outside_quotes(s, ';') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (name, value) = part
                .split_once('=')
                .ok_or_else(|| format!("{part:?} is not a parameter"))?;
            let (name, value) = (name.trim().to_ascii_lowercase(), value.trim());
            if name == "bl" {
                level = Some(Level::parse(value).ok_or_else(|| format!("{value:?} is not a binding level"))?);
            } else {
                params.push((name, value.to_string()));
            }
        }
        let level = level.ok_or("no binding level (bl)")?;
        let has = |n: &str| params.iter().any(|(p, _)| p == n);
        let required = match level {
            Level::NfInstance => has("nfinst"),
            Level::NfSet => has("nfset"),
            Level::NfServiceInstance => has("nfservinst") && (has("nfinst") || has("nfserviceset")),
            Level::NfServiceSet => has("nfserviceset"),
        };
        if !required {
            return Err(format!("the entity of binding level {} is missing", level.as_str()));
        }
        Ok(Binding { level, params })
    }

    /// The Binding Indications of a `3gpp-Sbi-Binding` header (a
    /// comma-delimited list; a quoted `recoverytime` keeps its comma).
    pub fn parse_list(s: &str) -> Result<Vec<Self>, String> {
        split_outside_quotes(s, ',')
            .into_iter()
            .filter(|b| !b.trim().is_empty())
            .map(Binding::parse)
            .collect()
    }

    /// The Binding Indications of a request's or response's
    /// `3gpp-Sbi-Binding` headers; one that cannot be read is left out.
    pub fn from_headers(headers: &http::HeaderMap) -> Vec<Self> {
        headers
            .get_all(BINDING)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| match Binding::parse_list(v) {
                Ok(list) => list,
                Err(e) => {
                    tracing::debug!(header = v, error = %e, "a 3gpp-Sbi-Binding that cannot be read");
                    Vec::new()
                }
            })
            .collect()
    }

    /// Of `bindings`, the one that applies to `scope`.
    pub fn for_scope(bindings: &[Self], scope: &str) -> Option<Self> {
        bindings.iter().find(|b| b.applies_to(scope)).cloned()
    }
}

fn split_outside_quotes(s: &str, sep: char) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut start, mut quoted) = (0, false);
    for (i, c) in s.char_indices() {
        match c {
            '"' => quoted = !quoted,
            c if c == sep && !quoted => {
                out.push(&s[start..i]);
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    out.push(&s[start..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routing_bindings_as_ts_29_500_has_them() {
        // TS 29.500 §5.2.3.2.5, examples 1, 2, 5 and 6.
        let set = Binding::parse("bl=nf-set; nfset=set1.smfset.5gc.mnc012.mcc345").unwrap();
        assert_eq!(set.level, Level::NfSet);
        assert_eq!(set.nf_set(), Some("set1.smfset.5gc.mnc012.mcc345"));
        let instance = Binding::parse(
            "bl=nf-instance; nfinst=54804518-4191-46b3-955c-ac631f953ed8; nfset=set1.smfset.5gc.mnc012.mcc345",
        )
        .unwrap();
        assert_eq!(
            instance.nf_instance(),
            Some("54804518-4191-46b3-955c-ac631f953ed8".parse().unwrap())
        );
        let notifications =
            Binding::parse("bl=nf-set; nfset=set1-region48.amfset.5gc.mnc012.mcc345; servname=namf-comm").unwrap();
        assert_eq!(notifications.service_names().collect::<Vec<_>>(), ["namf-comm"]);
        let backup = Binding::parse(
            "bl=nf-instance; nfinst=54804518-4191-46b3-955c-ac631f953ed7; backupamfinst=54804518-4191-46b3-955c-ac631f953ed8",
        )
        .unwrap();
        assert_eq!(backup.to_routing(), backup.to_header());
        assert!(Binding::parse("bl=nf-set; nfinst=54804518-4191-46b3-955c-ac631f953ed8").is_err());
        assert!(Binding::parse("nfset=set1.smfset.5gc.mnc012.mcc345").is_err());
        assert!(Binding::parse("bl=nf-group; nfset=x").is_err());
    }

    #[test]
    fn a_request_binds_callbacks_and_other_services_with_the_sets_recovery_time() {
        let id: uuid::Uuid = "54804518-4191-46b3-955c-ac631f953ed8".parse().unwrap();
        let at = DateTime::parse_from_rfc3339("2026-12-23T10:00:00Z").unwrap().to_utc();
        let b = Binding::instance_in_set(id, "set001-region01.amfset.5gc.mnc001.mcc001")
            .with("scope", OTHER_SERVICE)
            .with("scope", CALLBACK)
            .with_recovery_time(at);
        let header = b.to_header();
        assert_eq!(
            header,
            "bl=nf-instance; nfinst=54804518-4191-46b3-955c-ac631f953ed8; \
             nfset=set001-region01.amfset.5gc.mnc001.mcc001; scope=other-service; scope=callback; \
             recoverytime=\"Wed, 23 Dec 2026 10:00:00 GMT\""
        );
        assert_eq!(
            b.to_routing(),
            "bl=nf-instance; nfinst=54804518-4191-46b3-955c-ac631f953ed8; nfset=set001-region01.amfset.5gc.mnc001.mcc001"
        );
        // Two in one header, the date's comma kept.
        let other = Binding::parse("bl=nf-set; nfset=set1.smfset.5gc.mnc012.mcc345").unwrap();
        let list = Binding::parse_list(&format!("{header}, {}", other.to_header())).unwrap();
        assert_eq!(list, [b.clone(), other.clone()]);
        assert_eq!(list[0].recovery_time(), Some(at));
        assert!(list[0].applies_to(OTHER_SERVICE) && list[0].applies_to(CALLBACK));
        assert!(!list[0].applies_to(SUBSCRIPTION_EVENTS));
        assert!(other.applies_to(CALLBACK), "no scope: callbacks");
        assert_eq!(Binding::for_scope(&list, OTHER_SERVICE), Some(b));
    }
}
