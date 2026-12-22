//! Initial filter criteria (TS 29.228 Annex B and C, as TS 29.562 models
//! them): which application servers a request goes to.
//!
//! A user's iFCs are those of the service profile that holds the served
//! public identity: its own (`ifcList`) and the shared iFC sets it names
//! (`cscfFilterSetIdList`), whose content this S-CSCF holds (TS 29.228
//! §6.6.6, [`crate::config::Config::ifc_sets`]). They are checked in
//! order of priority, lowest first.
//!
//! A trigger point is in conjunctive (CNF) or disjunctive (DNF) normal
//! form over its service point triggers (SPTs), grouped by `sptGroup`:
//! CNF is an AND of groups, each an OR of its SPTs; DNF an OR of groups,
//! each an AND. An iFC without a trigger point always matches.

use std::collections::HashMap;

use corus_sbi_models::{
    Ifc, RegistrationType, RegistrationTypeKnown, RequestDirection, RequestDirectionKnown, Spt, TriggerPoint,
    TypeOfCondition, TypeOfConditionKnown,
};
use corus_sip::Request;
use regex::{Regex, RegexBuilder};
use serde_json::Value;

use crate::hss::same_identity;

/// The session case a request is served in (TS 29.228 Annex B
/// `SessionCase`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionCase {
    OriginatingRegistered,
    OriginatingUnregistered,
    /// Originating for a user whose AS diverted a terminating request.
    OriginatingCdiv,
    TerminatingRegistered,
    TerminatingUnregistered,
}

impl SessionCase {
    fn known(self) -> RequestDirectionKnown {
        match self {
            SessionCase::OriginatingRegistered => RequestDirectionKnown::OriginatingRegistered,
            SessionCase::OriginatingUnregistered => RequestDirectionKnown::OriginatingUnregistered,
            SessionCase::OriginatingCdiv => RequestDirectionKnown::OriginatingCdiv,
            SessionCase::TerminatingRegistered => RequestDirectionKnown::TerminatingRegistered,
            SessionCase::TerminatingUnregistered => RequestDirectionKnown::TerminatingUnregistered,
        }
    }

    pub fn originating(self) -> bool {
        matches!(
            self,
            SessionCase::OriginatingRegistered | SessionCase::OriginatingUnregistered | SessionCase::OriginatingCdiv
        )
    }

    pub fn registered(self) -> bool {
        !matches!(
            self,
            SessionCase::OriginatingUnregistered | SessionCase::TerminatingUnregistered
        )
    }

    /// The P-Served-User parameters (RFC 5502; TS 24.229 adds
    /// `orig-cdiv`): `sescase` and `regstate`.
    pub fn served_user_params(self) -> String {
        let regstate = if self.registered() { "reg" } else { "unreg" };
        match self {
            SessionCase::OriginatingCdiv => format!(";orig-cdiv;regstate={regstate}"),
            c if c.originating() => format!(";sescase=orig;regstate={regstate}"),
            _ => format!(";sescase=term;regstate={regstate}"),
        }
    }
}

/// What a REGISTER does, for the `regType` of a REGISTER trigger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterType {
    Initial,
    Re,
    De,
}

impl RegisterType {
    fn known(self) -> RegistrationTypeKnown {
        match self {
            RegisterType::Initial => RegistrationTypeKnown::InitialRegistration,
            RegisterType::Re => RegistrationTypeKnown::ReRegistration,
            RegisterType::De => RegistrationTypeKnown::DeRegistration,
        }
    }
}

/// What a request is checked in.
#[derive(Debug, Clone, Copy)]
pub enum Case {
    Session(SessionCase),
    Register(RegisterType),
}

/// The iFCs of the service profile in `profile` (TS 29.562
/// `ImsProfileData`) that holds `impu`, with the shared sets resolved, in
/// order of priority. A shared set this S-CSCF does not know is skipped.
pub fn filters(profile: &Value, impu: &str, shared: &HashMap<u64, Vec<Ifc>>) -> Vec<Ifc> {
    let Some(profiles) = profile["imsServiceProfiles"].as_array() else {
        return Vec::new();
    };
    let holds = |p: &&Value| {
        p["publicIdentifierList"].as_array().is_some_and(|l| {
            l.iter().any(|i| {
                i["publicIdentity"]["imsPublicId"]
                    .as_str()
                    .is_some_and(|id| same_identity(id, impu))
            })
        })
    };
    let Some(service_profile) = profiles.iter().find(holds).or(profiles.first()) else {
        return Vec::new();
    };
    let ifcs = &service_profile["ifcs"];
    let mut list: Vec<Ifc> = ifcs["ifcList"]
        .as_array()
        .map(|l| {
            l.iter()
                .filter_map(|i| match serde_json::from_value::<Ifc>(i.clone()) {
                    Ok(ifc) => Some(ifc),
                    Err(e) => {
                        tracing::warn!(error = %e, "an iFC of the profile is not well formed; skipped");
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    for id in ifcs["cscfFilterSetIdList"].as_array().into_iter().flatten() {
        match id.as_u64().and_then(|id| shared.get(&id)) {
            Some(set) => list.extend(set.iter().cloned()),
            None => tracing::warn!(%id, "a shared iFC set this S-CSCF does not have; skipped"),
        }
    }
    list.sort_by_key(|i| i.priority);
    list
}

/// Whether an iFC's trigger point matches the request.
pub fn matches(ifc: &Ifc, request: &Request, case: Case) -> bool {
    ifc.trigger.as_ref().is_none_or(|t| trigger(t, request, case))
}

fn trigger(t: &TriggerPoint, request: &Request, case: Case) -> bool {
    let mut groups: HashMap<u64, Vec<bool>> = HashMap::new();
    for spt in &t.spt_list {
        let result = spt_matches(spt, request, case);
        for g in &spt.spt_group {
            groups.entry(g.0).or_default().push(result);
        }
    }
    if groups.is_empty() {
        return true;
    }
    match t.condition_type {
        TypeOfCondition::Known(TypeOfConditionKnown::Dnf) => groups.values().any(|g| g.iter().all(|&r| r)),
        TypeOfCondition::Known(TypeOfConditionKnown::Cnf) => groups.values().all(|g| g.iter().any(|&r| r)),
        TypeOfCondition::Other(ref other) => {
            tracing::warn!(%other, "unknown conditionType; the trigger point does not match");
            false
        }
    }
}

fn regex(pattern: &str) -> Option<Regex> {
    match RegexBuilder::new(pattern).case_insensitive(true).build() {
        Ok(r) => Some(r),
        Err(e) => {
            tracing::warn!(%pattern, error = %e, "an SPT's regular expression does not compile");
            None
        }
    }
}

/// One SPT, `conditionNegated` applied. An SPT with none of the
/// conditions matches nothing.
fn spt_matches(spt: &Spt, request: &Request, case: Case) -> bool {
    let result = if let Some(method) = &spt.sip_method {
        request.method.as_str() == method
            && (spt.reg_type.is_empty()
                || matches!(case, Case::Register(r) if spt.reg_type.iter().any(|t| matches!(t, RegistrationType::Known(k) if *k == r.known()))))
    } else if let Some(uri) = &spt.request_uri {
        regex(uri).is_some_and(|r| r.is_match(&request.uri.to_string()))
    } else if let Some(h) = &spt.sip_header {
        let mut values = request.headers.get_all(&h.header).peekable();
        match &h.content {
            None => values.peek().is_some(),
            Some(content) => regex(content).is_some_and(|r| values.any(|v| r.is_match(v))),
        }
    } else if let Some(c) = &spt.session_case {
        match (case, c) {
            (Case::Session(s), RequestDirection::Known(k)) => s.known() == *k,
            _ => false,
        }
    } else if let Some(sdp) = &spt.session_description {
        sdp_matches(request, &sdp.line, sdp.content.as_deref())
    } else {
        false
    };
    result != spt.condition_negated
}

/// Whether the request's SDP has a line of type `line` (such as `m`)
/// whose value matches `content`.
fn sdp_matches(request: &Request, line: &str, content: Option<&str>) -> bool {
    let is_sdp = request
        .headers
        .get("Content-Type")
        .is_some_and(|t| t.trim().to_ascii_lowercase().starts_with("application/sdp"));
    if !is_sdp {
        return false;
    }
    let body = String::from_utf8_lossy(&request.body);
    let line_re = regex(&format!("^(?:{line})$"));
    let content_re = content.map(regex);
    body.lines().any(|l| {
        let Some((name, value)) = l.split_once('=') else {
            return false;
        };
        line_re.as_ref().is_some_and(|r| r.is_match(name.trim()))
            && match &content_re {
                None => true,
                Some(c) => c.as_ref().is_some_and(|c| c.is_match(value.trim())),
            }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use corus_sip::Message;
    use serde_json::json;

    fn invite(sdp: bool) -> Request {
        let body = "v=0\r\nm=audio 4000 RTP/AVP 0\r\n";
        let (ct, body) = if sdp {
            ("Content-Type: application/sdp\r\n", body)
        } else {
            ("", "")
        };
        let text = format!(
            "INVITE sip:bob@ims.example SIP/2.0\r\n\
             Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bKa\r\n\
             From: <sip:alice@ims.example>;tag=1\r\n\
             To: <sip:bob@ims.example>\r\n\
             Call-ID: c\r\n\
             CSeq: 1 INVITE\r\n\
             Accept-Contact: *;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"\r\n\
             {ct}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        match Message::parse_datagram(text.as_bytes()).unwrap() {
            Message::Request(r) => r,
            _ => unreachable!(),
        }
    }

    fn ifc(priority: u64, trigger: Value) -> Ifc {
        serde_json::from_value(json!({
            "priority": priority,
            "appServer": { "asUri": format!("sip:as{priority}.ims.example") },
            "trigger": trigger,
        }))
        .unwrap()
    }

    const TERM: Case = Case::Session(SessionCase::TerminatingRegistered);
    const ORIG: Case = Case::Session(SessionCase::OriginatingRegistered);

    #[test]
    fn spts() {
        let r = invite(true);
        let one = |spt: Value| ifc(1, json!({ "conditionType": "CNF", "sptList": [spt] }));
        let mm = one(json!({ "conditionNegated": false, "sptGroup": [0], "sipMethod": "INVITE" }));
        assert!(matches(&mm, &r, TERM));
        let not_msg = one(json!({ "conditionNegated": true, "sptGroup": [0], "sipMethod": "MESSAGE" }));
        assert!(matches(&not_msg, &r, TERM));
        let term = one(json!({ "conditionNegated": false, "sptGroup": [0], "sessionCase": "TERMINATING_REGISTERED" }));
        assert!(matches(&term, &r, TERM));
        assert!(!matches(&term, &r, ORIG));
        let ruri = one(json!({ "conditionNegated": false, "sptGroup": [0], "requestUri": "bob@" }));
        assert!(matches(&ruri, &r, TERM));
        let mmtel = one(
            json!({ "conditionNegated": false, "sptGroup": [0], "sipHeader": { "header": "Accept-Contact", "content": "mmtel" } }),
        );
        assert!(matches(&mmtel, &r, TERM));
        let absent = one(json!({ "conditionNegated": true, "sptGroup": [0], "sipHeader": { "header": "Replaces" } }));
        assert!(matches(&absent, &r, TERM));
        let audio = one(
            json!({ "conditionNegated": false, "sptGroup": [0], "sessionDescription": { "line": "m", "content": "^audio" } }),
        );
        assert!(matches(&audio, &r, TERM));
        assert!(!matches(&audio, &invite(false), TERM));
        // No trigger point: always.
        let always: Ifc = serde_json::from_value(json!({ "priority": 1, "appServer": { "asUri": "sip:as" } })).unwrap();
        assert!(matches(&always, &r, ORIG));
    }

    #[test]
    fn cnf_and_dnf() {
        let r = invite(false);
        let spts = json!([
            { "conditionNegated": false, "sptGroup": [0], "sipMethod": "INVITE" },
            { "conditionNegated": false, "sptGroup": [1], "sipMethod": "MESSAGE" },
            { "conditionNegated": false, "sptGroup": [1], "sessionCase": "TERMINATING_REGISTERED" },
        ]);
        // (INVITE) AND (MESSAGE OR terminating)
        let cnf = ifc(1, json!({ "conditionType": "CNF", "sptList": spts }));
        assert!(matches(&cnf, &r, TERM));
        assert!(!matches(&cnf, &r, ORIG));
        // (INVITE) OR (MESSAGE AND terminating)
        let dnf = ifc(1, json!({ "conditionType": "DNF", "sptList": spts }));
        assert!(matches(&dnf, &r, ORIG));
    }

    #[test]
    fn register_types() {
        let mut r = invite(false);
        r.method = corus_sip::Method::Register;
        let reg = ifc(
            1,
            json!({ "conditionType": "CNF", "sptList": [
                { "conditionNegated": false, "sptGroup": [0], "sipMethod": "REGISTER", "regType": ["INITIAL_REGISTRATION"] },
            ]}),
        );
        assert!(matches(&reg, &r, Case::Register(RegisterType::Initial)));
        assert!(!matches(&reg, &r, Case::Register(RegisterType::Re)));
    }

    #[test]
    fn filters_in_priority_order() {
        let profile = json!({ "imsServiceProfiles": [{
            "publicIdentifierList": [{ "publicIdentity": { "imsPublicId": "sip:a@ims", "identityType": "DISTINCT_IMPU" } }],
            "ifcs": {
                "ifcList": [{ "priority": 5, "appServer": { "asUri": "sip:own" } }],
                "cscfFilterSetIdList": [1, 9],
            },
        }]});
        let shared = HashMap::from([(1, vec![ifc(2, json!({ "conditionType": "CNF", "sptList": [] }))])]);
        let list = filters(&profile, "sip:a@ims", &shared);
        let uris: Vec<&str> = list.iter().map(|i| i.app_server.as_uri.as_str()).collect();
        assert_eq!(uris, ["sip:as2.ims.example", "sip:own"]);
    }
}
