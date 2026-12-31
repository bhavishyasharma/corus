//! Which parts of the NFs' messages PRINS encrypts: the "NF API data-type
//! placement mapping" (TS 33.501 §13.2.3.3), and the data-type encryption
//! policy (§13.2.3.2).
//!
//! `placement.json` is made by `cargo xtask codegen` from the OpenAPI files.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use serde::Deserialize;
use serde_json::{Value, json};

/// The type of an information element (TS 29.573 `IeType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DataType {
    Ueid,
    Location,
    KeyMaterial,
    AuthenticationMaterial,
    AuthorizationToken,
    Other,
    /// A reference to a binary part, which is of type `OTHER`.
    Binary,
}

impl DataType {
    fn name(self) -> &'static str {
        match self {
            DataType::Ueid => "UEID",
            DataType::Location => "LOCATION",
            DataType::KeyMaterial => "KEY_MATERIAL",
            DataType::AuthenticationMaterial => "AUTHENTICATION_MATERIAL",
            DataType::AuthorizationToken => "AUTHORIZATION_TOKEN",
            DataType::Other | DataType::Binary => "OTHER",
        }
    }
}

/// Which types are encrypted for a partner. All that are not listed here
/// always are (TS 33.501 §5.9.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// SUPIs, GPSIs and the like, which "should" be.
    pub identities: bool,
}

impl Policy {
    pub fn covers(self, of: DataType) -> bool {
        self.identities || of != DataType::Ueid
    }

    /// `dataTypeEncPolicy`.
    pub fn types(self) -> Vec<&'static str> {
        [
            DataType::Ueid,
            DataType::Location,
            DataType::KeyMaterial,
            DataType::AuthenticationMaterial,
            DataType::AuthorizationToken,
            DataType::Other,
        ]
        .into_iter()
        .filter(|t| self.covers(*t))
        .map(DataType::name)
        .collect()
    }

    /// Whether a partner's `dataTypeEncPolicy` is this one: they "shall be
    /// equal" (TS 33.501 §13.2.3.2).
    pub fn is(self, theirs: &[String]) -> bool {
        // These say how, not what.
        let theirs = theirs.iter().map(String::as_str);
        let theirs: HashSet<&str> = theirs
            .filter(|t| !["RECURSIVE_NON_LEAF", "NONSENSITIVE"].contains(t))
            .collect();
        theirs == self.types().into_iter().collect()
    }
}

/// A place in a JSON schema: all beneath it is of a type, or it has fields,
/// items, or what named types have.
#[derive(Debug, Default, Deserialize)]
struct Node {
    #[serde(rename = "k")]
    kind: Option<DataType>,
    #[serde(rename = "f", default)]
    fields: HashMap<String, Node>,
    #[serde(rename = "i")]
    items: Option<Box<Node>>,
    #[serde(rename = "r", default)]
    types: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Operation {
    method: String,
    path: String,
    in_path: HashMap<String, DataType>,
    in_query: HashMap<String, DataType>,
    request: Node,
    response: Node,
}

#[derive(Debug, Deserialize)]
struct Callback {
    request: Node,
    response: Node,
}

/// The whole mapping.
#[derive(Debug, Deserialize)]
struct Mapping {
    operations: Vec<Operation>,
    callbacks: HashMap<String, Callback>,
    types: HashMap<String, Node>,
}

static MAPPING: LazyLock<Mapping> =
    LazyLock::new(|| serde_json::from_str(include_str!("placement.json")).expect("the generated mapping"));

/// The name of the discovery service's operation whose query parameters the
/// `3gpp-Sbi-Discovery-*` headers are named after (TS 29.500 §5.2.3.2.7).
const DISCOVERY: &str = "/nnrf-disc/v1/nf-instances";

/// The headers that have tokens (TS 29.500 §5.2.3.2).
const TOKENS: [&str; 4] = [
    "authorization",
    "3gpp-sbi-access-token",
    "3gpp-sbi-client-credentials",
    "3gpp-sbi-source-nf-client-credentials",
];

/// The type of what a header has, if its name tells.
pub fn header(name: &str) -> Option<DataType> {
    if TOKENS.contains(&name) {
        return Some(DataType::AuthorizationToken);
    }
    let parameter = name.strip_prefix("3gpp-sbi-discovery-")?;
    let discovery = MAPPING.operations.iter().find(|o| o.path == DISCOVERY)?;
    discovery.in_query.get(parameter).copied()
}

/// Where an operation's, or a callback's, messages have what.
#[derive(Debug, Clone, Copy)]
pub struct Placement {
    of: Of,
    /// The segment of the path that the operation's begins at.
    at: usize,
}

#[derive(Debug, Clone, Copy)]
enum Of {
    Operation(&'static Operation),
    Callback(&'static Callback),
}

impl Placement {
    /// Of a request, by its method and path, or as a callback by its
    /// `3gpp-Sbi-Callback` (TS 29.500 §5.2.3.2.3). None: it is not known
    /// what it has.
    pub fn of(method: &str, path: &str, callback: Option<&str>) -> Option<Self> {
        let segments: Vec<&str> = path.split('/').collect();
        // A producer may have its APIs under a prefix (TS 29.501 §4.4.1).
        for at in 0..segments.len() {
            let known = MAPPING.operations.iter().filter(|o| o.method == method);
            let best = known.filter_map(|o| Some((matches(&o.path, &segments[at..])?, o)));
            if let Some((_, operation)) = best.max_by_key(|(literal, _)| *literal) {
                return Some(Placement {
                    of: Of::Operation(operation),
                    at,
                });
            }
        }
        let name = callback?.split(';').next()?.trim();
        let mut callbacks = MAPPING.callbacks.iter();
        let (_, callback) = callbacks.find(|(n, _)| n.eq_ignore_ascii_case(name))?;
        Some(Placement {
            of: Of::Callback(callback),
            at: 0,
        })
    }

    /// The type of the path's segment `n`.
    pub fn segment(&self, n: usize) -> Option<DataType> {
        let Of::Operation(operation) = self.of else { return None };
        let template = operation.path[1..].split('/').nth(n.checked_sub(self.at)?)?;
        let name = template.strip_prefix('{')?.strip_suffix('}')?;
        operation.in_path.get(name).copied()
    }

    /// The type of a query parameter.
    pub fn parameter(&self, name: &str) -> Option<DataType> {
        let Of::Operation(operation) = self.of else { return None };
        operation.in_query.get(name).copied()
    }

    /// The top of a request's body.
    pub fn request(&self) -> Place {
        Place::at([match self.of {
            Of::Operation(o) => &o.request,
            Of::Callback(c) => &c.request,
        }])
    }

    /// The top of a response's body.
    pub fn response(&self) -> Place {
        Place::at([match self.of {
            Of::Operation(o) => &o.response,
            Of::Callback(c) => &c.response,
        }])
    }
}

/// Whether the mapping has the operation, by its path as the API's
/// specification has it.
pub fn is_operation(method: &str, path: &str) -> bool {
    MAPPING.operations.iter().any(|o| o.method == method && o.path == path)
}

pub fn is_callback(name: &str) -> bool {
    MAPPING.callbacks.keys().any(|n| n.eq_ignore_ascii_case(name))
}

/// How many of the segments of `template` are literally those of `path`, if
/// it is of that template.
pub(crate) fn matches(template: &str, path: &[&str]) -> Option<usize> {
    let mut path = path.iter();
    let mut literal = 0;
    for segment in template[1..].split('/') {
        let given = path.next()?;
        if *given == segment {
            literal += 1;
        } else if !segment.starts_with('{') || given.is_empty() {
            return None;
        }
    }
    path.next().is_none().then_some(literal)
}

/// A place in a body: what the mapping has there.
#[derive(Debug, Clone, Default)]
pub struct Place {
    nodes: Vec<&'static Node>,
    kind: Option<DataType>,
}

impl Place {
    fn at(nodes: impl IntoIterator<Item = &'static Node>) -> Place {
        let mut all: Vec<&'static Node> = nodes.into_iter().collect();
        let mut i = 0;
        while i < all.len() {
            for name in &all[i].types {
                if let Some(node) = MAPPING.types.get(name)
                    && !all.iter().any(|n| std::ptr::eq(*n, node))
                {
                    all.push(node);
                }
            }
            i += 1;
        }
        Place {
            kind: all.iter().find_map(|n| n.kind),
            nodes: all,
        }
    }

    /// What all in this place is, if it is of one type.
    pub fn kind(&self) -> Option<DataType> {
        self.kind
    }

    /// The place of a field, an item of an array, or a member of a map.
    pub fn child(&self, name: &str) -> Place {
        if self.kind.is_some() {
            return Place {
                kind: self.kind,
                ..Default::default()
            };
        }
        Place::at(
            self.nodes
                .iter()
                .filter_map(|n| n.fields.get(name).or(n.items.as_deref())),
        )
    }
}

/// The mapping's entry for one message, as TS 29.573 `IeInfo`s without
/// where in the message.
fn list(node: &'static Node, pointer: &str, seen: &mut Vec<(&'static str, String)>, out: &mut Vec<Value>) {
    if let Some(kind) = node.kind {
        let (location, end) = match kind {
            DataType::Binary => ("MULTIPART_BINARY", "/data"),
            _ => ("BODY", ""),
        };
        out.push(json!({ "ieLoc": location, "ieType": kind.name(), "ie": format!("{pointer}{end}") }));
        return;
    }
    let mut fields: Vec<_> = node.fields.iter().collect();
    fields.sort_by_key(|(name, _)| *name);
    for (name, node) in fields {
        list(node, &format!("{pointer}/{name}"), seen, out);
    }
    if let Some(items) = &node.items {
        list(items, &format!("{pointer}/*"), seen, out);
    }
    for name in &node.types {
        if let Some((_, ancestor)) = seen.iter().find(|(n, _)| n == name) {
            out.push(json!({
                "ieLoc": "BODY", "ieType": "RECURSIVE_NON_LEAF", "ie": pointer, "ancestorIe": ancestor,
            }));
        } else if let Some(node) = MAPPING.types.get(name) {
            seen.push((name, pointer.to_string()));
            list(node, pointer, seen, out);
            seen.pop();
        }
    }
}

/// `protectionPolicyInfo` for the services that `is_for` partners, and all
/// callbacks (TS 29.573 §6.1.5.2.6). An array's items and a map's members
/// are `*`: the specification does not say.
pub fn protection_policy(policy: Policy, is_for: impl Fn(&str) -> bool) -> Value {
    let entry = |signature: Value, method: &str, mut infos: Vec<Value>, request: &'static Node, response| {
        for (node, name) in [(request, "reqIe"), (response, "rspIe")] {
            let mut found = Vec::new();
            list(node, "", &mut Vec::new(), &mut found);
            for mut info in found {
                let ie = info["ie"].take();
                info.as_object_mut().expect("an object").remove("ie");
                info[name] = ie;
                infos.push(info);
            }
        }
        infos.push(json!({ "ieLoc": "HEADER", "ieType": "AUTHORIZATION_TOKEN", "reqIe": "Authorization" }));
        json!({ "apiSignature": signature, "apiMethod": method, "IeList": infos })
    };
    let mut entries: Vec<Value> = Vec::new();
    for o in &MAPPING.operations {
        if !o.path.split('/').nth(1).is_some_and(&is_for) {
            continue;
        }
        let mut infos = Vec::new();
        for (location, names) in [("URI_PATH", &o.in_path), ("URI_PARAM", &o.in_query)] {
            let mut names: Vec<_> = names.iter().collect();
            names.sort_by_key(|(name, _)| *name);
            for (name, kind) in names {
                let name = if location == "URI_PATH" {
                    format!("{{{name}}}")
                } else {
                    name.clone()
                };
                infos.push(json!({ "ieLoc": location, "ieType": kind.name(), "reqIe": name }));
            }
        }
        let signature = json!(format!("{{apiRoot}}{}", o.path));
        entries.push(entry(signature, &o.method, infos, &o.request, &o.response));
    }
    let mut callbacks: Vec<_> = MAPPING.callbacks.iter().collect();
    callbacks.sort_by_key(|(name, _)| *name);
    for (name, c) in callbacks {
        let signature = json!({ "callbackType": name });
        entries.push(entry(signature, "POST", Vec::new(), &c.request, &c.response));
    }
    json!({ "apiIeMappingList": entries, "dataTypeEncPolicy": policy.types() })
}

/// The start of the identifiers of a subscriber or a device (TS 29.571
/// `Supi`, `Suci`, `Gpsi`, `Pei`).
const IDENTITIES: [&str; 11] = [
    "imsi-", "nai-", "suci-", "msisdn-", "extid-", "imei-", "imeisv-", "mac-", "eui-", "gci-", "gli-",
];

/// Whether a text has the identity of a subscriber or a device in it, where
/// the mapping may not know of it: such as in the ID of a resource.
pub fn has_identity(text: &str) -> bool {
    let decoded = percent_encoding::percent_decode_str(text).decode_utf8_lossy();
    let text = decoded.to_ascii_lowercase();
    IDENTITIES.iter().any(|start| {
        text.match_indices(start).any(|(at, _)| {
            let starts = !text[..at].ends_with(|c: char| c.is_ascii_alphanumeric());
            let goes_on = text[at + start.len()..].starts_with(|c: char| c.is_ascii_alphanumeric());
            starts && goes_on
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DEFAULT_SERVICES;

    /// The type at `pointer` of a request's or response's body.
    fn kind(mut place: Place, pointer: &str) -> Option<DataType> {
        for name in pointer.split('/').skip(1) {
            place = place.child(name);
        }
        place.kind()
    }

    #[test]
    fn every_service_for_partners_is_mapped() {
        for service in DEFAULT_SERVICES {
            let mut paths = MAPPING.operations.iter().map(|o| &o.path);
            assert!(paths.any(|p| p[1..].split('/').next() == Some(service)), "{service}");
        }
        // And every type that is referred to.
        fn check(node: &Node) {
            for name in &node.types {
                assert!(MAPPING.types.contains_key(name), "{name}");
            }
            node.fields.values().chain(node.items.as_deref()).for_each(check);
        }
        MAPPING.types.values().for_each(check);
        for o in &MAPPING.operations {
            check(&o.request);
            check(&o.response);
        }
        for c in MAPPING.callbacks.values() {
            check(&c.request);
            check(&c.response);
        }
    }

    /// Those that corus's NFs send to other PLMNs.
    #[test]
    fn callbacks_are_mapped() {
        for name in [
            "Nudm_UECM_DeregistrationNotification",
            "Nudm_UECM_PCSCFRestorationNotification",
            "Nudm_SDM_Notification; apiversion=2",
            "Nsmf_PDUSession_Update",
            "Nsmf_PDUSession_StatusNotify",
            "Nsmf_PDUSession_smContextStatusNotification",
            "npcf_uepolicycontrol_updatenotify",
            "Namf_Communication_onN1N2MessageNotify",
        ] {
            assert!(Placement::of("POST", "/any/1", Some(name)).is_some(), "{name}");
        }
        assert!(Placement::of("POST", "/any/1", Some("Nudr_X")).is_none());
        assert!(Placement::of("POST", "/any/1", None).is_none());
    }

    #[test]
    fn operations_are_found_by_their_path() {
        let of = |method, path| Placement::of(method, path, None);
        let am = of("GET", "/nudm-sdm/v2/imsi-999700000000001/am-data").unwrap();
        assert_eq!(am.segment(3), Some(DataType::Ueid));
        assert_eq!((am.segment(2), am.segment(4), am.segment(9)), (None, None, None));
        // The literal one, not `{supi}/{…}`; and under a prefix.
        let shared = of("GET", "/a/b/nudm-sdm/v2/shared-data").unwrap();
        assert_eq!(shared.segment(5), None);
        let under = of("GET", "/a/b/nudm-sdm/v2/imsi-999700000000001/am-data").unwrap();
        assert_eq!(under.segment(5), Some(DataType::Ueid));
        for (method, path) in [
            ("PUT", "/nudm-sdm/v2/imsi-999700000000001/am-data"),
            ("GET", "/nudm-sdm/v2/imsi-999700000000001/am-data/"),
            ("GET", "/nudm-sdm/v2//am-data"),
            ("GET", "/nudr-dr/v2/subscription-data"),
            ("GET", ""),
        ] {
            assert!(of(method, path).is_none(), "{method} {path}");
        }
    }

    #[test]
    fn bodies_have_what_33501_5_9_3_3_lists() {
        let auth = Placement::of("POST", "/nausf-auth/v1/ue-authentications", None).unwrap();
        assert_eq!(kind(auth.request(), "/supiOrSuci"), Some(DataType::Ueid));
        assert_eq!(kind(auth.request(), "/servingNetworkName"), None);
        assert_eq!(
            kind(auth.response(), "/5gAuthData/rand"),
            Some(DataType::AuthenticationMaterial)
        );
        let confirm = Placement::of("PUT", "/nausf-auth/v1/ue-authentications/1/5g-aka-confirmation", None).unwrap();
        assert_eq!(kind(confirm.response(), "/kseaf"), Some(DataType::KeyMaterial));
        let token = Placement::of("POST", "/oauth2/token", None).unwrap();
        assert_eq!(
            kind(token.response(), "/access_token"),
            Some(DataType::AuthorizationToken)
        );
        let session = Placement::of("POST", "/nsmf-pdusession/v1/pdu-sessions", None).unwrap();
        assert_eq!(
            kind(session.request(), "/ueLocation/nrLocation/ncgi/nrCellId"),
            Some(DataType::Location)
        );
        assert_eq!(kind(session.request(), "/n1SmInfoFromUe"), None, "N16's are clear");
        let messages = "/namf-comm/v1/ue-contexts/imsi-999700000000001/n1-n2-messages";
        let messages = Placement::of("POST", messages, None).unwrap();
        assert_eq!(
            kind(messages.request(), "/n1MessageContainer/n1MessageContent"),
            Some(DataType::Binary)
        );
        let subscription = "/nudm-sdm/v2/imsi-999700000000001/sdm-subscriptions/1";
        let patch = Placement::of("PATCH", subscription, None).unwrap();
        assert_eq!(kind(patch.request(), "/monitoredResourceUris/0"), None);

        let discovery = Placement::of("GET", DISCOVERY, None).unwrap();
        assert_eq!(discovery.parameter("supi"), Some(DataType::Ueid));
        assert_eq!(discovery.parameter("target-nf-type"), None);
        assert_eq!(header("3gpp-sbi-discovery-supi"), Some(DataType::Ueid));
        assert_eq!(header("3gpp-sbi-discovery-target-nf-type"), None);
        assert_eq!(header("authorization"), Some(DataType::AuthorizationToken));
        assert_eq!(header("via"), None);
    }

    #[test]
    fn identities_in_texts() {
        for yes in [
            "imsi-999700000000001",
            "nudm;imsi-999700000000001",
            "https://udm/nudm-sdm/v2/%69msi-999700000000001/x",
            "suci-0-999-70-0-0-0-0000000001",
            "msisdn-491700000001",
        ] {
            assert!(has_identity(yes), "{yes}");
        }
        for no in ["imsi-", "simsi-1", "sm-contexts", "", "nai", "ue-contexts"] {
            assert!(!has_identity(no), "{no}");
        }
    }

    #[test]
    fn the_policy_that_partners_exchange() {
        let (all, less) = (Policy { identities: true }, Policy { identities: false });
        assert!(less.covers(DataType::Location) && !less.covers(DataType::Ueid));
        let mut theirs: Vec<String> = all.types().into_iter().rev().map(str::to_string).collect();
        assert!(all.is(&theirs) && !less.is(&theirs) && !all.is(&[]));
        theirs.push("RECURSIVE_NON_LEAF".into());
        assert!(all.is(&theirs));

        let policy = protection_policy(all, |s| s == "nausf-auth" || s == "nnrf-disc");
        let typed: corus_sbi_models::ProtectionPolicy = serde_json::from_value(policy.clone()).unwrap();
        assert!(!typed.api_ie_mapping_list.is_empty());
        let list = policy["apiIeMappingList"].as_array().unwrap();
        let of = |signature: &str| {
            let entry = list.iter().find(|e| e["apiSignature"] == signature);
            entry.map(|e| e["IeList"].as_array().unwrap().clone())
        };
        assert!(of("{apiRoot}/nudm-sdm/v2/{supi}/am-data").is_none());
        let auth = of("{apiRoot}/nausf-auth/v1/ue-authentications").unwrap();
        assert!(auth.contains(&json!({ "ieLoc": "BODY", "ieType": "UEID", "reqIe": "/supiOrSuci" })));
        // All of it, for all services, is a body that a partner takes.
        let whole = protection_policy(all, |s| DEFAULT_SERVICES.contains(&s)).to_string();
        assert!(whole.len() < 1_500_000, "{}", whole.len());
    }
}
