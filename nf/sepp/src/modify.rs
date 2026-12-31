//! What roaming intermediaries (RIs) change in PRINS's messages (TS 33.501
//! §13.2.3.4, §13.2.4.5 to §13.2.4.7; ADR 0026): each appends a JSON Patch
//! of what is in the clear, the `DataToIntegrityProtectBlock`, signed. The
//! receiving SEPP checks that each comes from the RI it may come from, and
//! that it changed no more than it may.
//!
//! What a patch changed is seen by comparing the message before and after
//! it, whatever its operations are.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use corus_sbi::interconnect::is_under;
use corus_sbi::token::PublicKey;
use corus_sbi_models::{FlatJwsJson, IpxProviderSecInfo, ProtectionPolicy};
use json_patch::PatchOperation;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::placement::{self, matches};
use crate::prins::{Kind, SIGNATURE};
use crate::reformat::{Block, DEEPEST, INDEX, Line, Message, RequestLine};

/// The most operations one RI's patch may have.
const MOST: usize = 1024;

/// What an RI may change in one kind of message: in the request, the
/// response, or both. What is not named here it may not.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Modifiable {
    /// The service operation, by its method and path as the API's
    /// specification has it: `GET /nudm-sdm/v2/{supi}/am-data`.
    pub operation: Option<String>,
    /// Or the callback, by its name in `3gpp-Sbi-Callback`.
    pub callback: Option<String>,
    pub request: Parts,
    pub response: Parts,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Parts {
    /// Variables in the path, by name.
    pub path: Vec<String>,
    /// Query parameters.
    pub query: Vec<String>,
    pub headers: Vec<String>,
    /// JSON pointers into the body, with all beneath them. `*` is any one
    /// name, or item of an array.
    pub body: Vec<String>,
    /// The same, for the parts of a multipart body: `…/data`.
    pub binary: Vec<String>,
}

/// Where in a message something is (TS 29.573 `IeLocation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Location {
    Path,
    Query,
    Header,
    Body,
    Binary,
}

impl Location {
    const ALL: [(Location, &str); 5] = [
        (Location::Path, "URI_PATH"),
        (Location::Query, "URI_PARAM"),
        (Location::Header, "HEADER"),
        (Location::Body, "BODY"),
        (Location::Binary, "MULTIPART_BINARY"),
    ];

    fn name(self) -> &'static str {
        Location::ALL.iter().find(|(l, _)| *l == self).expect("each is there").1
    }

    fn of(name: &str) -> Option<Location> {
        Location::ALL.iter().find(|(_, n)| *n == name).map(|(l, _)| *l)
    }
}

/// Something that may be changed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Rule {
    in_response: bool,
    location: Location,
    /// A path's variable in braces, a header in lower case.
    name: String,
}

impl Rule {
    fn new(in_response: bool, location: Location, name: &str) -> Rule {
        let name = match location {
            Location::Path => format!("{{{}}}", name.trim_start_matches('{').trim_end_matches('}')),
            Location::Header => name.to_ascii_lowercase(),
            _ => name.to_string(),
        };
        Rule {
            in_response,
            location,
            name,
        }
    }

    fn covers(&self, location: Location, name: &str) -> bool {
        if self.location != location {
            return false;
        }
        if !matches!(location, Location::Body | Location::Binary) {
            return self.name == name;
        }
        let mut given = name.split('/');
        self.name
            .split('/')
            .all(|rule| given.next().is_some_and(|name| rule == "*" || rule == name))
    }
}

/// The messages that rules are for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Of {
    /// Its method and path.
    Operation(String, String),
    /// In lower case.
    Callback(String),
}

/// Which RIs of those on a side a rule is for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum By {
    All,
    Some(Vec<String>),
}

/// A modification policy.
#[derive(Debug, Clone, Default)]
pub struct Rules(Vec<(Of, Rule, By)>);

impl Rules {
    /// The operator's own, of one RI.
    pub fn configured(all: &[Modifiable]) -> Result<Rules, String> {
        let mut rules = Vec::new();
        for m in all {
            let of = match (&m.operation, &m.callback) {
                (Some(operation), None) => {
                    let (method, path) = operation.split_once(' ').unwrap_or_default();
                    if !placement::is_operation(method, path) {
                        return Err(format!("{operation:?} is no operation that is known"));
                    }
                    Of::Operation(method.into(), path.into())
                }
                (None, Some(callback)) => {
                    if !placement::is_callback(callback) {
                        return Err(format!("{callback:?} is no callback that is known"));
                    }
                    Of::Callback(callback.to_ascii_lowercase())
                }
                _ => return Err("either an operation or a callback is needed".into()),
            };
            if !m.response.path.is_empty() || !m.response.query.is_empty() {
                return Err("a response has no path or query".into());
            }
            for (in_response, parts) in [(false, &m.request), (true, &m.response)] {
                for (location, names) in [
                    (Location::Path, &parts.path),
                    (Location::Query, &parts.query),
                    (Location::Header, &parts.headers),
                    (Location::Body, &parts.body),
                    (Location::Binary, &parts.binary),
                ] {
                    for name in names {
                        let rule = Rule::new(in_response, location, name);
                        let known = match (location, &of) {
                            (Location::Path, Of::Operation(_, path)) => path.split('/').any(|s| s == rule.name),
                            (Location::Path, _) => false,
                            (Location::Body | Location::Binary, _) => name.is_empty() || name.starts_with('/'),
                            _ => !name.is_empty(),
                        };
                        if !known {
                            return Err(format!("{name:?} is not in {of:?}"));
                        }
                        rules.push((of.clone(), rule, By::All));
                    }
                }
            }
        }
        Ok(Rules(rules))
    }

    /// Those a partner's SEPP told (TS 29.573 §6.1.5.2.6 to §6.1.5.2.9), of
    /// the RIs on its side.
    pub fn told(policy: &ProtectionPolicy) -> Rules {
        let mut rules = Vec::new();
        for mapping in &policy.api_ie_mapping_list {
            let signature = serde_json::to_value(&mapping.api_signature).unwrap_or_default();
            let of = match (signature.as_str(), signature["callbackType"].as_str()) {
                (Some(uri), _) => {
                    let path = uri.strip_prefix("{apiRoot}").unwrap_or(uri);
                    if !path.starts_with('/') {
                        continue;
                    }
                    Of::Operation(mapping.api_method.to_string(), path.into())
                }
                (None, Some(name)) => Of::Callback(name.to_ascii_lowercase()),
                _ => continue,
            };
            for info in &mapping.ie_list {
                let some = info.is_modifiable_by_ipx.iter().filter(|(_, may)| **may);
                let some: Vec<String> = some.map(|(ri, _)| ri.clone()).collect();
                let by = if info.is_modifiable == Some(true) {
                    By::All
                } else if !some.is_empty() {
                    By::Some(some)
                } else {
                    continue;
                };
                let Some(location) = Location::of(&info.ie_loc.to_string()) else {
                    continue;
                };
                for (in_response, name) in [(false, &info.req_ie), (true, &info.rsp_ie)] {
                    if let Some(name) = name {
                        rules.push((of.clone(), Rule::new(in_response, location, name), by.clone()));
                    }
                }
            }
        }
        Rules(rules)
    }

    /// Whether both allow the same to be changed.
    pub fn same(&self, other: &Rules) -> bool {
        // How a variable is called says nothing.
        let set = |rules: &Rules| -> BTreeSet<(Of, Rule)> {
            let rules = rules.0.iter().map(|(of, rule, _)| {
                let of = match of {
                    Of::Operation(method, path) => {
                        let path = path.split('/').map(|s| if s.starts_with('{') { "{}" } else { s });
                        Of::Operation(method.clone(), path.collect::<Vec<_>>().join("/"))
                    }
                    callback => callback.clone(),
                };
                (of, rule.clone())
            });
            rules.collect()
        };
        set(self) == set(other)
    }

    /// Put these, of the RI operator `ri`, into the policy that a partner is
    /// told.
    pub fn tell(&self, ri: &str, policy: &mut Value) {
        for (of, rule, _) in &self.0 {
            let mappings = policy["apiIeMappingList"].as_array_mut();
            let mapping = mappings.into_iter().flatten().find(|m| match of {
                Of::Operation(method, path) => {
                    m["apiMethod"] == *method
                        && m["apiSignature"].as_str().and_then(|s| s.strip_prefix("{apiRoot}")) == Some(path)
                }
                Of::Callback(name) => m["apiSignature"]["callbackType"]
                    .as_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case(name)),
            });
            // A service that partners may not use has none.
            let Some(infos) = mapping.and_then(|m| m["IeList"].as_array_mut()) else {
                continue;
            };
            let side = if rule.in_response { "rspIe" } else { "reqIe" };
            let is_it = |info: &Value| {
                let name = info[side]
                    .as_str()
                    .map(|n| Rule::new(rule.in_response, rule.location, n).name);
                info["ieLoc"] == rule.location.name() && name.as_deref() == Some(&*rule.name)
            };
            let may = json!({ ri: true });
            match infos.iter_mut().find(|i| is_it(i)) {
                Some(info) => info["isModifiableByIpx"] = may,
                None => infos.push(json!({
                    "ieLoc": rule.location.name(), "ieType": "NONSENSITIVE", side: rule.name,
                    "isModifiableByIpx": may,
                })),
            }
        }
    }

    /// The rules of the operation that `path` is one of, or the callback,
    /// for the RI `node` of the operator `domain`; and where in the path
    /// the operation's begins.
    fn of(&self, asked: &Asked, domain: &str, node: &str) -> (Vec<&Rule>, usize, Vec<String>) {
        let is_for = |by: &By| match by {
            By::All => true,
            By::Some(ris) => ris
                .iter()
                .any(|r| r.eq_ignore_ascii_case(domain) || r.eq_ignore_ascii_case(node)),
        };
        let of = |wanted: &Of| {
            let rules = self.0.iter().filter(|(of, _, by)| of == wanted && is_for(by));
            rules.map(|(_, rule, _)| rule).collect::<Vec<_>>()
        };
        let segments: Vec<&str> = asked.path.split('/').collect();
        for at in 0..segments.len() {
            let known = self.0.iter().filter_map(|(o, _, _)| match o {
                Of::Operation(method, path) if *method == asked.method => {
                    Some((matches(path, &segments[at..])?, path, o))
                }
                _ => None,
            });
            if let Some((_, path, operation)) = known.max_by_key(|(literal, _, _)| *literal) {
                let template = path.split('/').skip(1).map(str::to_string).collect();
                return (of(operation), at, template);
            }
        }
        let callback = asked.callback.as_ref().map(|c| Of::Callback(c.clone()));
        (callback.map(|c| of(&c)).unwrap_or_default(), 0, Vec::new())
    }
}

/// What a message is, or is the response to: rules are for it.
#[derive(Debug, Clone)]
pub struct Asked {
    method: String,
    path: String,
    callback: Option<String>,
}

fn callback(value: &str) -> String {
    value.split(';').next().unwrap_or_default().trim().to_ascii_lowercase()
}

fn without_query(path: &str) -> String {
    path.split('?').next().unwrap_or_default().to_string()
}

impl Asked {
    pub fn of(request: &Message) -> Option<Asked> {
        let Line::Request { method, path, .. } = &request.line else {
            return None;
        };
        let name = request.headers.get(corus_sbi::client::CALLBACK);
        Some(Asked {
            method: method.to_string(),
            path: without_query(path),
            callback: name.and_then(|v| v.to_str().ok()).map(callback),
        })
    }

    /// Of a request with some of it encrypted.
    pub fn of_block(request: &Block) -> Option<Asked> {
        let line = request.request_line.as_ref()?;
        let mut headers = request.headers.iter();
        let name = headers.find(|h| h.header.eq_ignore_ascii_case(corus_sbi::client::CALLBACK));
        Some(Asked {
            method: line.method.clone(),
            path: without_query(&line.path),
            callback: name.and_then(|h| h.value.as_str()).map(callback),
        })
    }
}

/// The keys an RI's node signs with.
pub type Keys = Vec<(String, Vec<PublicKey>)>;

/// The keys in a list of RI security information (TS 29.573 §6.1.5.2.15).
/// Those that cannot be used are left out.
pub fn keys(list: &[IpxProviderSecInfo]) -> Keys {
    let of = |info: &IpxProviderSecInfo| {
        let texts = info.certificate_list.iter().chain(&info.raw_public_key_list);
        let keys = texts.filter_map(|text| match PublicKey::from_pem(text) {
            Ok(key) => Some(key),
            Err(why) => {
                tracing::warn!(ri = %*info.ipx_provider_id, why, "a roaming intermediary's key cannot be used");
                None
            }
        });
        (info.ipx_provider_id.to_string(), keys.collect())
    };
    list.iter().map(of).collect()
}

/// An RI that may have changed a message.
#[derive(Debug, Clone, Copy)]
pub struct Right<'a> {
    /// Its operator's domain.
    pub domain: &'a str,
    /// Whether it signs even that it changed nothing, so that no one can
    /// take away what it says (TS 33.501 §13.2.4.5.2, NOTE 2).
    pub always: bool,
    pub keys: &'a Keys,
    pub rules: &'a Rules,
}

/// Why modifications are not taken: `N32fErrorType`, and whose they are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejected {
    pub kind: &'static str,
    pub ri: String,
    pub why: String,
}

pub const NOT_AUTHENTIC: &str = "INTEGRITY_CHECK_ON_MODIFICATIONS_FAILED";
pub const NOT_APPLIED: &str = "MODIFICATIONS_INSTRUCTIONS_FAILED";

fn rejected(kind: &'static str, ri: &str, why: impl Into<String>) -> Rejected {
    Rejected {
        kind,
        ri: ri.into(),
        why: why.into(),
    }
}

/// `Modifications` (TS 29.573 §6.2.5.2.10).
#[derive(Debug, Deserialize)]
struct Modifications {
    /// Null or nothing if it changed nothing.
    #[serde(default)]
    operations: Option<Vec<PatchOperation>>,
    identity: String,
    #[serde(default)]
    tag: Option<String>,
}

fn now() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default()
}

/// Who says that an entry is its own; nothing is checked.
fn read(entry: &FlatJwsJson) -> Result<Modifications, Rejected> {
    let bad = |why: String| rejected(NOT_AUTHENTIC, "", why);
    let payload = URL_SAFE_NO_PAD
        .decode(&entry.payload)
        .map_err(|_| bad("an entry is not in BASE64URL".into()))?;
    serde_json::from_slice(&payload).map_err(|e| bad(format!("an entry is malformed: {e}")))
}

/// Check the signature (RFC 7515 §5.2) of an entry of the node `identity`.
fn verify(entry: &FlatJwsJson, identity: &str, keys: &Keys) -> Result<(), Rejected> {
    let bad = |why: &str| rejected(NOT_AUTHENTIC, identity, why);
    let protected = entry.protected.as_deref().unwrap_or_default();
    let header: Value = URL_SAFE_NO_PAD
        .decode(protected)
        .ok()
        .and_then(|h| serde_json::from_slice(&h).ok())
        .ok_or_else(|| bad("its signature's header is malformed"))?;
    if header["alg"] != SIGNATURE || header.get("crit").is_some() {
        return Err(bad("it is not signed with ES256"));
    }
    let signature = URL_SAFE_NO_PAD
        .decode(&entry.signature)
        .map_err(|_| bad("its signature is malformed"))?;
    let signed = format!("{protected}.{}", entry.payload);
    let own = keys.iter().filter(|(node, _)| node.eq_ignore_ascii_case(identity));
    let mut own = own.flat_map(|(_, keys)| keys).filter(|k| k.is_valid(now())).peekable();
    if own.peek().is_none() {
        return Err(bad("no valid key of its is known"));
    }
    if !own.any(|key| key.verify(signed.as_bytes(), &signature).is_ok()) {
        return Err(bad("its signature does not verify"));
    }
    Ok(())
}

fn depth(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
        Value::Object(members) => 1 + members.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

/// Apply a patch (RFC 6902). It cannot make the message larger than
/// `largest` or deeper than JSON that is read.
fn patch(doc: &mut Value, operations: Vec<PatchOperation>, largest: usize) -> Result<(), String> {
    if operations.len() > MOST {
        return Err(format!("it has {} operations", operations.len()));
    }
    let mut copied = 0;
    for operation in operations {
        let (at, below) = match &operation {
            PatchOperation::Add(o) => (o.path.to_string(), depth(&o.value)),
            PatchOperation::Replace(o) => (o.path.to_string(), depth(&o.value)),
            PatchOperation::Move(o) => (o.path.to_string(), doc.pointer(&o.from.to_string()).map_or(0, depth)),
            PatchOperation::Copy(o) => {
                let from = doc.pointer(&o.from.to_string()).unwrap_or(&Value::Null);
                copied += from.to_string().len();
                (o.path.to_string(), depth(from))
            }
            PatchOperation::Remove(o) => (o.path.to_string(), 0),
            PatchOperation::Test(o) => (o.path.to_string(), 0),
        };
        if copied > largest || at.matches('/').count() + below >= DEEPEST {
            return Err("it makes the message too large".into());
        }
        json_patch::patch(doc, &[operation]).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// The parts of a message by their places. Those that a rule cannot name
/// are in none, and are the same before and after.
type Places = BTreeMap<(Location, String, usize), Value>;

fn places(block: &Block, at: usize, template: &[String]) -> Result<Places, String> {
    let mut all = Places::new();
    let mut add = |location, name: &str, value: Value| {
        let n = (0..).find(|n| !all.contains_key(&(location, name.to_string(), *n)));
        all.insert((location, name.to_string(), n.expect("a number")), value);
    };
    if let Some(line) = &block.request_line {
        for (n, segment) in line.path.split('/').enumerate() {
            let variable = n.checked_sub(at).and_then(|n| template.get(n));
            match variable.filter(|v| v.starts_with('{')) {
                Some(name) => add(Location::Path, name, segment.into()),
                // No rule has such a name.
                None => add(Location::Path, &format!("segment {n}"), segment.into()),
            }
        }
        for parameter in line.query_fragment.iter().flat_map(|q| q.split('&')) {
            let name = parameter.split('=').next().unwrap_or_default();
            let name = percent_encoding::percent_decode_str(name).decode_utf8_lossy();
            add(Location::Query, &name, parameter.into());
        }
    }
    for h in &block.headers {
        add(Location::Header, &h.header.to_ascii_lowercase(), h.value.clone());
    }
    for p in &block.payload {
        let location = Location::of(&p.ie_value_location).ok_or("a part of the body is nowhere")?;
        add(location, &p.ie_path, p.value.clone());
    }
    Ok(all)
}

/// Whether a value is, or has, the index of an encrypted one.
fn has_index(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
        value => value.to_string().contains(INDEX),
    }
}

/// Whether the change from `before` to `after` is one that `rules` allow.
/// An encrypted value's index may go, not come or change (TS 33.501
/// §13.2.3.4).
fn check(before: &Block, after: &Block, rules: &[&Rule], at: usize, template: &[String]) -> Result<(), String> {
    let fixed = |line: &Option<RequestLine>| {
        line.as_ref().map(|l| {
            [&l.method, &l.scheme, &l.authority, &l.protocol_version]
                .map(String::clone)
                .into_iter()
                .chain(l.path_query_protect_ind.clone())
                .collect::<Vec<_>>()
        })
    };
    if before.meta_data != after.meta_data
        || before.status_line != after.status_line
        || fixed(&before.request_line) != fixed(&after.request_line)
    {
        return Err("it changes the metadata, or the request or status line".into());
    }
    let (before, after) = (places(before, at, template)?, places(after, at, template)?);
    for place in before.keys().chain(after.keys()) {
        let (old, new) = (before.get(place), after.get(place));
        if old == new {
            continue;
        }
        let (location, name, _) = place;
        let what = || format!("{} {name}", location.name());
        if new.is_some_and(has_index) || (new.is_some() && old.is_some_and(has_index)) {
            return Err(format!(
                "it puts an encrypted value, or another in its place, at {}",
                what()
            ));
        }
        if !rules.iter().any(|r| r.covers(*location, name)) {
            return Err(format!("it may not change {}", what()));
        }
    }
    Ok(())
}

/// The message after what the RIs of `rights`, in this order, changed in
/// it. `clear` is what the sending SEPP put in the clear, and `tag` its
/// message's authentication tag.
pub fn modified(
    clear: Value,
    tag: &[u8],
    entries: &[FlatJwsJson],
    rights: &[Right],
    asked: &Asked,
    kind: Kind,
    largest: usize,
) -> Result<Block, Rejected> {
    let block = |doc: &Value| serde_json::from_value::<Block>(doc.clone()).map_err(|e| e.to_string());
    let mut doc = clear;
    let mut before = block(&doc).map_err(|why| rejected(NOT_APPLIED, "", why))?;
    let mut rights = rights.iter();
    for entry in entries {
        let Modifications {
            operations,
            identity,
            tag: signed,
        } = read(entry)?;
        let right = loop {
            let missing = |domain: &str| rejected(NOT_AUTHENTIC, domain, "what it signed is missing");
            match rights.next() {
                Some(right) if is_under(&identity, right.domain) => break right,
                Some(right) if right.always => return Err(missing(right.domain)),
                Some(_) => {}
                None => return Err(rejected(NOT_AUTHENTIC, &identity, "it may not change this message")),
            }
        };
        verify(entry, &identity, right.keys)?;
        let signed = signed.and_then(|t| URL_SAFE_NO_PAD.decode(t).ok());
        if signed.as_deref() != Some(tag) {
            return Err(rejected(NOT_AUTHENTIC, &identity, "it signed another message's tag"));
        }
        let Some(operations) = operations else { continue };
        let refused = |why: String| rejected(NOT_APPLIED, &identity, why);
        patch(&mut doc, operations, largest).map_err(refused)?;
        let after = block(&doc).map_err(refused)?;
        let (rules, at, template) = right.rules.of(asked, right.domain, &identity);
        let is_its = |r: &&Rule| r.in_response == (kind == Kind::Response);
        let rules: Vec<&Rule> = rules.into_iter().filter(is_its).collect();
        check(&before, &after, &rules, at, &template).map_err(refused)?;
        before = after;
    }
    match rights.find(|r| r.always) {
        Some(right) => Err(rejected(NOT_AUTHENTIC, right.domain, "what it signed is missing")),
        None => Ok(before),
    }
}

/// The message that the RI next to this SEPP made (TS 29.573 §5.5.3.3.2,
/// §5.5.3.4.2): its patch adds all but the metadata.
pub fn originated(
    clear: Value,
    entries: &[FlatJwsJson],
    domain: &str,
    keys: &Keys,
    largest: usize,
) -> Result<Block, Rejected> {
    let [entry] = entries else {
        return Err(rejected(
            NOT_AUTHENTIC,
            domain,
            "it is not signed by one roaming intermediary",
        ));
    };
    let Modifications {
        operations, identity, ..
    } = read(entry)?;
    if !is_under(&identity, domain) {
        return Err(rejected(
            NOT_AUTHENTIC,
            &identity,
            "it is not the one next to this SEPP",
        ));
    }
    verify(entry, &identity, keys)?;
    let refused = |why: String| rejected(NOT_APPLIED, &identity, why);
    let before = clear["metaData"].clone();
    let mut doc = clear;
    patch(&mut doc, operations.unwrap_or_default(), largest).map_err(refused)?;
    if doc["metaData"] != before {
        return Err(refused("it changes the metadata".into()));
    }
    if has_index(&doc) {
        return Err(refused("it has an encrypted value".into()));
    }
    serde_json::from_value(doc).map_err(|e| refused(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::placement::{Policy, protection_policy};

    const AM_DATA: &str = "/nudm-sdm/v2/{supi}/am-data";

    fn modifiable(request: Parts, response: Parts) -> Modifiable {
        Modifiable {
            operation: Some(format!("GET {AM_DATA}")),
            request,
            response,
            ..Default::default()
        }
    }

    fn body(pointers: &[&str]) -> Parts {
        Parts {
            body: pointers.iter().map(|p| p.to_string()).collect(),
            ..Default::default()
        }
    }

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    fn block(extra: Value) -> Value {
        let mut block = json!({
            "metaData": { "n32fContextId": "0600AD1855BD6007", "messageId": "1", "authorizedIpxId": "ipx.example" },
            "headers": [
                { "header": "Accept", "value": "a" },
                { "header": "x-id", "value": { "encBlockIndex": 1 } },
            ],
        });
        let extra = extra.as_object().unwrap().clone();
        block.as_object_mut().unwrap().extend(extra);
        block
    }

    fn request(path: &str, query: &str) -> Value {
        block(json!({ "requestLine": {
            "method": "GET", "scheme": "https", "authority": "udm.x.example", "path": path,
            "protocolVersion": "2", "queryFragment": query, "pathQueryProtectInd": ["URI_PATH"],
        } }))
    }

    fn response() -> Value {
        let at = |path: &str, value: Value| json!({ "iePath": path, "ieValueLocation": "BODY", "value": value });
        block(json!({ "statusLine": "HTTP/2 200", "payload": [
            at("/gpsis/0", json!({ "encBlockIndex": 0 })),
            at("/nssai/defaultSingleNssais/0/sst", json!(1)),
            at("/nssai/defaultSingleNssais/1/sst", json!(2)),
            at("/rfspIndex", json!(3)),
        ] }))
    }

    /// Whether `rules` allow what `operations` do.
    fn apply(rules: &Rules, clear: &Value, operations: Value, kind: Kind) -> Result<Block, String> {
        let asked = Asked {
            method: "GET".into(),
            path: "/prefix/nudm-sdm/v2/{\"encBlockIndex\":0}/am-data".into(),
            callback: None,
        };
        let mut doc = clear.clone();
        patch(&mut doc, serde_json::from_value(operations).unwrap(), 1000)?;
        let read = |v: &Value| serde_json::from_value::<Block>(v.clone()).map_err(|e| e.to_string());
        let (rules, at, template) = rules.of(&asked, "ipx.example", "ri1.ipx.example");
        let rules: Vec<_> = rules
            .into_iter()
            .filter(|r| r.in_response == (kind == Kind::Response))
            .collect();
        let after = read(&doc)?;
        check(&read(clear)?, &after, &rules, at, &template).map(|()| after)
    }

    #[test]
    fn what_a_response_may_have_changed() {
        let of = |pointers: &[&str]| Rules::configured(&[modifiable(Parts::default(), body(pointers))]).unwrap();
        let sst = json!([{ "op": "replace", "path": "/payload/2/value", "value": 9 }]);
        let ok =
            |rules: &Rules, operations: &Value| apply(rules, &response(), operations.clone(), Kind::Response).is_ok();
        for pointers in [
            "/nssai/defaultSingleNssais/1/sst",
            "/nssai/defaultSingleNssais/*/sst",
            "/nssai/*/*",
            "/nssai",
            "",
        ] {
            assert!(ok(&of(&[pointers]), &sst), "{pointers}");
        }
        for pointers in [
            "/nssai/defaultSingleNssais/0",
            "/nssa",
            "/nssai/*/*/sst/x",
            "/rfspIndex",
        ] {
            assert!(!ok(&of(&[pointers]), &sst), "{pointers}");
        }
        // Not in the request because in the response.
        let requests = Rules::configured(&[modifiable(body(&[""]), Parts::default())]).unwrap();
        assert!(!ok(&requests, &sst));

        // With all of the body: an encrypted value may only go.
        let all = of(&[""]);
        for (operations, allowed) in [
            (json!([{ "op": "remove", "path": "/payload/0" }]), true),
            (
                json!([{ "op": "replace", "path": "/payload/0/value", "value": "msisdn-1" }]),
                false,
            ),
            (
                json!([{ "op": "replace", "path": "/payload/0/iePath", "value": "/other" }]),
                false,
            ),
            (
                json!([{ "op": "replace", "path": "/payload/0/value/encBlockIndex", "value": 1 }]),
                false,
            ),
            (
                json!([{ "op": "copy", "from": "/payload/0/value", "path": "/payload/3/value" }]),
                false,
            ),
            (
                json!([{ "op": "replace", "path": "/payload/3/value", "value": [{ "encBlockIndex": 0 }] }]),
                false,
            ),
            (
                json!([{ "op": "replace", "path": "/payload/3/ieValueLocation", "value": "NOWHERE" }]),
                false,
            ),
            // In another order it is the same message.
            (
                json!([{ "op": "move", "from": "/payload/0", "path": "/payload/3" }]),
                true,
            ),
            // What comes to nothing changes nothing.
            (
                json!([
                    { "op": "copy", "from": "/payload/0", "path": "/payload/-" },
                    { "op": "remove", "path": "/payload/4" },
                ]),
                true,
            ),
            (
                json!([{ "op": "replace", "path": "/statusLine", "value": "HTTP/2 404" }]),
                false,
            ),
            (
                json!([{ "op": "replace", "path": "/headers/0/value", "value": "b" }]),
                false,
            ),
            (json!([{ "op": "remove", "path": "/headers/1" }]), false),
        ] {
            assert_eq!(ok(&all, &operations), allowed, "{operations}");
        }
    }

    #[test]
    fn what_a_request_may_have_changed() {
        let clear = request(
            "/prefix/nudm-sdm/v2/{\"encBlockIndex\":0}/am-data",
            "plmn-id=1&supported-features=2",
        );
        let rules = |parts| Rules::configured(&[modifiable(parts, Parts::default())]).unwrap();
        let ok = |parts: &Parts, operation: Value| {
            apply(&rules(parts.clone()), &clear, json!([operation]), Kind::Request).is_ok()
        };
        let all = Parts {
            path: names(&["supi"]),
            query: names(&["plmn-id"]),
            headers: names(&["ACCEPT"]),
            ..Default::default()
        };
        let line = |name: &str, value: &str| json!({ "op": "replace", "path": format!("/requestLine/{name}"), "value": value });
        let query = line("queryFragment", "supported-features=2&plmn-id=9");
        assert!(ok(&all, query.clone()) && !ok(&Parts::default(), query));
        assert!(!ok(&all, line("queryFragment", "plmn-id=1&supported-features=3")));
        assert!(!ok(&all, line("queryFragment", "plmn-id=1&supported-features=2&x=1")));
        assert!(!ok(&all, line("method", "PUT")) && !ok(&all, line("authority", "x")));
        // The variable's value is encrypted here.
        assert!(!ok(&all, line("path", "/prefix/nudm-sdm/v2/x/am-data")));
        assert!(!ok(
            &all,
            line("path", "/prefix/nudm-sdm/v2/{\"encBlockIndex\":0}/sm-data")
        ));
        assert!(!ok(
            &all,
            line("path", "/prefix/nudm-sdm/v2/{\"encBlockIndex\":0}/am-data/x")
        ));
        assert!(ok(
            &all,
            json!({ "op": "replace", "path": "/headers/0/value", "value": "b" })
        ));
        assert!(!ok(
            &all,
            json!({ "op": "replace", "path": "/headers/0/header", "value": "b" })
        ));

        let clear = request("/prefix/nudm-sdm/v2/me/am-data", "");
        let path = json!([line("path", "/prefix/nudm-sdm/v2/you/am-data")]);
        assert!(apply(&rules(all), &clear, path.clone(), Kind::Request).is_ok());
        assert!(apply(&Rules::default(), &clear, path, Kind::Request).is_err());
    }

    #[test]
    fn a_patch_is_no_bomb() {
        let try_with = |operations: Vec<Value>| {
            let operations: Vec<PatchOperation> = serde_json::from_value(operations.into()).unwrap();
            patch(&mut json!({ "a": [1], "b": "x".repeat(200) }), operations, 1000)
        };
        let copy = |from: &str, path: &str| json!({ "op": "copy", "from": from, "path": path });
        assert_eq!(try_with(vec![copy("/b", "/c"); 4]), Ok(()));
        assert!(try_with(vec![copy("/b", "/c"); 6]).is_err());
        assert!(try_with(vec![copy("/a", "/a/0"); 200]).is_err(), "too deep");
        let nested = (0..100).fold(json!(1), |inner, _| json!([inner]));
        let path = "/a/0".to_string() + &"/0".repeat(99);
        let add = |path: &str| json!({ "op": "add", "path": path, "value": nested });
        assert!(try_with(vec![add("/a/0"), add(&path)]).is_err());
        assert!(try_with(vec![json!({ "op": "test", "path": "/a/0", "value": 1 }); MOST + 1]).is_err());
        assert!(try_with(vec![json!({ "op": "test", "path": "/a/0", "value": 2 })]).is_err());
    }

    #[test]
    fn a_partner_is_told_the_same_policy() {
        let request = Parts {
            path: names(&["supi"]),
            query: names(&["plmn-id"]),
            headers: names(&["X-Some"]),
            ..Default::default()
        };
        let callback = Modifiable {
            callback: Some("Nudm_SDM_Notification".into()),
            request: body(&["/notifyItems"]),
            ..Default::default()
        };
        let all = [modifiable(request, body(&["/gpsis/*", "/rfspIndex"])), callback];
        let ours = Rules::configured(&all).unwrap();
        let mut policy = protection_policy(Policy { identities: true }, |_| true);
        let told = |policy: &Value| Rules::told(&serde_json::from_value(policy.clone()).unwrap());
        assert!(told(&policy).0.is_empty() && !told(&policy).same(&ours));
        ours.tell("ipx.example", &mut policy);
        let theirs = told(&policy);
        assert!(theirs.same(&ours) && ours.same(&theirs));
        assert!(!theirs.same(&Rules::configured(&all[..1]).unwrap()));

        // It is for that RI only.
        let rfsp = json!([{ "op": "remove", "path": "/payload/3" }]);
        assert!(apply(&theirs, &response(), rfsp.clone(), Kind::Response).is_ok());
        let mut policy = protection_policy(Policy { identities: true }, |_| true);
        ours.tell("other.example", &mut policy);
        assert!(apply(&told(&policy), &response(), rfsp, Kind::Response).is_err());
    }

    #[test]
    fn a_policy_names_what_there_is() {
        let of = |operation: &str, request: Parts, response: Parts| {
            Rules::configured(&[Modifiable {
                operation: Some(operation.into()),
                ..modifiable(request, response)
            }])
        };
        let get = format!("GET {AM_DATA}");
        let none = Parts::default;
        assert!(of(&get, body(&["/a"]), none()).is_ok());
        assert!(of("GET /nudm-sdm/v2/{supi}/other", none(), none()).is_err());
        assert!(of("nonsense", none(), none()).is_err());
        assert!(of(&get, body(&["a"]), none()).is_err());
        let path = |name: &str| Parts {
            path: names(&[name]),
            ..none()
        };
        assert!(of(&get, path("supi"), none()).is_ok() && of(&get, path("other"), none()).is_err());
        assert!(of(&get, none(), path("supi")).is_err());
        assert!(Rules::configured(&[Modifiable::default()]).is_err());
    }
}
