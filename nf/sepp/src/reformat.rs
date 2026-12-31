//! Messages reformatted for PRINS (TS 29.573 §6.2.5.2, Annex B; TS 33.501
//! §13.2.4.2, §13.2.4.3): a request or response as one JSON object, the
//! `DataToIntegrityProtectBlock`, with every leaf of its body by its JSON
//! pointer. Those that roaming intermediaries may not see are in the
//! `DataToIntegrityProtectAndCipherBlock` instead, and their index in it,
//! `{"encBlockIndex": n}`, in their place.
//!
//! What is encrypted is what the mapping says ([`crate::placement`]), and
//! besides, where the mapping cannot know, what looks like a subscriber's
//! identity or is a value encrypted elsewhere in the message: "A SEPP shall
//! not include IEs in the clear that are encrypted elsewhere in the JSON
//! object" (TS 33.501 §5.9.3.3).
//!
//! The specification leaves some things open. Here:
//!
//! - Indices are from 0 (Annex B's examples are from 1, its text says "array
//!   index").
//! - An empty object or array is a leaf.
//! - Members named `0`, `1` and so on are an array's items, unless there is
//!   an empty object at their pointer before them.
//! - A form's fields (the access token request's) are as those of JSON.

use std::collections::{BTreeMap, HashSet};

use axum::body::Bytes;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use corus_sbi::multipart::{self, Part as Binary};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::forward::HOP_BY_HOP;
use crate::placement::{self, DataType, Place, Placement, Policy, has_identity};
use crate::rename::is_json;

pub(crate) const INDEX: &str = "encBlockIndex";
const FORM: &str = "application/x-www-form-urlencoded";

/// How deep a body may be: that is how deep serde_json reads.
pub(crate) const DEEPEST: usize = 128;

/// The shortest text that is looked for elsewhere in the message, when it
/// is encrypted: shorter ones, such as a country code, tell nothing.
const TELLING: usize = 4;

/// `DataToIntegrityProtectBlock`. The generated type has only objects as
/// values in `payload`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Block {
    pub meta_data: MetaData,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_line: Option<RequestLine>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_line: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<Header>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub payload: Vec<Payload>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MetaData {
    /// The receiving SEPP's.
    pub n32f_context_id: String,
    /// The same in a request and its response.
    pub message_id: String,
    /// The RI that may change the message, or `NULL`.
    pub authorized_ipx_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestLine {
    pub method: String,
    pub scheme: String,
    pub authority: String,
    pub path: String,
    pub protocol_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_fragment: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_query_protect_ind: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Header {
    pub header: String,
    pub value: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Payload {
    pub ie_path: String,
    pub ie_value_location: String,
    pub value: Value,
}

/// The first line of a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    Request {
        method: Method,
        /// `scheme://authority`.
        api_root: String,
        /// With the query.
        path: String,
    },
    Response(StatusCode),
}

/// An NF's message.
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    pub line: Line,
    pub headers: HeaderMap,
    pub body: Bytes,
}

/// Why a message is not restored: which part of it, and TS 29.573's
/// `FailureReason`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Broken {
    pub attribute: String,
    pub reason: &'static str,
}

const BAD_POINTER: &str = "INVALID_JSON_POINTER";
const BAD_INDEX: &str = "INVALID_INDEX_TO_ENCRYPTED_BLOCK";
const BAD_HEADER: &str = "INVALID_HTTP_HEADER";

fn broken(attribute: impl Into<String>, reason: &'static str) -> Broken {
    Broken {
        attribute: attribute.into(),
        reason,
    }
}

/// Where a part of a message is.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum At {
    /// A segment of the path.
    Segment(usize),
    /// A parameter of the query.
    Parameter(usize),
    /// A header, and which of those of that name.
    Header(String, usize),
    Body(String),
    Binary(String),
}

impl std::fmt::Display for At {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            At::Segment(n) => write!(f, "path segment {n}"),
            At::Parameter(n) => write!(f, "query parameter {n}"),
            At::Header(name, _) => f.write_str(name),
            At::Body(pointer) | At::Binary(pointer) => f.write_str(pointer),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Secrecy {
    Clear,
    /// As the policy and the mapping say.
    Must,
    /// Beyond that.
    Prudent,
}

#[derive(Debug)]
struct Part {
    at: At,
    /// A query parameter's name, with its `=`.
    name: String,
    value: Value,
    secrecy: Secrecy,
}

/// Takes a message apart.
struct Parts {
    policy: Policy,
    parts: Vec<Part>,
    binaries: Vec<Binary>,
}

impl Parts {
    fn of(message: &Message, placement: &Placement, policy: Policy) -> Result<Vec<Part>, String> {
        let mut parts = Parts {
            policy,
            parts: Vec::new(),
            binaries: Vec::new(),
        };
        let body = match &message.line {
            Line::Request { path, .. } => {
                parts.path(path, placement)?;
                placement.request()
            }
            Line::Response(_) => placement.response(),
        };
        parts.headers(&message.headers);
        parts.body(message, &body)?;
        // What is encrypted here is not in the clear there.
        let secret: HashSet<String> = parts
            .parts
            .iter()
            .filter(|p| p.secrecy != Secrecy::Clear)
            .filter_map(|p| p.value.as_str())
            .filter(|v| v.len() >= TELLING)
            .map(str::to_string)
            .collect();
        for part in &mut parts.parts {
            if part.secrecy == Secrecy::Clear && part.value.as_str().is_some_and(|v| secret.contains(v)) {
                part.secrecy = Secrecy::Prudent;
            }
        }
        Ok(parts.parts)
    }

    fn secrecy(&self, kind: Option<DataType>, value: &Value) -> Secrecy {
        if kind.is_some_and(|k| self.policy.covers(k)) {
            Secrecy::Must
        } else if self.policy.identities && value.as_str().is_some_and(has_identity) {
            Secrecy::Prudent
        } else {
            Secrecy::Clear
        }
    }

    fn add(&mut self, at: At, kind: Option<DataType>, value: Value) {
        self.add_named(at, String::new(), kind, value);
    }

    fn add_named(&mut self, at: At, name: String, kind: Option<DataType>, value: Value) {
        self.parts.push(Part {
            secrecy: self.secrecy(kind, &value),
            at,
            name,
            value,
        });
    }

    fn path(&mut self, path: &str, placement: &Placement) -> Result<(), String> {
        // It would be taken for one of this SEPP's.
        if path.contains(INDEX) {
            return Err(format!("the URI has an {INDEX}"));
        }
        let (path, query) = path.split_once('?').map_or((path, None), |(p, q)| (p, Some(q)));
        for (n, segment) in path.split('/').enumerate() {
            self.add(At::Segment(n), placement.segment(n), segment.into());
        }
        for (n, parameter) in query.iter().flat_map(|q| q.split('&')).enumerate() {
            let (name, value) = match parameter.split_once('=') {
                Some((name, value)) => (format!("{name}="), value),
                None => (String::new(), parameter),
            };
            let known = percent_decode_str(name.trim_end_matches('=')).decode_utf8_lossy();
            let kind = placement.parameter(&known);
            self.add_named(At::Parameter(n), name, kind, value.into());
        }
        Ok(())
    }

    fn headers(&mut self, headers: &HeaderMap) {
        for name in headers.keys().filter(|n| !HOP_BY_HOP.contains(&n.as_str())) {
            let name = name.as_str();
            let values = headers.get_all(name).iter().filter_map(|v| v.to_str().ok());
            for (n, value) in values.enumerate() {
                self.add(At::Header(name.into(), n), placement::header(name), value.into());
            }
        }
    }

    fn body(&mut self, message: &Message, place: &Place) -> Result<(), String> {
        if message.body.is_empty() {
            return Ok(());
        }
        let content_type = content_type(&message.headers);
        let json = |json: &[u8]| serde_json::from_slice(json).map_err(|e| format!("the body is not JSON: {e}"));
        let body = if is_json(content_type) {
            json(&message.body)?
        } else if multipart::is_multipart(content_type) {
            let (root, binaries) =
                multipart::decode(content_type, &message.body).map_err(|e| e.problem.detail.unwrap_or_default())?;
            self.binaries = binaries;
            json(&root)?
        } else if is_form(content_type) {
            let mut fields = Map::new();
            for (name, value) in form_fields(&message.body).ok_or("the body is not a form")? {
                if fields.insert(name, value.into()).is_some() {
                    return Err("a form's field is repeated".into());
                }
            }
            fields.into()
        } else {
            return Err(format!("a body of type {content_type:?} cannot be protected"));
        };
        self.value(String::new(), body, place);
        match self.binaries.first() {
            Some(binary) => Err(format!("nothing refers to the binary part {:?}", binary.content_id)),
            None => Ok(()),
        }
    }

    fn value(&mut self, pointer: String, value: Value, place: &Place) {
        match value {
            Value::Array(items) if !items.is_empty() => {
                for (n, item) in items.into_iter().enumerate() {
                    self.value(format!("{pointer}/{n}"), item, &place.child(&n.to_string()));
                }
            }
            Value::Object(members) if !members.is_empty() => {
                // The names are in the clear, in the pointers.
                if self.policy.identities && members.keys().any(|k| has_identity(k)) {
                    self.parts.push(Part {
                        at: At::Body(pointer),
                        name: String::new(),
                        value: members.into(),
                        secrecy: Secrecy::Prudent,
                    });
                    return;
                }
                if is_like_an_array(members.len(), |n| members.contains_key(n)) {
                    self.add(At::Body(pointer.clone()), None, json!({}));
                }
                for (name, member) in members {
                    let refers = (name == "contentId").then(|| member.as_str().map(str::to_string));
                    let child = match place.kind() {
                        // The part is a secret, not that there is one.
                        Some(DataType::Binary) => Place::default(),
                        _ => place.child(&name),
                    };
                    self.value(format!("{pointer}/{}", escape(&name)), member, &child);
                    if let Some(id) = refers.flatten()
                        && let Some(n) = self.binaries.iter().position(|b| b.content_id == id)
                    {
                        let binary = self.binaries.remove(n);
                        let at = |what: &str| At::Binary(format!("{pointer}/{what}"));
                        self.add(at("contenttype"), None, binary.content_type.into());
                        self.add(at("data"), place.kind(), STANDARD.encode(binary.body).into());
                    }
                }
            }
            leaf => self.add(At::Body(pointer), place.kind(), leaf),
        }
    }
}

fn content_type(headers: &HeaderMap) -> &str {
    let value = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok());
    value.unwrap_or_default()
}

fn is_form(content_type: &str) -> bool {
    let media = content_type.split(';').next().unwrap_or_default();
    media.trim().eq_ignore_ascii_case(FORM)
}

/// A form is written as a query is.
fn form() -> reqwest::Url {
    reqwest::Url::parse("form:/").expect("a URL")
}

fn form_fields(body: &[u8]) -> Option<Vec<(String, String)>> {
    let mut url = form();
    url.set_query(Some(std::str::from_utf8(body).ok()?));
    Some(url.query_pairs().into_owned().collect())
}

/// Whether an object of `count` members has the names that an array's items
/// get.
fn is_like_an_array(count: usize, has: impl Fn(&str) -> bool) -> bool {
    count > 0 && (0..count).all(|n| has(&n.to_string()))
}

/// A name in a JSON pointer (RFC 6901 §3).
fn escape(name: &str) -> String {
    name.replace('~', "~0").replace('/', "~1")
}

fn unescape(name: &str) -> Option<String> {
    let mut parts = name.split('~');
    let mut out = parts.next()?.to_string();
    for part in parts {
        let (escaped, rest) = part.split_at_checked(1)?;
        out.push(match escaped {
            "0" => '~',
            "1" => '/',
            _ => return None,
        });
        out.push_str(rest);
    }
    Some(out)
}

/// `message` for a partner: what is in the clear, and what is encrypted.
/// An error says why it cannot be protected.
pub fn protect(
    message: &Message,
    placement: &Placement,
    policy: Policy,
    meta_data: MetaData,
) -> Result<(Block, Vec<Value>), String> {
    let mut block = Block {
        meta_data,
        request_line: None,
        status_line: None,
        headers: Vec::new(),
        payload: Vec::new(),
    };
    let mut secret = Vec::new();
    let (mut path, mut query): (Vec<String>, Vec<String>) = Default::default();
    let mut protected = Vec::new();
    for part in Parts::of(message, placement, policy)? {
        let is_secret = part.secrecy != Secrecy::Clear;
        let value = if is_secret {
            secret.push(part.value);
            json!({ INDEX: secret.len() - 1 })
        } else {
            part.value
        };
        let text = |value: &Value| value.as_str().map_or_else(|| value.to_string(), str::to_string);
        let mut in_uri = |location: &str| {
            if is_secret && !protected.iter().any(|l| l == location) {
                protected.push(location.to_string());
            }
        };
        let payload = |ie_path, location: &str, value| Payload {
            ie_path,
            ie_value_location: location.into(),
            value,
        };
        match part.at {
            At::Segment(_) => {
                in_uri("URI_PATH");
                path.push(text(&value));
            }
            At::Parameter(_) => {
                in_uri("URI_PARAM");
                query.push(format!("{}{}", part.name, text(&value)));
            }
            At::Header(header, _) => block.headers.push(Header { header, value }),
            At::Body(pointer) => block.payload.push(payload(pointer, "BODY", value)),
            At::Binary(pointer) => block.payload.push(payload(pointer, "MULTIPART_BINARY", value)),
        }
    }
    match &message.line {
        Line::Request {
            method,
            api_root,
            path: of,
        } => {
            let (scheme, authority) = api_root.split_once("://").ok_or("no apiRoot")?;
            block.request_line = Some(RequestLine {
                method: method.to_string(),
                scheme: scheme.into(),
                authority: authority.into(),
                path: path.join("/"),
                protocol_version: "2".into(),
                query_fragment: of.contains('?').then(|| query.join("&")),
                path_query_protect_ind: protected,
            });
        }
        Line::Response(status) => block.status_line = Some(format!("HTTP/2 {}", status.as_str())),
    }
    Ok((block, secret))
}

/// The encrypted values of a message that is being restored: each is in
/// one place.
struct Secrets {
    values: Vec<Option<Value>>,
    /// Where they were.
    at: HashSet<At>,
}

impl Secrets {
    fn take(&mut self, index: &Value) -> Option<Value> {
        let index = usize::try_from(index.as_u64()?).ok()?;
        self.values.get_mut(index)?.take()
    }

    /// `value`, or the one it is the index of.
    fn resolve(&mut self, value: Value, at: At) -> Result<Value, Broken> {
        match value.get(INDEX) {
            None => Ok(value),
            Some(index) => {
                let value = self.take(index).ok_or_else(|| broken(at.to_string(), BAD_INDEX))?;
                self.at.insert(at);
                Ok(value)
            }
        }
    }

    /// A segment or a parameter, with the values that it has indices of.
    /// None of them has what ends one.
    fn fill(&mut self, text: &str, at: At, ends: &[char]) -> Result<String, Broken> {
        let mut out = String::new();
        let mut rest = text;
        while let Some(start) = rest.find('{') {
            let end = rest[start..].find('}').map(|n| start + n + 1);
            let index = end.and_then(|end| serde_json::from_str::<Value>(&rest[start..end]).ok());
            let (Some(end), Some(index)) = (end, index.as_ref().and_then(|i| i.get(INDEX))) else {
                out.push_str(&rest[..=start]);
                rest = &rest[start + 1..];
                continue;
            };
            let bad = || broken(at.to_string(), BAD_INDEX);
            let value = self.take(index).ok_or_else(bad)?;
            let value = value.as_str().map_or_else(|| value.to_string(), str::to_string);
            if value.contains(ends) {
                return Err(bad());
            }
            out.push_str(&rest[..start]);
            out.push_str(&value);
            self.at.insert(at.clone());
            rest = &rest[end..];
        }
        out.push_str(rest);
        Ok(out)
    }
}

/// A body being put together.
#[derive(Debug)]
enum Tree {
    Leaf(Value),
    Members(BTreeMap<String, Tree>, bool),
}

impl Tree {
    fn insert(&mut self, pointer: &str, value: Value) -> Option<()> {
        let mut tree = self;
        if !pointer.is_empty() {
            let mut names = pointer.split('/');
            // It begins with a slash.
            if names.next() != Some("") || names.clone().count() >= DEEPEST {
                return None;
            }
            for name in names {
                // An empty object may get members.
                if let Tree::Leaf(Value::Object(o)) = tree
                    && o.is_empty()
                {
                    *tree = Tree::Members(BTreeMap::new(), true);
                }
                let Tree::Members(members, _) = tree else { return None };
                let empty = || Tree::Members(BTreeMap::new(), false);
                tree = members.entry(unescape(name)?).or_insert_with(empty);
            }
        }
        // Each once.
        let Tree::Members(members, false) = tree else {
            return None;
        };
        if !members.is_empty() {
            return None;
        }
        *tree = Tree::Leaf(value);
        Some(())
    }

    fn value(self) -> Value {
        match self {
            Tree::Leaf(value) => value,
            Tree::Members(mut members, is_object) => {
                if !is_object && is_like_an_array(members.len(), |n| members.contains_key(n)) {
                    let items = (0..members.len()).filter_map(|n| members.remove(&n.to_string()));
                    return items.collect::<Vec<_>>().into_iter().map(Tree::value).collect();
                }
                let members = members.into_iter().map(|(name, tree)| (name, tree.value()));
                Value::Object(members.collect())
            }
        }
    }
}

/// The parts of a restored message that were encrypted.
#[derive(Debug)]
pub struct Encrypted(HashSet<At>);

/// The message that a partner's SEPP reformatted.
pub fn restore(block: Block, secret: Vec<Value>) -> Result<(Message, Encrypted), Broken> {
    let mut secrets = Secrets {
        values: secret.into_iter().map(Some).collect(),
        at: HashSet::new(),
    };
    let line = match (block.request_line, block.status_line) {
        (Some(line), None) => request_line(line, &mut secrets)?,
        (None, Some(line)) => {
            let status = line.split_whitespace().find_map(|s| s.parse().ok());
            Line::Response(status.ok_or_else(|| broken("statusLine", BAD_POINTER))?)
        }
        _ => return Err(broken("requestLine", BAD_POINTER)),
    };
    let mut headers = HeaderMap::new();
    for Header { header, value } in block.headers {
        let bad = || broken(&*header, BAD_HEADER);
        let name = HeaderName::try_from(&*header).map_err(|_| bad())?;
        let n = headers.get_all(&name).iter().count();
        let value = secrets.resolve(value, At::Header(name.to_string(), n))?;
        // Annex B's examples have an object.
        let value = value.get("headerval").unwrap_or(&value).as_str().ok_or_else(bad)?;
        headers.append(name, HeaderValue::try_from(value).map_err(|_| bad())?);
    }
    let body = restore_body(&mut headers, block.payload, &mut secrets)?;
    Ok((
        Message {
            line,
            headers,
            body: body.into(),
        },
        Encrypted(secrets.at),
    ))
}

fn request_line(line: RequestLine, secrets: &mut Secrets) -> Result<Line, Broken> {
    let segments = line.path.split('/').enumerate();
    let segments: Vec<String> = segments
        .map(|(n, s)| secrets.fill(s, At::Segment(n), &['/', '?', '#']))
        .collect::<Result<_, _>>()?;
    let mut path = segments.join("/");
    if let Some(query) = line.query_fragment {
        let parameters = query.split('&').enumerate();
        let parameters: Vec<String> = parameters
            .map(|(n, p)| secrets.fill(p, At::Parameter(n), &['&', '#']))
            .collect::<Result<_, _>>()?;
        path = format!("{path}?{}", parameters.join("&"));
    }
    Ok(Line::Request {
        method: line
            .method
            .parse()
            .map_err(|_| broken("requestLine/method", BAD_POINTER))?,
        api_root: format!("{}://{}", line.scheme, line.authority),
        path,
    })
}

fn restore_body(headers: &mut HeaderMap, payload: Vec<Payload>, secrets: &mut Secrets) -> Result<Vec<u8>, Broken> {
    if payload.is_empty() {
        return Ok(Vec::new());
    }
    let mut tree = Tree::Members(BTreeMap::new(), false);
    let mut binaries: Vec<(String, Value)> = Vec::new();
    for Payload {
        ie_path,
        ie_value_location,
        value,
    } in payload
    {
        if ie_value_location == "MULTIPART_BINARY" {
            let value = secrets.resolve(value, At::Binary(ie_path.clone()))?;
            binaries.push((ie_path, value));
        } else {
            let value = secrets.resolve(value, At::Body(ie_path.clone()))?;
            tree.insert(&ie_path, value)
                .ok_or_else(|| broken(ie_path, BAD_POINTER))?;
        }
    }
    let body = tree.value();
    if is_form(content_type(headers)) {
        let mut form = form();
        for (name, value) in body.as_object().ok_or_else(|| broken("", BAD_POINTER))? {
            let value = value.as_str().ok_or_else(|| broken(format!("/{name}"), BAD_POINTER))?;
            form.query_pairs_mut().append_pair(name, value);
        }
        return Ok(form.query().unwrap_or_default().into());
    }
    let json = serde_json::to_vec(&body).expect("JSON serializes");
    if binaries.is_empty() && !multipart::is_multipart(content_type(headers)) {
        if !headers.contains_key(header::CONTENT_TYPE) {
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static(corus_sbi::APPLICATION_JSON),
            );
        }
        return Ok(json);
    }
    let mut parts = Vec::new();
    for (pointer, data) in &binaries {
        let Some(at) = pointer.strip_suffix("/data") else {
            continue;
        };
        let content_type = binaries.iter().find(|(p, _)| *p == format!("{at}/contenttype"));
        let part = || {
            // A header's value: no more than one line.
            let text = |v: &Value| v.as_str().filter(|v| !v.contains(char::is_control)).map(str::to_string);
            Some(Binary {
                content_id: text(body.pointer(&format!("{at}/contentId"))?)?,
                content_type: text(&content_type?.1)?,
                body: STANDARD.decode(data.as_str()?).ok()?,
            })
        };
        parts.push(part().ok_or_else(|| broken(&**pointer, BAD_POINTER))?);
    }
    let (content_type, body) = multipart::encode(&json, &parts);
    let content_type = content_type.parse().expect("a media type");
    headers.insert(header::CONTENT_TYPE, content_type);
    Ok(body)
}

/// Where a restored message had in the clear what the policy has encrypted.
pub fn exposed(
    message: &Message,
    encrypted: &Encrypted,
    placement: &Placement,
    policy: Policy,
) -> Result<Vec<String>, String> {
    let was_encrypted = |at: &At| {
        encrypted.0.contains(at)
            // With all of an object or an array.
            || matches!(at, At::Body(pointer) if pointer.match_indices('/').any(|(n, _)| {
                encrypted.0.contains(&At::Body(pointer[..n].to_string()))
            }))
    };
    let parts = Parts::of(message, placement, policy)?;
    let exposed = parts
        .iter()
        .filter(|p| p.secrecy == Secrecy::Must && !was_encrypted(&p.at));
    Ok(exposed.map(|p| p.at.to_string()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: Policy = Policy { identities: true };
    const SUPI: &str = "imsi-999700000000001";

    fn meta() -> MetaData {
        MetaData {
            n32f_context_id: "0600AD1855BD6007".into(),
            message_id: "1".into(),
            authorized_ipx_id: "NULL".into(),
        }
    }

    fn message(method: &str, path: &str, headers: &[(&'static str, &str)], body: impl Into<Bytes>) -> Message {
        Message {
            line: Line::Request {
                method: method.parse().unwrap(),
                api_root: "https://nf.5gc.mnc070.mcc999.3gppnetwork.org:8443".into(),
                path: path.into(),
            },
            headers: headers
                .iter()
                .map(|(n, v)| (HeaderName::from_static(n), v.parse().unwrap()))
                .collect(),
            body: body.into(),
        }
    }

    fn placement(message: &Message) -> Placement {
        let Line::Request { method, path, .. } = &message.line else {
            panic!()
        };
        let callback = message.headers.get("3gpp-sbi-callback").map(|v| v.to_str().unwrap());
        Placement::of(method.as_str(), path.split('?').next().unwrap(), callback).unwrap()
    }

    /// The body's JSON, whose members have no order, and binary parts.
    fn content(message: &Message) -> (Value, Vec<Binary>) {
        let content_type = content_type(&message.headers);
        let (json, parts) = if multipart::is_multipart(content_type) {
            multipart::decode(content_type, &message.body).unwrap()
        } else {
            (message.body.to_vec(), Vec::new())
        };
        let json = if json.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&json).unwrap()
        };
        (json, parts)
    }

    /// Protected, checked, and restored to the same; what is in the clear.
    fn round_trip(message: &Message, placement: &Placement) -> (Block, String) {
        let (block, secret) = protect(message, placement, ALL, meta()).unwrap();
        // Over the wire.
        let text = serde_json::to_string(&block).unwrap();
        let (restored, encrypted) = restore(serde_json::from_str(&text).unwrap(), secret).unwrap();
        assert_eq!((&restored.line, &restored.headers), (&message.line, &message.headers));
        assert_eq!(content(&restored), content(message));
        assert_eq!(
            exposed(&restored, &encrypted, placement, ALL).unwrap(),
            Vec::<String>::new()
        );
        (block, text)
    }

    #[test]
    fn a_request_with_everything() {
        let body = json!({
            "supi": SUPI, "servingNetwork": { "mcc": "999", "mnc": "70" }, "anType": "3GPP_ACCESS",
            "ueLocation": { "nrLocation": {
                "tai": { "plmnId": { "mcc": "999", "mnc": "70" }, "tac": "0000a1" },
                "ncgi": { "plmnId": { "mcc": "999", "mnc": "70" }, "nrCellId": "0000b2c3d" },
            }},
            "vcnTunnelInfo": { "ipv4Addr": "10.1.2.3", "gtpTeid": "00000001" },
            "additional": [null, true, 1.5, [], {}, { "a/b~c": -1 }],
            "map": { "0": "a", "1": "b" },
        });
        let message = message(
            "POST",
            "/nsmf-pdusession/v1/pdu-sessions",
            &[
                ("authorization", "Bearer a.secret.token"),
                ("content-type", "application/json"),
                ("3gpp-sbi-message-priority", "5"),
                ("3gpp-sbi-correlation-info", SUPI),
                ("accept", "application/json"),
                ("accept", "application/problem+json"),
            ],
            body.to_string(),
        );
        let (block, clear) = round_trip(&message, &placement(&message));
        for secret in ["999700000000001", "0000a1", "0000b2c3d", "secret", "Bearer"] {
            assert!(!clear.contains(secret), "{secret} in {clear}");
        }
        let line = block.request_line.unwrap();
        assert_eq!(line.path, "/nsmf-pdusession/v1/pdu-sessions");
        assert_eq!((line.query_fragment, line.path_query_protect_ind.len()), (None, 0));
        assert_eq!(line.authority, "nf.5gc.mnc070.mcc999.3gppnetwork.org:8443");
        let at = |pointer: &str| {
            let found = block.payload.iter().find(|p| p.ie_path == pointer);
            found.map(|p| p.value.clone())
        };
        assert_eq!(at("/vcnTunnelInfo/ipv4Addr"), Some(json!("10.1.2.3")));
        assert_eq!(at("/additional/5/a~1b~0c"), Some(json!(-1)));
        assert_eq!(at("/map"), Some(json!({})));
        assert!(at("/ueLocation/nrLocation/ncgi/nrCellId").unwrap()[INDEX].is_u64());
    }

    #[test]
    fn a_uri() {
        let message = message(
            "GET",
            &format!("/nudm-sdm/v2/{SUPI}/smf-select-data?plmn-id=%7B%22mcc%22:%22999%22%7D&x&supported-features="),
            &[],
            "",
        );
        let (block, clear) = round_trip(&message, &placement(&message));
        assert!(!clear.contains("imsi"));
        let line = block.request_line.unwrap();
        assert_eq!(line.path, r#"/nudm-sdm/v2/{"encBlockIndex":0}/smf-select-data"#);
        assert_eq!(line.path_query_protect_ind, ["URI_PATH"]);

        let tai = "%7B%22tac%22%3A%220000a1%22%7D";
        let discovery = super::tests::message(
            "GET",
            &format!("/nnrf-disc/v1/nf-instances?target-nf-type=UDM&supi={SUPI}&tai={tai}"),
            &[("3gpp-sbi-discovery-supi", SUPI)],
            "",
        );
        let (block, clear) = round_trip(&discovery, &placement(&discovery));
        assert!(!clear.contains("imsi") && !clear.contains("0000a1"));
        assert_eq!(
            block.request_line.unwrap().query_fragment.unwrap(),
            r#"target-nf-type=UDM&supi={"encBlockIndex":0}&tai={"encBlockIndex":1}"#
        );

        let faked = super::tests::message("GET", r#"/nudm-sdm/v2/{"encBlockIndex":0}/am-data"#, &[], "");
        assert!(protect(&faked, &placement(&faked), ALL, meta()).is_err());
    }

    #[test]
    fn binary_parts() {
        let json = json!({
            "n1MessageContainer": { "n1MessageClass": "SM", "n1MessageContent": { "contentId": "n1" } },
            "n2InfoContainer": { "n2InformationClass": "SM", "smInfo": { "pduSessionId": 5, "n2InfoContent": {
                "ngapIeType": "PDU_RES_SETUP_REQ", "ngapData": { "contentId": "n2" },
            }}},
        });
        let parts = [
            Binary::new("n1", multipart::NAS, vec![0x2e, 1, 2, 255]),
            Binary::new("n2", multipart::NGAP, b"\r\n--x".to_vec()),
        ];
        let (content_type, body) = multipart::encode(json.to_string().as_bytes(), &parts);
        let path = format!("/namf-comm/v1/ue-contexts/{SUPI}/n1-n2-messages");
        let request = message("POST", &path, &[("content-type", &content_type)], body.clone());
        let (block, clear) = round_trip(&request, &placement(&request));
        assert!(!clear.contains(&STANDARD.encode(&parts[0].body)));
        // As in Annex B.3.
        let first: Vec<_> = block
            .payload
            .iter()
            .skip_while(|p| !p.ie_path.starts_with("/n2InfoContainer/smInfo/n2InfoContent/ngapData"))
            .take(3)
            .map(|p| (p.ie_path.rsplit('/').next().unwrap(), &*p.ie_value_location, &p.value))
            .collect();
        assert_eq!(first[0], ("contentId", "BODY", &json!("n2")));
        assert_eq!(
            first[1],
            ("contenttype", "MULTIPART_BINARY", &json!("application/vnd.3gpp.ngap"))
        );
        assert_eq!((first[2].0, first[2].1), ("data", "MULTIPART_BINARY"));
        assert!(first[2].2[INDEX].is_u64());

        // N16's are in the clear.
        let json = json!({ "n1SmInfoFromUe": { "contentId": "n1" } });
        let (content_type, body) = multipart::encode(json.to_string().as_bytes(), &parts[..1]);
        let n16 = message(
            "POST",
            "/nsmf-pdusession/v1/pdu-sessions",
            &[("content-type", &content_type)],
            body,
        );
        let (_, clear) = round_trip(&n16, &placement(&n16));
        assert!(clear.contains(&STANDARD.encode(&parts[0].body)));

        // A part that nothing refers to would be lost.
        let (content_type, body) = multipart::encode(b"{}", &parts);
        let lost = message("POST", &path, &[("content-type", &content_type)], body);
        assert!(protect(&lost, &placement(&lost), ALL, meta()).is_err());
    }

    #[test]
    fn a_form_and_its_token() {
        let form = "grant_type=client_credentials&scope=nudm-sdm+nudm-uecm&targetPlmn=%7B%22mcc%22%3A%22999%22%7D";
        let request = message("POST", "/oauth2/token", &[("content-type", FORM)], form);
        let (block, secret) = protect(&request, &placement(&request), ALL, meta()).unwrap();
        assert!(secret.is_empty());
        let (restored, _) = restore(block, secret).unwrap();
        let fields = |m: &Message| {
            let mut fields = form_fields(&m.body).unwrap();
            fields.sort();
            fields
        };
        assert_eq!(fields(&restored), fields(&request));

        let answer = Message {
            line: Line::Response(StatusCode::OK),
            headers: request
                .headers
                .keys()
                .map(|n| (n.clone(), "application/json".parse().unwrap()))
                .collect(),
            body: r#"{"access_token":"e30.e30.x","token_type":"Bearer"}"#.into(),
        };
        let (block, clear) = round_trip(&answer, &placement(&request));
        assert_eq!(block.status_line.as_deref(), Some("HTTP/2 200"));
        assert!(!clear.contains("e30") && clear.contains("Bearer"));
    }

    #[test]
    fn what_the_mapping_does_not_know() {
        // A callback, whose path is the NF's own, with the identity in it;
        // and a value encrypted elsewhere.
        let body = json!({
            "ueid": SUPI,
            "notifyItems": [{ "resourceId": format!("/{SUPI}/am-data"), "changes": [
                { "op": "REPLACE", "path": "/gpsis/0", "newValue": "msisdn-491700000001" },
                { "op": "REPLACE", "path": "/rfspIndex", "newValue": 42, "origValue": "opaque-value" },
            ]}],
            "other": "opaque-value", "keyed": { "msisdn-491700000001": 1 },
        });
        let request = message(
            "POST",
            &format!("/namf-callback/v1/{SUPI}/sdm"),
            &[
                ("content-type", "application/json"),
                ("3gpp-sbi-callback", "Nudm_SDM_Notification; apiversion=2"),
            ],
            body.to_string(),
        );
        let (_, clear) = round_trip(&request, &placement(&request));
        for secret in ["imsi", "msisdn", "42", "opaque"] {
            assert!(!clear.contains(secret), "{secret} in {clear}");
        }
        // Not if the operator does not want identities encrypted; the rest is.
        let policy = Policy { identities: false };
        let (block, secret) = protect(&request, &placement(&request), policy, meta()).unwrap();
        assert!(block.request_line.unwrap().path.contains("imsi"));
        assert!(!secret.is_empty());
        // What has no JSON is not sent.
        let other = message("POST", "/oauth2/token", &[("content-type", "text/plain")], "x");
        assert!(protect(&other, &placement(&other), ALL, meta()).is_err());
    }

    #[test]
    fn what_is_not_encrypted_is_found_out() {
        let request = message(
            "PUT",
            &format!("/nudm-uecm/v1/{SUPI}/registrations/amf-3gpp-access"),
            &[("content-type", "application/json"), ("authorization", "Bearer x")],
            json!({ "amfInstanceId": "a", "pei": "imei-1", "guami": {} }).to_string(),
        );
        let at = placement(&request);
        let lax = Policy { identities: false };
        let (block, secret) = protect(&request, &at, lax, meta()).unwrap();
        let (restored, encrypted) = restore(block.clone(), secret).unwrap();
        assert!(exposed(&restored, &encrypted, &at, lax).unwrap().is_empty());
        assert_eq!(
            exposed(&restored, &encrypted, &at, ALL).unwrap(),
            ["path segment 3", "/pei"]
        );
        // A token in the clear, whatever the policy.
        let mut block = block;
        for h in &mut block.headers {
            if h.header == "authorization" {
                h.value = json!({ "headerval": "Bearer x" });
            }
        }
        let (restored, encrypted) = restore(block, Vec::new()).unwrap();
        assert_eq!((&restored.line, &restored.headers), (&request.line, &request.headers));
        assert_eq!(content(&restored), content(&request));
        assert_eq!(exposed(&restored, &encrypted, &at, lax).unwrap(), ["authorization"]);
        // The whole of an object may be encrypted.
        let whole = Block {
            meta_data: meta(),
            request_line: None,
            status_line: Some("200".into()),
            headers: Vec::new(),
            payload: vec![Payload {
                ie_path: "/5gAuthData".into(),
                ie_value_location: "BODY".into(),
                value: json!({ INDEX: 0 }),
            }],
        };
        let auth = Placement::of("POST", "/nausf-auth/v1/ue-authentications", None).unwrap();
        let (restored, encrypted) = restore(whole, vec![json!({ "rand": "00" })]).unwrap();
        assert!(exposed(&restored, &encrypted, &auth, ALL).unwrap().is_empty());
    }

    #[test]
    fn malformed_messages_are_not_restored() {
        let request = message("GET", &format!("/nudm-sdm/v2/{SUPI}/am-data"), &[], "");
        let (good, _) = protect(&request, &placement(&request), ALL, meta()).unwrap();
        let secret = || vec![json!(SUPI)];
        restore(good.clone(), secret()).unwrap();
        let reason = |block: &Block, secret: Vec<Value>| restore(block.clone(), secret).unwrap_err().reason;

        assert_eq!(reason(&good, vec![]), BAD_INDEX);
        assert_eq!(reason(&good, vec![json!("a/../b")]), BAD_INDEX);
        let mut twice = good.clone();
        twice.headers.push(Header {
            header: "x".into(),
            value: json!({ INDEX: 0 }),
        });
        assert_eq!(reason(&twice, secret()), BAD_INDEX);
        for (name, value) in [("a b", json!("x")), ("a", json!("x\r\ny: z")), ("a", json!(1))] {
            let mut bad = good.clone();
            bad.headers.push(Header {
                header: name.into(),
                value,
            });
            assert_eq!(reason(&bad, secret()), BAD_HEADER);
        }
        let deep = "/a".repeat(100_000);
        for pointers in [
            &["a"][..],
            &["/a", "/a"],
            &["/a", "/a/b"],
            &["/a/b", "/a"],
            &["", "/a"],
            &["/~2"],
            &["/~"],
            &[&deep],
        ] {
            let mut bad = good.clone();
            bad.payload = pointers
                .iter()
                .map(|p| Payload {
                    ie_path: p.to_string(),
                    ie_value_location: "BODY".into(),
                    value: json!(1),
                })
                .collect();
            assert_eq!(reason(&bad, secret()), BAD_POINTER, "{pointers:?}");
        }
        let mut neither = good.clone();
        neither.request_line = None;
        restore(neither, secret()).unwrap_err();
    }
}
