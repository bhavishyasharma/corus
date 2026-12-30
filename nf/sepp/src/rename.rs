//! Renaming NFs in the messages a SEPP passes on: in the URIs and FQDNs of
//! a body, in the headers that have URIs, and in a URI's query.

use corus_sbi::multipart;
use serde_json::{Map, Value, json};

/// Where an NF is: the root of a URI, or of an NF service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    /// Whether by "https", else by "http".
    pub https: bool,
    pub host: String,
    /// If not the scheme's default.
    pub port: Option<u16>,
}

impl Root {
    pub fn new(https: bool, host: &str, port: Option<u16>) -> Self {
        Root {
            https,
            host: host.trim_end_matches('.').to_ascii_lowercase(),
            port: port.filter(|p| *p != Root::default_port(https)),
        }
    }

    fn default_port(https: bool) -> u16 {
        if https { 443 } else { 80 }
    }

    pub fn scheme(&self) -> &'static str {
        if self.https { "https" } else { "http" }
    }

    /// Of a URI's scheme and authority; `None` with user information, or an
    /// IPv6 address, which name no NF.
    fn parse(scheme: &str, authority: &str) -> Option<Self> {
        if authority.contains(['@', '[']) {
            return None;
        }
        let (host, port) = match authority.split_once(':') {
            Some((host, "")) => (host, None),
            Some((host, port)) => (host, Some(port.parse().ok()?)),
            None => (authority, None),
        };
        Some(Root::new(scheme.eq_ignore_ascii_case("https"), host, port))
    }
}

impl std::fmt::Display for Root {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}://{}", self.scheme(), self.host)?;
        self.port.map_or(Ok(()), |p| write!(f, ":{p}"))
    }
}

/// Which NFs have another name on the other side, and what it is.
pub trait Names {
    /// `None` for one that keeps its name.
    fn rename(&self, root: &Root) -> Option<Root>;

    /// Whether NF profiles lose the NFs' addresses even if they are not
    /// renamed.
    fn drops_addresses(&self) -> bool {
        false
    }
}

/// The addresses out of an NF profile or service (TS 29.510); whether
/// there were any.
fn drop_addresses(object: &mut Map<String, Value>) -> bool {
    let mut changed = false;
    for name in ["ipv4Addresses", "ipv6Addresses"] {
        changed |= object.remove(name).is_some();
    }
    let endpoints = object.get_mut("ipEndPoints").and_then(Value::as_array_mut);
    for endpoint in endpoints.into_iter().flatten().filter_map(Value::as_object_mut) {
        for name in ["ipv4Address", "ipv6Address"] {
            changed |= endpoint.remove(name).is_some();
        }
    }
    changed
}

/// The attributes whose FQDNs are NFs' on the SBI (TS 29.510 NF profiles,
/// TS 29.521, TS 29.571). Others' FQDNs are for other interfaces, such as
/// a PGW-C's (`pgwFqdn`).
const FQDNS: [&str; 6] = [
    "fqdn",
    "interPlmnFqdn",
    "altNotifFqdns",
    "pcfFqdn",
    "pcfSmFqdn",
    "pcfForUeFqdn",
];

/// The headers that have URIs (RFC 9110, RFC 8288, TS 29.500 §5.2.3).
const URI_HEADERS: [&str; 7] = [
    "location",
    "content-location",
    "link",
    "www-authenticate",
    "3gpp-sbi-target-apiroot",
    "3gpp-sbi-nrf-uri",
    "3gpp-sbi-nrf-uri-callback",
];

/// The length of the "http://" or "https://" that `text` starts with.
fn scheme_len(text: &str) -> Option<usize> {
    ["https://", "http://"]
        .iter()
        .find(|s| text.get(..s.len()).is_some_and(|t| t.eq_ignore_ascii_case(s)))
        .map(|s| s.len())
}

/// The URI `uri`, if it is one whose NF has another name.
fn uri(uri: &str, names: &dyn Names) -> Option<String> {
    let start = scheme_len(uri)?;
    let rest = &uri[start..];
    let end = rest
        .find(|c: char| "/?#\"<>,;\\".contains(c) || c.is_whitespace())
        .unwrap_or(rest.len());
    let root = names.rename(&Root::parse(&uri[..start - 3], &rest[..end])?)?;
    Some(format!("{root}{}", &rest[end..]))
}

/// A header's value with the NFs of all its URIs renamed, if any is.
pub fn header(name: &str, value: &str, names: &dyn Names) -> Option<String> {
    if !URI_HEADERS.contains(&name) {
        return None;
    }
    let (mut out, mut changed, mut at) = (String::new(), false, 0);
    while let Some(i) = (at..value.len()).find(|i| value.is_char_boundary(*i) && scheme_len(&value[*i..]).is_some()) {
        out.push_str(&value[at..i]);
        let next = i + scheme_len(&value[i..])?;
        // Up to the next one, which may follow in the same value.
        let end = (next..value.len())
            .find(|j| value.is_char_boundary(*j) && scheme_len(&value[*j..]).is_some())
            .unwrap_or(value.len());
        match uri(&value[i..end], names) {
            Some(renamed) => {
                out.push_str(&renamed);
                changed = true;
            }
            None => out.push_str(&value[i..end]),
        }
        at = end;
    }
    out.push_str(&value[at..]);
    changed.then_some(out)
}

/// A path and query with the URIs that are query parameters' values
/// renamed (such as discovery's `hnrf-uri`), if any is.
pub fn path_and_query(path: &str, names: &dyn Names) -> Option<String> {
    let (path, query) = path.split_once('?')?;
    let mut changed = false;
    let parameters: Vec<String> = query
        .split('&')
        .map(|parameter| {
            let renamed = parameter.split_once('=').and_then(|(name, value)| {
                let value = value.replace('+', " ");
                let value = percent_encoding::percent_decode_str(&value).decode_utf8().ok()?;
                Some(format!("{name}={}", corus_sbi::nrf::percent(&uri(&value, names)?)))
            });
            changed |= renamed.is_some();
            renamed.unwrap_or_else(|| parameter.to_string())
        })
        .collect();
    changed.then(|| format!("{path}?{}", parameters.join("&")))
}

fn fqdn(value: &mut Value, names: &dyn Names) -> bool {
    match value {
        Value::String(name) => match names.rename(&Root::new(true, name, None)) {
            Some(root) => {
                *name = root.host;
                true
            }
            None => false,
        },
        Value::Array(list) => list.iter_mut().fold(false, |c, v| fqdn(v, names) | c),
        _ => false,
    }
}

/// An NF service of a profile (TS 29.510 `NFService`), whose root is its
/// FQDN, its scheme, and the port of its endpoint. Its addresses are not
/// for one who knows it by another name.
fn service(service: &mut Map<String, Value>, names: &dyn Names) -> bool {
    let Some(host) = service.get("fqdn").and_then(Value::as_str) else {
        return false;
    };
    let https = service.get("scheme").is_some_and(|s| s == "https");
    let port = service
        .get("ipEndPoints")
        .and_then(|e| e[0]["port"].as_u64())
        .and_then(|p| p.try_into().ok());
    let Some(root) = names.rename(&Root::new(https, host, port)) else {
        return false;
    };
    let port = root.port.unwrap_or(Root::default_port(root.https));
    service.insert("scheme".into(), json!(root.scheme()));
    service.insert("ipEndPoints".into(), json!([{ "port": port }]));
    if service.contains_key("interPlmnFqdn") {
        service.insert("interPlmnFqdn".into(), json!(root.host));
    }
    service.insert("fqdn".into(), json!(root.host));
    true
}

/// An NF profile (TS 29.510 `NFProfile`): its services have its FQDN
/// unless they have their own.
fn profile(profile: &mut Map<String, Value>, names: &dyn Names) {
    let Some(name) = profile.get("fqdn").and_then(Value::as_str).map(str::to_string) else {
        return;
    };
    if names.rename(&Root::new(true, &name, None)).is_none() {
        return;
    }
    let of_array = profile.get_mut("nfServices").and_then(Value::as_array_mut);
    let mut services: Vec<&mut Value> = of_array.into_iter().flatten().collect();
    for service in &mut services {
        if let Some(service) = service.as_object_mut() {
            service.entry("fqdn").or_insert_with(|| json!(name));
        }
    }
    let of_map = profile.get_mut("nfServiceList").and_then(Value::as_object_mut);
    for service in of_map.into_iter().flat_map(|m| m.values_mut()) {
        if let Some(service) = service.as_object_mut() {
            service.entry("fqdn").or_insert_with(|| json!(name));
        }
    }
    profile.remove("ipv4Addresses");
    profile.remove("ipv6Addresses");
}

/// Rename the NFs in `value`; whether there were any.
pub fn json(value: &mut Value, names: &dyn Names) -> bool {
    match value {
        Value::String(text) => match uri(text, names) {
            Some(renamed) => {
                *text = renamed;
                true
            }
            None => false,
        },
        Value::Array(list) => list.iter_mut().fold(false, |c, v| json(v, names) | c),
        Value::Object(object) => {
            let mut changed = false;
            if object.contains_key("nfInstanceId") {
                profile(object, names);
            }
            if object.contains_key("serviceInstanceId") {
                // Its FQDN is then the new one, which has no other name.
                changed |= service(object, names);
            }
            if names.drops_addresses()
                && (object.contains_key("nfInstanceId") || object.contains_key("serviceInstanceId"))
            {
                changed |= drop_addresses(object);
            }
            for (name, value) in object.iter_mut() {
                changed |= if FQDNS.contains(&name.as_str()) {
                    fqdn(value, names)
                } else {
                    json(value, names)
                };
            }
            changed
        }
        _ => false,
    }
}

/// A JSON body, or a multipart one's JSON root, with its NFs renamed and
/// its Content-Type, if there were any.
pub fn body(content_type: &str, body: &[u8], names: &dyn Names) -> Option<(String, Vec<u8>)> {
    let renamed = |text: &[u8]| {
        let mut value: Value = serde_json::from_slice(text).ok()?;
        json(&mut value, names).then(|| value.to_string().into_bytes())
    };
    if multipart::is_multipart(content_type) {
        let (root, parts) = multipart::decode(content_type, body).ok()?;
        return Some(multipart::encode(&renamed(&root)?, &parts));
    }
    if is_json(content_type) {
        return Some((content_type.to_string(), renamed(body)?));
    }
    None
}

/// Whether a Content-Type is JSON's.
pub fn is_json(content_type: &str) -> bool {
    let media = content_type.split(';').next().unwrap_or_default().trim();
    let media = media.to_ascii_lowercase();
    media == "application/json" || media.ends_with("+json")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `a.example` is `b.example`, by "https" on port 8443.
    struct Ab;

    impl Names for Ab {
        fn rename(&self, root: &Root) -> Option<Root> {
            (root.host == "a.example").then(|| Root::new(true, "b.example", Some(8443)))
        }
    }

    #[test]
    fn uris() {
        for (from, to) in [
            ("http://a.example", "https://b.example:8443"),
            (
                "HTTPS://A.Example:80/x?y=http://a.example",
                "https://b.example:8443/x?y=http://a.example",
            ),
            ("https://a.example?x", "https://b.example:8443?x"),
        ] {
            assert_eq!(uri(from, &Ab).as_deref(), Some(to));
        }
        for same in [
            "a.example",
            "ftp://a.example",
            "http://u@a.example/",
            "http://[::1]/",
            "http://c.example",
            "é",
        ] {
            assert_eq!(uri(same, &Ab), None, "{same}");
        }
        assert_eq!(
            header(
                "3gpp-sbi-nrf-uri",
                "nnrf-disc: \"http://a.example/x\"; nnrf-nfm: \"http://c.example\"",
                &Ab
            )
            .unwrap(),
            "nnrf-disc: \"https://b.example:8443/x\"; nnrf-nfm: \"http://c.example\""
        );
        assert_eq!(
            header("link", "<http://c.example>, <http://a.example>", &Ab).unwrap(),
            "<http://c.example>, <https://b.example:8443>"
        );
        assert_eq!(header("server", "http://a.example", &Ab), None);
        assert_eq!(
            path_and_query("/x?hnrf-uri=http%3A%2F%2Fa.example%2Fy&z=%C3%A9", &Ab).unwrap(),
            "/x?hnrf-uri=https%3A%2F%2Fb.example%3A8443%2Fy&z=%C3%A9"
        );
        assert_eq!(path_and_query("/x?z=a.example", &Ab), None);
    }

    #[test]
    fn profiles() {
        let mut value = json!({ "nfInstances": [{
            "nfInstanceId": "1", "fqdn": "a.example", "ipv4Addresses": ["10.0.0.1"],
            "smfInfo": { "pgwFqdn": "a.example" },
            "nfServices": [{ "serviceInstanceId": "s", "scheme": "http",
                "ipEndPoints": [{ "ipv4Address": "10.0.0.1", "port": 7777 }] }],
            "nfServiceList": { "t": { "serviceInstanceId": "t", "scheme": "http", "fqdn": "c.example" } },
        }] });
        assert!(json(&mut value, &Ab));
        assert_eq!(
            value,
            json!({ "nfInstances": [{
                "nfInstanceId": "1", "fqdn": "b.example",
                "smfInfo": { "pgwFqdn": "a.example" },
                "nfServices": [{ "serviceInstanceId": "s", "scheme": "https", "fqdn": "b.example",
                    "ipEndPoints": [{ "port": 8443 }] }],
                "nfServiceList": { "t": { "serviceInstanceId": "t", "scheme": "http", "fqdn": "c.example" } },
            }] })
        );
    }

    #[test]
    fn bodies() {
        let text = br#"{"callback":"http://a.example/1","altNotifFqdns":["a.example"],"n":1}"#;
        let (content_type, renamed) = body("application/json; charset=utf-8", text, &Ab).unwrap();
        assert_eq!(content_type, "application/json; charset=utf-8");
        assert_eq!(
            serde_json::from_slice::<Value>(&renamed).unwrap(),
            json!({ "callback": "https://b.example:8443/1", "altNotifFqdns": ["b.example"], "n": 1 })
        );
        let part = multipart::Part::new("n1", multipart::NAS, vec![0, 1, 2]);
        let (multi, encoded) = multipart::encode(text, std::slice::from_ref(&part));
        let (multi, encoded) = body(&multi, &encoded, &Ab).unwrap();
        let (root, parts) = multipart::decode(&multi, &encoded).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&root).unwrap()["callback"],
            "https://b.example:8443/1"
        );
        assert_eq!(parts, [part]);
        assert_eq!(body("application/json", b"{\"x\":\"a.example\"}", &Ab), None);
        assert_eq!(body("text/plain", text, &Ab), None);
    }
}
