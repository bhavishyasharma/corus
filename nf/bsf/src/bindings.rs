//! The PCF for a PDU session bindings (TS 29.521 §5.2.2.2, §5.2.2.3): what
//! the BSF keeps, and how a query finds a binding.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde_json::{Map, Value};

/// A binding as stored: its order of creation and its `PcfBinding`.
#[derive(Debug, Clone)]
struct Stored {
    seq: u64,
    binding: Value,
}

/// The bindings, by ID.
#[derive(Debug, Default)]
pub struct Bindings {
    by_id: HashMap<String, Stored>,
    next: u64,
}

/// The fields of a `PcfBindingPatch` (TS 29.521 §5.6.2.5): what a PATCH
/// may change.
pub const PATCHABLE: &[&str] = &[
    "ipv4Addr",
    "ipDomain",
    "ipv6Prefix",
    "addIpv6Prefixes",
    "macAddr48",
    "addMacAddrs",
    "pcfId",
    "pcfFqdn",
    "pcfIpEndPoints",
    "pcfDiamHost",
    "pcfDiamRealm",
];

/// Whether a binding names a UE address: an IPv4 address, an IPv6 prefix
/// or a MAC address (TS 29.521 §5.6.2.2).
pub fn has_address(binding: &Value) -> bool {
    ["ipv4Addr", "ipv6Prefix", "macAddr48"]
        .iter()
        .any(|k| binding.get(*k).is_some_and(|v| !v.is_null()))
}

/// An IPv6 prefix (`addr/len`; an address alone is a /128).
fn ipv6_prefix(s: &str) -> Option<(Ipv6Addr, u8)> {
    let (addr, len) = match s.split_once('/') {
        Some((a, l)) => (a, l.parse().ok()?),
        None => (s, 128),
    };
    (len <= 128).then_some(())?;
    Some((addr.parse().ok()?, len))
}

/// Whether the IPv6 prefix `prefix` contains the address of `query` (an
/// address, or a prefix whose address is taken).
fn contains(prefix: &str, query: &str) -> bool {
    let (Some((net, len)), Some((addr, _))) = (ipv6_prefix(prefix), ipv6_prefix(query)) else {
        return false;
    };
    let mask = if len == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(len))
    };
    u128::from(net) & mask == u128::from(addr) & mask
}

/// Whether the IPv4 network `mask` (TS 29.571 Ipv4AddrMask, `addr/len`)
/// contains `a`.
fn ipv4_contains(mask: &str, a: Ipv4Addr) -> bool {
    let Some((net, len)) = mask.split_once('/') else {
        return false;
    };
    let (Ok(net), Ok(len)) = (net.parse::<Ipv4Addr>(), len.parse::<u32>()) else {
        return false;
    };
    let mask = u32::MAX.checked_shl(32u32.saturating_sub(len)).unwrap_or(0);
    len <= 32 && u32::from(net) & mask == u32::from(a) & mask
}

fn ipv4(v: &Value) -> Option<Ipv4Addr> {
    v.as_str()?.parse().ok()
}

fn mac(v: &str) -> String {
    v.to_ascii_lowercase()
}

/// Two `Snssai`s alike (the SD in either case).
fn same_snssai(a: &Value, b: &Value) -> bool {
    a["sst"] == b["sst"]
        && a["sd"].as_str().map(str::to_ascii_lowercase) == b["sd"].as_str().map(str::to_ascii_lowercase)
}

/// A `GetPCFBindings` query (TS 29.521 §5.2.2.3.2): every parameter given
/// must match.
#[derive(Debug, Default, Clone)]
pub struct Query {
    pub ipv4_addr: Option<Ipv4Addr>,
    pub ip_domain: Option<String>,
    pub ipv6_prefix: Option<String>,
    pub mac_addr48: Option<String>,
    pub supi: Option<String>,
    pub gpsi: Option<String>,
    pub dnn: Option<String>,
    pub snssai: Option<Value>,
}

impl Query {
    /// Whether the query names the UE: by an address, or by SUPI or GPSI.
    pub fn identifies(&self) -> bool {
        self.ipv4_addr.is_some()
            || self.ipv6_prefix.is_some()
            || self.mac_addr48.is_some()
            || self.supi.is_some()
            || self.gpsi.is_some()
    }

    pub fn matches(&self, b: &Value) -> bool {
        // An address the UE has, or one in a network behind it (its
        // framed routes, TS 29.521 §5.2.2.3.2).
        if let Some(a) = self.ipv4_addr
            && ipv4(&b["ipv4Addr"]) != Some(a)
            && !b["ipv4FrameRouteList"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .any(|m| ipv4_contains(m, a))
        {
            return false;
        }
        if let Some(d) = &self.ip_domain
            && b["ipDomain"].as_str() != Some(d)
        {
            return false;
        }
        if let Some(p) = &self.ipv6_prefix {
            let prefixes = std::iter::once(&b["ipv6Prefix"])
                .chain(b["addIpv6Prefixes"].as_array().into_iter().flatten())
                .chain(b["ipv6FrameRouteList"].as_array().into_iter().flatten());
            if !prefixes.filter_map(Value::as_str).any(|bp| contains(bp, p)) {
                return false;
            }
        }
        if let Some(m) = &self.mac_addr48 {
            let macs = std::iter::once(&b["macAddr48"]).chain(b["addMacAddrs"].as_array().into_iter().flatten());
            if !macs.filter_map(Value::as_str).any(|bm| mac(bm) == mac(m)) {
                return false;
            }
        }
        if let Some(s) = &self.supi
            && b["supi"].as_str() != Some(s)
        {
            return false;
        }
        if let Some(g) = &self.gpsi
            && b["gpsi"].as_str() != Some(g)
        {
            return false;
        }
        if let Some(d) = &self.dnn
            && !b["dnn"].as_str().is_some_and(|bd| bd.eq_ignore_ascii_case(d))
        {
            return false;
        }
        if let Some(s) = &self.snssai
            && !same_snssai(s, &b["snssai"])
        {
            return false;
        }
        true
    }
}

/// Whether two bindings are for the same UE address: then the newer
/// replaces the older (its address has been given to another session).
fn same_address(a: &Value, b: &Value) -> bool {
    let v4 = ipv4(&a["ipv4Addr"]).is_some_and(|x| ipv4(&b["ipv4Addr"]) == Some(x)) && a["ipDomain"] == b["ipDomain"];
    let v6 = a["ipv6Prefix"]
        .as_str()
        .is_some_and(|x| b["ipv6Prefix"].as_str() == Some(x));
    let mac48 = a["macAddr48"]
        .as_str()
        .is_some_and(|x| b["macAddr48"].as_str().is_some_and(|y| mac(x) == mac(y)));
    v4 || v6 || mac48
}

impl Bindings {
    /// Store a new binding under `id`; returns the IDs of those it
    /// replaced.
    pub fn create(&mut self, id: String, binding: Value) -> Vec<String> {
        let replaced: Vec<String> = self
            .by_id
            .iter()
            .filter(|(_, s)| same_address(&s.binding, &binding))
            .map(|(id, _)| id.clone())
            .collect();
        for r in &replaced {
            self.by_id.remove(r);
        }
        self.next += 1;
        self.by_id.insert(
            id,
            Stored {
                seq: self.next,
                binding,
            },
        );
        replaced
    }

    /// The newest binding matching `query`.
    pub fn find(&self, query: &Query) -> Option<(&str, &Value)> {
        self.by_id
            .iter()
            .filter(|(_, s)| query.matches(&s.binding))
            .max_by_key(|(_, s)| s.seq)
            .map(|(id, s)| (id.as_str(), &s.binding))
    }

    pub fn get(&self, id: &str) -> Option<&Value> {
        self.by_id.get(id).map(|s| &s.binding)
    }

    pub fn remove(&mut self, id: &str) -> Option<Value> {
        self.by_id.remove(id).map(|s| s.binding)
    }

    pub fn replace(&mut self, id: &str, binding: Value) {
        if let Some(s) = self.by_id.get_mut(id) {
            s.binding = binding;
        }
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
}

/// Apply a JSON merge patch (RFC 7396) of top-level fields: `null`
/// removes a field.
pub fn merge(binding: &mut Value, patch: &Map<String, Value>) {
    let Some(target) = binding.as_object_mut() else { return };
    for (k, v) in patch {
        if v.is_null() {
            target.remove(k);
        } else {
            target.insert(k.clone(), v.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn binding(ip: &str, supi: &str) -> Value {
        json!({ "supi": supi, "ipv4Addr": ip, "dnn": "internet", "snssai": { "sst": 1 }, "pcfId": "p" })
    }

    #[test]
    fn framed_routes() {
        let mut b = Bindings::default();
        let mut framed = binding("10.45.0.2", "imsi-1");
        framed["ipv4FrameRouteList"] = json!(["198.51.100.0/24"]);
        framed["ipv6FrameRouteList"] = json!(["2001:db8:100::/48"]);
        b.create("1".into(), framed);
        let find = |q: Query| b.find(&q).map(|(id, _)| id.to_string());
        let by4 = |a: &str| Query {
            ipv4_addr: Some(a.parse().unwrap()),
            ..Default::default()
        };
        assert_eq!(find(by4("198.51.100.77")).as_deref(), Some("1"));
        assert_eq!(find(by4("198.51.101.1")), None);
        let by6 = Query {
            ipv6_prefix: Some("2001:db8:100:5::1/128".into()),
            ..Default::default()
        };
        assert_eq!(find(by6).as_deref(), Some("1"));
        assert!(ipv4_contains("0.0.0.0/0", "192.0.2.1".parse().unwrap()));
        assert!(!ipv4_contains("192.0.2.0/33", "192.0.2.1".parse().unwrap()));
    }

    #[test]
    fn queries() {
        let mut b = Bindings::default();
        b.create("1".into(), binding("10.45.0.2", "imsi-1"));
        b.create(
            "2".into(),
            json!({ "supi": "imsi-2", "ipv6Prefix": "2001:db8:1:2::/64", "macAddr48": "00-11-22-33-44-55",
                    "dnn": "ims", "snssai": { "sst": 1, "sd": "00000A" } }),
        );
        let find = |q: Query| b.find(&q).map(|(id, _)| id.to_string());
        let ip = |s: &str| Some(s.parse().unwrap());
        assert_eq!(
            find(Query {
                ipv4_addr: ip("10.45.0.2"),
                ..Default::default()
            })
            .as_deref(),
            Some("1")
        );
        assert_eq!(
            find(Query {
                ipv4_addr: ip("10.45.0.2"),
                dnn: Some("INTERNET".into()),
                ..Default::default()
            })
            .as_deref(),
            Some("1")
        );
        assert_eq!(
            find(Query {
                ipv4_addr: ip("10.45.0.2"),
                dnn: Some("ims".into()),
                ..Default::default()
            }),
            None
        );
        assert_eq!(
            find(Query {
                ipv4_addr: ip("10.45.0.3"),
                ..Default::default()
            }),
            None
        );
        assert_eq!(
            find(Query {
                ipv6_prefix: Some("2001:db8:1:2::abcd/128".into()),
                ..Default::default()
            })
            .as_deref(),
            Some("2"),
            "an address in the prefix"
        );
        assert_eq!(
            find(Query {
                ipv6_prefix: Some("2001:db8:1:3::1".into()),
                ..Default::default()
            }),
            None
        );
        assert_eq!(
            find(Query {
                mac_addr48: Some("00-11-22-33-44-55".into()),
                snssai: Some(json!({ "sst": 1, "sd": "00000a" })),
                ..Default::default()
            })
            .as_deref(),
            Some("2")
        );
        assert_eq!(
            find(Query {
                supi: Some("imsi-1".into()),
                ..Default::default()
            })
            .as_deref(),
            Some("1")
        );
    }

    #[test]
    fn same_address_replaces() {
        let mut b = Bindings::default();
        assert!(b.create("1".into(), binding("10.45.0.2", "imsi-1")).is_empty());
        assert!(b.create("2".into(), binding("10.45.0.3", "imsi-2")).is_empty());
        assert_eq!(b.create("3".into(), binding("10.45.0.2", "imsi-3")), ["1"]);
        assert_eq!(b.len(), 2);
        let q = Query {
            ipv4_addr: Some("10.45.0.2".parse().unwrap()),
            ..Default::default()
        };
        assert_eq!(b.find(&q).unwrap().1["supi"], "imsi-3");
    }

    #[test]
    fn merging() {
        let mut v = binding("10.45.0.2", "imsi-1");
        let patch = json!({ "ipv4Addr": "10.45.0.9", "pcfId": null });
        merge(&mut v, patch.as_object().unwrap());
        assert_eq!(v["ipv4Addr"], "10.45.0.9");
        assert!(v.get("pcfId").is_none());
        assert!(has_address(&v));
        assert!(!has_address(&json!({ "dnn": "internet" })));
    }
}
