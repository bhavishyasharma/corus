//! Topology hiding (TS 33.501 §5.9.3.2: "limiting the internal topology
//! information visible to external parties"; TS 23.003 §28.5.2): partners
//! see this PLMN's NFs by names that say nothing of them, and no
//! addresses.
//!
//! A hidden name is the NF's own, and its port, sealed with the SEPP's key
//! and spelled in base32 under the PLMN's domain: `nf-<token>.5gc.mnc….mcc….
//! 3gppnetwork.org`. It carries what it hides, so the SEPP keeps no state:
//! it is good after a restart, and at every SEPP with the key.
//!
//! An NF's hidden name is always the same, since consumers keep
//! connections, tokens and bindings by it: the seal's IV is a MAC of what
//! is sealed (as in RFC 5297's SIV mode), cut to 80 bits to keep names
//! short. That two messages are about the same NF is so not hidden.

use std::sync::LazyLock;

use aes::Aes256;
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};
use data_encoding::{Encoding, HEXLOWER_PERMISSIVE, Specification};
use hmac::{Hmac, Mac};
use http::HeaderMap;
use serde_json::Value;
use sha2::Sha256;

use corus_sbi::interconnect::PlmnDomain;

use crate::rename::{Names, Root};

const PREFIX: &str = "nf-";
const IV: usize = 10;
/// The longest DNS label.
const LABEL: usize = 63;

/// Base32 (RFC 4648) in lower case, without padding: hostname characters.
static BASE32: LazyLock<Encoding> = LazyLock::new(|| {
    let mut spec = Specification::new();
    spec.symbols.push_str("abcdefghijklmnopqrstuvwxyz234567");
    spec.encoding().expect("base32 alphabet")
});

pub struct Hiding {
    mac_key: [u8; 32],
    key: [u8; 32],
    plmns: Vec<PlmnDomain>,
    /// Names, and domains, that partners see as they are.
    visible: Vec<String>,
}

impl std::fmt::Debug for Hiding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hiding")
            .field("visible", &self.visible)
            .finish_non_exhaustive()
    }
}

fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// Whether `host` is `domain` or under it.
fn is_in(host: &str, domain: &str) -> bool {
    host.strip_suffix(domain)
        .is_some_and(|h| h.is_empty() || h.ends_with('.'))
}

/// The domain of a PLMN's 5GC (TS 23.003 §28.2).
fn domain(plmn: &PlmnDomain) -> String {
    format!("5gc.{plmn}.3gppnetwork.org")
}

impl Hiding {
    /// With `key`, 64 hexadecimal digits. The SEPP itself (`fqdn`), and the
    /// NRF and NSSF, whose names partners make themselves (TS 23.003
    /// §28.3.2.3, §28.3.2.4), are visible, besides `visible`.
    pub fn new(key: &str, fqdn: &str, plmns: Vec<PlmnDomain>, visible: &[String]) -> Result<Self, String> {
        let key = HEXLOWER_PERMISSIVE
            .decode(key.trim().as_bytes())
            .ok()
            .filter(|k| k.len() == 32)
            .ok_or("the topology hiding key is 64 hexadecimal digits (256 bits)")?;
        let mut visible: Vec<String> = visible.iter().map(|v| v.to_ascii_lowercase()).collect();
        visible.push(fqdn.to_ascii_lowercase());
        for plmn in &plmns {
            visible.extend(["nrf", "nssf"].map(|nf| format!("{nf}.{}", domain(plmn))));
        }
        Ok(Hiding {
            mac_key: mac(&key, &[b"iv"]),
            key: mac(&key, &[b"encryption"]),
            plmns,
            visible,
        })
    }

    pub fn is_visible(&self, host: &str) -> bool {
        self.visible.iter().any(|v| is_in(host, v))
    }

    fn crypt(&self, iv: &[u8], data: &mut [u8]) {
        let mut block = [0u8; 16];
        block[..IV].copy_from_slice(iv);
        Ctr128BE::<Aes256>::new(&self.key.into(), &block.into()).apply_keystream(data);
    }

    /// `root`'s hidden name. The scheme stays: it says nothing of the NF.
    fn hide(&self, root: &Root) -> Option<Root> {
        let plmn = PlmnDomain::of_fqdn(&root.host).filter(|p| self.plmns.contains(p))?;
        if self.is_visible(&root.host) || self.open(root).is_some() {
            return None;
        }
        // The port, 0 for the default; and the name, without its domain if
        // that is the 5GC's.
        let domain = domain(&plmn);
        let name = root.host.strip_suffix(&format!(".{domain}")).unwrap_or(&root.host);
        let mut data = root.port.unwrap_or(0).to_be_bytes().to_vec();
        data.extend(name.as_bytes());
        let iv = mac(&self.mac_key, &[domain.as_bytes(), &data]);
        let mut token = iv[..IV].to_vec();
        self.crypt(&iv[..IV], &mut data);
        token.extend(data);
        let text = format!("{PREFIX}{}", BASE32.encode(&token));
        let labels: Vec<&str> = text
            .as_bytes()
            .chunks(LABEL)
            .filter_map(|c| std::str::from_utf8(c).ok())
            .collect();
        let host = format!("{}.{domain}", labels.join("."));
        if host.len() > 253 {
            tracing::warn!(host = %root.host, "the name is too long to be hidden");
            return None;
        }
        Some(Root::new(root.https, &host, None))
    }

    /// The NF of a hidden name: one this key made.
    pub fn open(&self, root: &Root) -> Option<Root> {
        let plmn = PlmnDomain::of_fqdn(&root.host).filter(|p| self.plmns.contains(p))?;
        let domain = domain(&plmn);
        let token = root.host.strip_suffix(&format!(".{domain}"))?.strip_prefix(PREFIX)?;
        let mut token = BASE32.decode(token.replace('.', "").as_bytes()).ok()?;
        if token.len() < IV + 2 {
            return None;
        }
        let mut data = token.split_off(IV);
        self.crypt(&token, &mut data);
        let expected = mac(&self.mac_key, &[domain.as_bytes(), &data]);
        // In constant time, so that a partner cannot find one by trying.
        if !bool::from(subtle::ConstantTimeEq::ct_eq(&expected[..IV], &token[..])) {
            return None;
        }
        let (port, name) = data.split_at(2);
        let port = u16::from_be_bytes([port[0], port[1]]);
        let name = std::str::from_utf8(name).ok()?;
        let host = if PlmnDomain::of_fqdn(name).is_some() {
            name.to_string()
        } else {
            format!("{name}.{domain}")
        };
        Some(Root::new(root.https, &host, Some(port).filter(|p| *p != 0)))
    }

    /// This PLMN's names to hidden ones, in what partners get.
    pub fn hider(&self) -> Hider<'_> {
        Hider(self)
    }

    /// Hidden names to this PLMN's, in what its NFs get.
    pub fn opener(&self) -> Opener<'_> {
        Opener(self)
    }
}

#[derive(Debug)]
pub struct Hider<'a>(&'a Hiding);

impl Names for Hider<'_> {
    fn rename(&self, root: &Root) -> Option<Root> {
        self.0.hide(root)
    }

    fn drops_addresses(&self) -> bool {
        true
    }
}

#[derive(Debug)]
pub struct Opener<'a>(&'a Hiding);

impl Names for Opener<'_> {
    fn rename(&self, root: &Root) -> Option<Root> {
        self.0.open(root)
    }
}

/// `Server` and `User-Agent` (TS 29.500 §5.2.2.2) start with an NF's type,
/// and then name it by its instance ID, which says nothing, or its FQDN.
fn product(value: &str) -> Option<&str> {
    let (nf_type, name) = value.split_once('-')?;
    (nf_type != "SEPP" && name.contains('.')).then_some(nf_type)
}

/// The value of a header of a message to a partner: as it is, another, or
/// (`None`) none, since it tells of this PLMN's proxies.
pub fn header(name: &str, value: &str) -> Option<String> {
    match name {
        "forwarded" | "x-forwarded-for" | "x-forwarded-host" | "x-forwarded-proto" => None,
        // "If topology hiding is applied within the network, entities in
        // Via header may be replaced at domain borders" (TS 29.500
        // §6.10.10.3). The SEPPs' stay, against loops.
        "via" => {
            let seen: Vec<&str> = value
                .split(',')
                .map(str::trim)
                .filter(|hop| hop.split_whitespace().nth(1).is_some_and(|by| by.starts_with("SEPP-")))
                .collect();
            (!seen.is_empty()).then(|| seen.join(", "))
        }
        "server" | "user-agent" => Some(product(value).unwrap_or(value).to_string()),
        _ => Some(value.to_string()),
    }
}

/// [`header`], of all of an answer's.
pub fn headers(headers: &mut HeaderMap) {
    let mut out = HeaderMap::with_capacity(headers.len());
    for (name, value) in headers.iter() {
        let value = match value.to_str() {
            Ok(text) => header(name.as_str(), text).and_then(|v| v.parse().ok()),
            Err(_) => Some(value.clone()),
        };
        if let Some(value) = value {
            out.append(name.clone(), value);
        }
    }
    *headers = out;
}

/// An error's free text, which may name hosts, is not for partners; its
/// `cause` is.
pub fn problem(content_type: &str, body: &[u8]) -> Option<Vec<u8>> {
    if !content_type.starts_with("application/problem+json") {
        return None;
    }
    let mut problem: Value = serde_json::from_slice(body).ok()?;
    let object = problem.as_object_mut()?;
    let detail = object.remove("detail");
    let instance = object.remove("instance");
    if detail.is_none() && instance.is_none() {
        return None;
    }
    tracing::debug!(?detail, ?instance, "not told to the partner");
    Some(problem.to_string().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOMAIN: &str = "5gc.mnc070.mcc999.3gppnetwork.org";

    fn hiding(key: &str, visible: &[String]) -> Hiding {
        let plmns = vec![PlmnDomain::new("999", "70").unwrap()];
        Hiding::new(key, &format!("sepp.{DOMAIN}"), plmns, visible).unwrap()
    }

    #[test]
    fn hidden_names_open_again() {
        let h = hiding(&"ab".repeat(32), &[format!("amf.{DOMAIN}")]);
        for root in [
            Root::new(true, &format!("smf-0.{DOMAIN}"), None),
            Root::new(false, &format!("smf-0.{DOMAIN}"), Some(7777)),
            Root::new(true, "smf.cluster-1.mnc070.mcc999.3gppnetwork.org", Some(8443)),
            Root::new(true, &format!("{}.{}.{DOMAIN}", "x".repeat(60), "y".repeat(20)), None),
        ] {
            let hidden = h.hide(&root).unwrap();
            assert!(
                hidden.host.starts_with(PREFIX) && hidden.host.ends_with(DOMAIN),
                "{hidden}"
            );
            assert!(!hidden.host.contains("smf") && hidden.port.is_none(), "{hidden}");
            assert!(corus_sbi::nrf::is_fqdn(&hidden.host), "{hidden}");
            assert_eq!(h.hide(&root).unwrap(), hidden, "always the same");
            assert_eq!(h.open(&hidden), Some(root.clone()));
            assert_eq!(h.hide(&hidden), None, "once");
            // Another key's, or a changed one, is none.
            assert_eq!(hiding(&"cd".repeat(32), &[]).open(&hidden), None);
            let at = PREFIX.len();
            let other = if &hidden.host[at..=at] == "a" { "b" } else { "a" };
            let changed = format!("{PREFIX}{other}{}", &hidden.host[at + 1..]);
            assert_eq!(h.open(&Root::new(true, &changed, None)), None);
        }
        // Short enough to be a label of a partner's telescopic FQDN.
        let hidden = h
            .hide(&Root::new(true, &format!("smf-0.{DOMAIN}"), Some(8443)))
            .unwrap();
        assert!(crate::telescopic::label(&hidden).is_some(), "{hidden}");
        for same in ["nrf", "nssf", "sepp", "1.set.amf", "amf"] {
            assert_eq!(
                h.hide(&Root::new(true, &format!("{same}.{DOMAIN}"), None)),
                None,
                "{same}"
            );
        }
        for not_ours in ["smf.5gc.mnc071.mcc999.3gppnetwork.org", "example.org", "10.0.0.1"] {
            assert_eq!(h.hide(&Root::new(true, not_ours, None)), None);
        }
        assert_eq!(h.open(&Root::new(true, &format!("nf-aa.{DOMAIN}"), None)), None);
        assert!(Hiding::new("abcd", "", Vec::new(), &[]).is_err());
    }

    #[test]
    fn headers_say_nothing_of_proxies() {
        let id = "UDM-54804518-4191-46b3-955c-ac631f953ed8";
        for (name, value, expected) in [
            ("via", "2.0 SCP-scp.example.org", None),
            (
                "via",
                "2.0 SEPP-a.org, 2.0 SCP-scp.org,2.0 SEPP-b.org",
                Some("2.0 SEPP-a.org, 2.0 SEPP-b.org"),
            ),
            ("server", "SCP-scp.example.org", Some("SCP")),
            ("server", "SEPP-sepp.example.org", Some("SEPP-sepp.example.org")),
            ("server", id, Some(id)),
            ("user-agent", "AMF-amf-0.example.org", Some("AMF")),
            ("user-agent", "reqwest/0.13", Some("reqwest/0.13")),
            ("x-forwarded-for", "10.0.0.1", None),
            ("etag", "\"a-b.c\"", Some("\"a-b.c\"")),
        ] {
            assert_eq!(header(name, value).as_deref(), expected, "{name}: {value}");
        }
    }

    #[test]
    fn errors_keep_their_cause_only() {
        let body = br#"{"status":504,"cause":"X","detail":"udr-0.internal: refused","instance":"/x"}"#;
        let body = problem("application/problem+json; charset=utf-8", body).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            serde_json::json!({ "status": 504, "cause": "X" })
        );
        assert_eq!(problem("application/json", b"{\"detail\":1}"), None);
    }
}
