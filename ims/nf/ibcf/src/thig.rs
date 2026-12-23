//! Topology hiding (THIG, TS 24.229 §5.10.4).
//!
//! What leaves the home network has the home network's entries in Via,
//! Record-Route and Route replaced by tokens (§5.10.4.2): each run of
//! consecutive entries becomes one entry (step 3), in order (step 2),
//! whose host is the run sealed with AES-256-GCM and spelled in base32
//! under the network's name, so that the IBCF knows its own tokens again
//! (step 4), with `tokenized-by` (step 5). A Route token follows the
//! IBCF's own Route (step 7); a Via token, the IBCF's own Via, which the
//! proxy adds (step 8). What comes in has the tokens opened again
//! (§5.10.4.3). The tokens carry what they hide, so the IBCF keeps no
//! state for them (§5.10.4.1 NOTE 2).
//!
//! An entry is the home network's if its host is a home address (as the
//! IBCF tells them from its peers') or in one of the configured domains,
//! or, for a Via, if its `received` address is a home address (a sender
//! listening on every address names no address of its own, but the
//! next hop recorded where it came from); and it is not the IBCF's own:
//! that stays in the clear. A route set is
//! made from Record-Route, so Route and Record-Route tokens open as each
//! other; a Via token opens only as a Via. A callee's route set is the
//! Record-Route as it is, a caller's the Record-Route reversed (RFC 3261
//! §12.1.1, §12.1.2), so a run hidden in a response, whose Record-Route
//! makes the caller's route set, is sealed reversed: it opens in a Route
//! in the order the run is to be followed.
//!
//! Path and Service-Route pass only in REGISTER and its responses, which
//! the IBCF does not take (no roaming through it).

use std::net::IpAddr;
use std::sync::LazyLock;

use corus_sip::header::same_name;
use corus_sip::{Headers, Host, NameAddr, Uri, Via};
use data_encoding::{Encoding, HEXLOWER_PERMISSIVE, Specification};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};

use crate::config;

/// The headers hidden.
pub const HIDDEN: [&str; 3] = ["Via", "Record-Route", "Route"];

/// The first label of a token's hostname starts with this.
const PREFIX: &str = "thig-";

/// The longest DNS label.
const LABEL: usize = 63;

/// Base32 (RFC 4648) in lower case, without padding: hostname
/// characters.
static BASE32: LazyLock<Encoding> = LazyLock::new(|| {
    let mut spec = Specification::new();
    spec.symbols.push_str("abcdefghijklmnopqrstuvwxyz234567");
    spec.encoding().expect("base32 alphabet")
});

#[derive(Debug)]
pub struct Thig {
    network: String,
    domains: Vec<String>,
    key: LessSafeKey,
    rng: SystemRandom,
}

/// A list entry of a hidden header: its host, and as a URI to tell the
/// IBCF's own.
struct Entry {
    host: Host,
    uri: Uri,
    /// A Via's transport.
    transport: Option<String>,
    /// A Via's `received` address.
    received: Option<IpAddr>,
}

fn entry(header: &str, value: &str) -> Option<Entry> {
    if same_name(header, "Via") {
        let via = Via::parse(value).ok()?;
        let port = via.port.map(|p| format!(":{p}")).unwrap_or_default();
        let uri = Uri::parse(&format!("sip:{}{port}", via.host)).ok()?;
        let received = via.received().and_then(|r| r.parse().ok());
        Some(Entry {
            host: via.host,
            uri,
            transport: Some(via.transport),
            received,
        })
    } else {
        let uri = NameAddr::parse(value).ok()?.uri;
        let host = uri.as_sip()?.host.clone();
        Some(Entry {
            host,
            uri,
            transport: None,
            received: None,
        })
    }
}

/// The associated data a token is sealed with: what it may stand in.
fn class(header: &str) -> &'static [u8] {
    if same_name(header, "Via") { b"via" } else { b"route" }
}

fn domain_name(s: &str) -> bool {
    !s.is_empty()
        && s.split('.')
            .all(|l| !l.is_empty() && l.len() <= LABEL && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

impl Thig {
    pub fn new(config: &config::Thig) -> Result<Thig, String> {
        let network = config.network.trim().trim_end_matches('.').to_ascii_lowercase();
        if !domain_name(&network) {
            return Err(format!("network: {} is not a domain name", config.network));
        }
        let domains = config
            .domains
            .iter()
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
            .collect::<Vec<_>>();
        if let Some(d) = domains.iter().find(|d| !domain_name(d)) {
            return Err(format!("domains: {d} is not a domain name"));
        }
        let key = HEXLOWER_PERMISSIVE
            .decode(config.key.trim().as_bytes())
            .map_err(|_| "key: not hexadecimal".to_string())?;
        if key.len() != 32 {
            return Err("key: 64 hexadecimal digits (256 bits) are needed".into());
        }
        let key = UnboundKey::new(&AES_256_GCM, &key).map_err(|_| "key: not an AES-256 key".to_string())?;
        Ok(Thig {
            network,
            domains,
            key: LessSafeKey::new(key),
            rng: SystemRandom::new(),
        })
    }

    /// Whether `host` is the home network's.
    fn home_host(&self, host: &Host, home: &dyn Fn(IpAddr) -> bool) -> bool {
        match host {
            Host::V4(a) => home(IpAddr::V4(*a)),
            Host::V6(a) => home(IpAddr::V6(*a)),
            Host::Name(n) => {
                let n = n.to_ascii_lowercase();
                self.domains.iter().any(|d| n == *d || n.ends_with(&format!(".{d}")))
            }
        }
    }

    /// Whether `host` looks like one of this network's tokens.
    fn is_token(&self, host: &Host) -> bool {
        let Host::Name(n) = host else {
            return false;
        };
        let n = n.to_ascii_lowercase();
        n.starts_with(PREFIX) && n.ends_with(&format!(".{}", self.network))
    }

    /// The hostname of `plain` sealed for `header`.
    fn seal(&self, header: &str, plain: &str) -> Option<String> {
        let mut nonce = [0u8; NONCE_LEN];
        self.rng.fill(&mut nonce).ok()?;
        let mut data = plain.as_bytes().to_vec();
        self.key
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(class(header)), &mut data)
            .ok()?;
        let mut sealed = nonce.to_vec();
        sealed.extend(data);
        let text = format!("{PREFIX}{}", BASE32.encode(&sealed));
        // Base32 and the prefix are ASCII: every chunk is a str.
        let labels: Vec<&str> = text
            .as_bytes()
            .chunks(LABEL)
            .filter_map(|c| std::str::from_utf8(c).ok())
            .collect();
        Some(format!("{}.{}", labels.join("."), self.network))
    }

    /// What the token `host` hides, if it is one of this network's for
    /// `header`.
    fn open(&self, header: &str, host: &Host) -> Option<String> {
        let Host::Name(n) = host else {
            return None;
        };
        let n = n.to_ascii_lowercase();
        let token = n
            .strip_suffix(&self.network)?
            .strip_suffix('.')?
            .strip_prefix(PREFIX)?
            .replace('.', "");
        let sealed = BASE32.decode(token.as_bytes()).ok()?;
        if sealed.len() < NONCE_LEN {
            return None;
        }
        let (nonce, data) = sealed.split_at(NONCE_LEN);
        let mut data = data.to_vec();
        let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(class(header)), &mut data)
            .ok()?;
        String::from_utf8(plain.to_vec()).ok()
    }

    /// Hides the home network's entries in what leaves it (§5.10.4.2):
    /// a request's, or a response's if `response`. `home` tells the home
    /// network's addresses, `is_me` the IBCF's own entries; `me` is its
    /// own Route.
    pub fn hide(
        &self,
        headers: &mut Headers,
        response: bool,
        home: &dyn Fn(IpAddr) -> bool,
        is_me: &dyn Fn(&Uri) -> bool,
        me: &NameAddr,
    ) {
        for name in HIDDEN {
            let reversed = response && same_name(name, "Record-Route");
            let entries: Vec<String> = headers.list(name).map(str::to_string).collect();
            if entries.is_empty() {
                continue;
            }
            let mut out: Vec<String> = Vec::with_capacity(entries.len());
            let mut run: Vec<String> = Vec::new();
            let mut transport = None;
            let mut changed = false;
            let mut flush = |run: &mut Vec<String>, transport: &mut Option<String>, out: &mut Vec<String>| {
                if run.is_empty() {
                    return;
                }
                let mut sealed = run.clone();
                if reversed {
                    sealed.reverse();
                }
                let Some(host) = self.seal(name, &sealed.join(", ")) else {
                    tracing::warn!(
                        header = name,
                        "a token could not be made; the entries are left as they are"
                    );
                    out.append(run);
                    return;
                };
                let token = if same_name(name, "Via") {
                    let transport = transport.take().unwrap_or_else(|| "UDP".into());
                    format!("SIP/2.0/{transport} {host};tokenized-by={}", self.network)
                } else {
                    if same_name(name, "Route")
                        && out.last().is_none_or(|e| entry(name, e).is_none_or(|e| !is_me(&e.uri)))
                    {
                        out.push(me.to_string());
                    }
                    format!("<sip:{host};lr>;tokenized-by={}", self.network)
                };
                out.push(token);
                run.clear();
                changed = true;
            };
            for value in entries {
                let hidden = entry(name, &value).filter(|e| {
                    (self.home_host(&e.host, home) || e.received.is_some_and(home))
                        && !self.is_token(&e.host)
                        && !is_me(&e.uri)
                });
                match hidden {
                    Some(e) => {
                        if run.is_empty() {
                            transport = e.transport;
                        }
                        run.push(value);
                    }
                    None => {
                        flush(&mut run, &mut transport, &mut out);
                        out.push(value);
                    }
                }
            }
            flush(&mut run, &mut transport, &mut out);
            if changed {
                headers.set(name, out.join(", "));
            }
        }
    }

    /// Opens this network's tokens in what comes in (§5.10.4.3).
    pub fn reveal(&self, headers: &mut Headers) {
        for name in HIDDEN {
            let mut changed = false;
            let out: Vec<String> = headers
                .list(name)
                .map(|value| {
                    let Some(e) = entry(name, value).filter(|e| self.is_token(&e.host)) else {
                        return value.to_string();
                    };
                    match self.open(name, &e.host) {
                        Some(plain) => {
                            changed = true;
                            plain
                        }
                        None => {
                            tracing::debug!(header = name, "a token that does not open; left as it is");
                            value.to_string()
                        }
                    }
                })
                .collect();
            if changed {
                headers.set(name, out.join(", "));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use corus_cscf::trust::TrustDomain;

    fn thig() -> Thig {
        Thig::new(&config::Thig {
            network: "home1.net".into(),
            domains: vec!["home1.net".into()],
            key: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".into(),
        })
        .unwrap()
    }

    fn me() -> NameAddr {
        NameAddr::parse("<sip:ibcf1.home1.net;lr>").unwrap()
    }

    fn is_me(uri: &Uri) -> bool {
        uri.as_sip().is_some_and(|u| u.host.to_string() == "ibcf1.home1.net")
    }

    #[test]
    fn runs_become_tokens_and_open_again() {
        let t = thig();
        let home = TrustDomain::parse(&["10.0.0.0/8"]).unwrap();
        let mut h = Headers::default();
        h.push(
            "Via",
            "SIP/2.0/UDP scscf1.home1.net;branch=z9hG4bK2, SIP/2.0/UDP 10.1.1.1:5060;branch=z9hG4bK1",
        );
        h.push("Via", "SIP/2.0/UDP [5555::aaa:bbb:ccc:ddd];branch=z9hG4bK0");
        h.push(
            "Record-Route",
            "<sip:scscf1.home1.net;lr>, <sip:as1.foreign.net;lr>, <sip:scscf1.home1.net;lr>, <sip:pcscf1.home1.net;lr>",
        );
        let before = h.clone();
        t.hide(&mut h, false, &|ip| home.trusts(ip), &is_me, &me());

        // Consecutive entries, across header lines, make one token; the
        // UE's stays (NOTE 3).
        let vias: Vec<&str> = h.list("Via").collect();
        assert_eq!(vias.len(), 2);
        assert!(vias[0].starts_with("SIP/2.0/UDP thig-"));
        assert!(vias[0].ends_with(".home1.net;tokenized-by=home1.net"));
        assert!(vias[1].contains("5555::aaa"));
        // Runs that are not consecutive make separate tokens (NOTE 4).
        let rr: Vec<&str> = h.list("Record-Route").collect();
        assert_eq!(rr.len(), 3);
        assert_eq!(rr[1], "<sip:as1.foreign.net;lr>");
        assert!(!h.get("Record-Route").unwrap().contains("scscf1"));
        for label in rr[0].trim_start_matches("<sip:").split(';').next().unwrap().split('.') {
            assert!(label.len() <= LABEL);
        }

        t.reveal(&mut h);
        let flat = |h: &Headers, n| h.list(n).map(str::to_string).collect::<Vec<_>>();
        assert_eq!(flat(&h, "Via"), flat(&before, "Via"));
        assert_eq!(flat(&h, "Record-Route"), flat(&before, "Record-Route"));
    }

    #[test]
    fn the_ibcf_stays_in_the_clear_and_before_a_route_token() {
        let t = thig();
        let home = TrustDomain::default();
        let mut h = Headers::default();
        h.push(
            "Record-Route",
            "<sip:scscf1.home1.net;lr>, <sip:ibcf1.home1.net;lr>, <sip:as1.foreign.net;lr>",
        );
        h.push("Route", "<sip:as1.foreign.net;lr>, <sip:scscf1.home1.net;lr>");
        t.hide(&mut h, false, &|ip| home.trusts(ip), &is_me, &me());
        let rr: Vec<&str> = h.list("Record-Route").collect();
        assert!(rr[0].starts_with("<sip:thig-"));
        assert_eq!(rr[1], "<sip:ibcf1.home1.net;lr>");
        // A request that returns to the hiding network comes through the
        // IBCF (NOTE 5).
        let route: Vec<&str> = h.list("Route").collect();
        assert_eq!(route.len(), 3);
        assert_eq!(route[1], "<sip:ibcf1.home1.net;lr>");
        assert!(route[2].starts_with("<sip:thig-"));
    }

    #[test]
    fn tokens_open_only_where_they_may_stand() {
        let t = thig();
        let mut h = Headers::default();
        h.push("Record-Route", "<sip:scscf1.home1.net;lr>");
        t.hide(&mut h, false, &|_| false, &is_me, &me());
        let token = h.get("Record-Route").unwrap().to_string();

        // A Record-Route token comes back in a Route set, without its
        // tokenized-by.
        let mut route = Headers::default();
        route.push("Route", token.split(";tokenized-by").next().unwrap());
        t.reveal(&mut route);
        assert_eq!(route.get("Route"), Some("<sip:scscf1.home1.net;lr>"));

        // Not as a Via, nor under another key.
        let host = token.trim_start_matches("<sip:").split(';').next().unwrap().to_string();
        let mut via = Headers::default();
        via.push("Via", format!("SIP/2.0/UDP {host}"));
        t.reveal(&mut via);
        assert!(via.get("Via").unwrap().contains("thig-"));
        let other = Thig::new(&config::Thig {
            network: "home1.net".into(),
            domains: vec![],
            key: "ff".repeat(32),
        })
        .unwrap();
        let mut h2 = Headers::default();
        h2.push("Route", token.as_str());
        other.reveal(&mut h2);
        assert_eq!(h2.get("Route"), Some(token.as_str()));
    }

    /// A Via whose sender named no address of its own (it listens on
    /// every address) is the home network's by the address it came from.
    #[test]
    fn a_via_from_home_without_an_address() {
        let t = thig();
        let home = TrustDomain::parse(&["10.42.0.0/16"]).unwrap();
        let mut h = Headers::default();
        h.push(
            "Via",
            "SIP/2.0/UDP 0.0.0.0:5060;branch=z9hG4bK1;rport=5060;received=10.42.0.35, \
             SIP/2.0/UDP 0.0.0.0:5060;branch=z9hG4bK0;rport=5060;received=192.0.2.1",
        );
        t.hide(&mut h, false, &|ip| home.trusts(ip), &is_me, &me());
        let vias: Vec<&str> = h.list("Via").collect();
        assert_eq!(vias.len(), 2);
        assert!(vias[0].contains("tokenized-by="), "{vias:?}");
        assert!(vias[1].contains("192.0.2.1"), "{vias:?}");
    }

    /// A run hidden in a response's Record-Route opens, in the caller's
    /// Route, in the order the caller follows it: the Record-Route's
    /// reversed.
    #[test]
    fn a_callers_route_opens_in_its_order() {
        let t = thig();
        let mut h = Headers::default();
        h.push(
            "Record-Route",
            "<sip:pcscf1.home1.net;lr>, <sip:scscf1.home1.net;lr>, <sip:ibcf1.home1.net;lr>",
        );
        t.hide(&mut h, true, &|_| false, &is_me, &me());
        let rr: Vec<String> = h.list("Record-Route").map(str::to_string).collect();
        assert_eq!(rr.len(), 2);
        // The caller's route set: the Record-Route reversed.
        let mut route = Headers::default();
        for entry in rr.iter().rev() {
            route.push("Route", entry.split(";tokenized-by").next().unwrap());
        }
        t.reveal(&mut route);
        assert_eq!(
            route.list("Route").collect::<Vec<_>>(),
            [
                "<sip:ibcf1.home1.net;lr>",
                "<sip:scscf1.home1.net;lr>",
                "<sip:pcscf1.home1.net;lr>"
            ]
        );
    }

    #[test]
    fn keys_and_names_are_checked() {
        let bad = |network: &str, key: &str| {
            Thig::new(&config::Thig {
                network: network.into(),
                domains: vec![],
                key: key.into(),
            })
            .is_err()
        };
        assert!(bad("home1.net", "00"));
        assert!(bad("home1.net", &"zz".repeat(32)));
        assert!(bad("home 1.net", &"00".repeat(32)));
        assert!(!bad("home1.net", &"00".repeat(32)));
    }
}
