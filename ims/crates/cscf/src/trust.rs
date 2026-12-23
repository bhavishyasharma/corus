//! The trust domain (TS 24.229 §4.4, RFC 3325).
//!
//! Some headers are believed only from inside the trust domain: a CSCF
//! removes them from requests and responses that come from outside it,
//! and from those it sends outside it (TS 24.229 §4.4.2). Which peers are
//! inside is configured as address prefixes.

use std::net::IpAddr;

use corus_sip::Headers;
use corus_sip::ims::{P_ACCESS_NETWORK_INFO, P_ASSERTED_IDENTITY, P_CHARGING_FUNCTION_ADDRESSES, P_CHARGING_VECTOR};

/// Headers believed only from inside the trust domain, and never sent
/// out of it (TS 24.229 §4.4.2).
pub const TRUSTED_ONLY: &[&str] = &[
    P_ASSERTED_IDENTITY,
    "P-Asserted-Service",
    P_CHARGING_VECTOR,
    P_CHARGING_FUNCTION_ADDRESSES,
    "P-Profile-Key",
    "P-Served-User",
    "P-Private-Network-Indication",
    "P-Early-Media",
    "Restoration-Info",
    "Relayed-Charge",
    "Priority-Share",
    "Response-Source",
    "Attestation-Info",
    "Origination-Id",
];

/// Headers a UE may send that do not leave the trust domain: the network
/// learns the UE's location from them (TS 24.229 §4.4.2, §5.2.6.3).
pub const KEPT_INSIDE: &[&str] = &[P_ACCESS_NETWORK_INFO, "Cellular-Network-Info"];

/// The address prefixes of the trust domain.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustDomain {
    prefixes: Vec<(IpAddr, u8)>,
}

impl TrustDomain {
    /// Prefixes such as `10.0.0.0/8`, `2001:db8::/32` or a single
    /// address.
    pub fn parse<S: AsRef<str>>(prefixes: &[S]) -> Result<TrustDomain, String> {
        let mut out = Vec::new();
        for p in prefixes {
            let p = p.as_ref().trim();
            let (addr, len) = match p.split_once('/') {
                Some((a, l)) => (a, Some(l)),
                None => (p, None),
            };
            let addr: IpAddr = addr.parse().map_err(|_| format!("not an address prefix: {p}"))?;
            let max = if addr.is_ipv4() { 32 } else { 128 };
            let len = match len {
                Some(l) => l
                    .parse::<u8>()
                    .ok()
                    .filter(|l| *l <= max)
                    .ok_or_else(|| format!("not an address prefix: {p}"))?,
                None => max,
            };
            out.push((addr, len));
        }
        Ok(TrustDomain { prefixes: out })
    }

    /// Whether a peer at this address is inside the trust domain.
    pub fn trusts(&self, addr: IpAddr) -> bool {
        let addr = canonical(addr);
        self.prefixes.iter().any(|(net, len)| in_prefix(addr, *net, *len))
    }

    /// The length of the longest of its prefixes that holds this address,
    /// if any: to tell which of overlapping domains an address is in.
    pub fn longest_match(&self, addr: IpAddr) -> Option<u8> {
        let addr = canonical(addr);
        self.prefixes
            .iter()
            .filter(|(net, len)| in_prefix(addr, *net, *len))
            .map(|(_, len)| *len)
            .max()
    }
}

/// An IPv4-mapped IPv6 address as IPv4.
fn canonical(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(addr, IpAddr::V4),
        v4 => v4,
    }
}

fn in_prefix(addr: IpAddr, net: IpAddr, len: u8) -> bool {
    match (addr, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
            u32::from(a) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
            u128::from(a) & mask == u128::from(n) & mask
        }
        _ => false,
    }
}

/// Removes what a message from outside the trust domain may not assert.
pub fn strip_from_untrusted(headers: &mut Headers) {
    for name in TRUSTED_ONLY {
        headers.remove_all(name);
    }
}

/// Removes what may not leave the trust domain, before sending a message
/// out of it. P-Asserted-Identity goes too if the user asked for privacy
/// (`Privacy: id`, RFC 3325 §9.1); otherwise it stays, so that the
/// called party sees who calls.
pub fn strip_to_untrusted(headers: &mut Headers) {
    let privacy_id = headers
        .list("Privacy")
        .flat_map(|v| v.split(';'))
        .any(|p| p.trim().eq_ignore_ascii_case("id"));
    for name in TRUSTED_ONLY.iter().chain(KEPT_INSIDE) {
        if *name == P_ASSERTED_IDENTITY && !privacy_id {
            continue;
        }
        headers.remove_all(name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes() {
        let t = TrustDomain::parse(&["10.0.0.0/8", "192.0.2.7", "2001:db8::/32"]).unwrap();
        assert!(t.trusts("10.200.1.1".parse().unwrap()));
        assert!(t.trusts("::ffff:10.0.0.1".parse().unwrap()));
        assert!(t.trusts("192.0.2.7".parse().unwrap()));
        assert!(!t.trusts("192.0.2.8".parse().unwrap()));
        assert!(t.trusts("2001:db8:1::5".parse().unwrap()));
        assert!(!t.trusts("2001:db9::5".parse().unwrap()));
        assert!(
            TrustDomain::parse(&["0.0.0.0/0"])
                .unwrap()
                .trusts("8.8.8.8".parse().unwrap())
        );
        assert!(TrustDomain::parse(&["10.0.0.0/33"]).is_err());
        assert!(TrustDomain::parse(&["ims.example"]).is_err());
    }

    #[test]
    fn longest_match() {
        let t = TrustDomain::parse(&["10.42.0.0/16", "10.42.0.0/24", "10.0.0.0/8"]).unwrap();
        assert_eq!(t.longest_match("10.42.0.9".parse().unwrap()), Some(24));
        assert_eq!(t.longest_match("10.42.1.9".parse().unwrap()), Some(16));
        assert_eq!(t.longest_match("10.1.1.1".parse().unwrap()), Some(8));
        assert_eq!(t.longest_match("192.0.2.1".parse().unwrap()), None);
    }

    #[test]
    fn stripping() {
        let mut h = Headers::default();
        h.push(P_ASSERTED_IDENTITY, "<sip:alice@ims.example>");
        h.push(P_CHARGING_VECTOR, "icid-value=1");
        h.push(P_ACCESS_NETWORK_INFO, "3GPP-NR-FDD;nrcgi=1");
        h.push("Contact", "<sip:alice@192.0.2.1>");
        let mut from = h.clone();
        strip_from_untrusted(&mut from);
        assert!(!from.contains(P_ASSERTED_IDENTITY) && !from.contains(P_CHARGING_VECTOR));
        assert!(from.contains(P_ACCESS_NETWORK_INFO));

        let mut to = h.clone();
        strip_to_untrusted(&mut to);
        assert!(to.contains(P_ASSERTED_IDENTITY) && !to.contains(P_ACCESS_NETWORK_INFO));
        assert!(to.contains("Contact"));
        h.push("Privacy", "id");
        strip_to_untrusted(&mut h);
        assert!(!h.contains(P_ASSERTED_IDENTITY));
    }
}
