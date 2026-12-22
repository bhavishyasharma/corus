//! The headers IMS adds to SIP (TS 24.229 §7.2, §7.2A).
//!
//! Path (RFC 3327), Service-Route (RFC 3608), P-Asserted-Identity and
//! P-Preferred-Identity (RFC 3325) and P-Associated-URI (RFC 7315) are
//! lists of name-addrs: read them with `name_addrs` on the message. This
//! module holds the others: P-Charging-Vector, P-Charging-Function-
//! Addresses, P-Visited-Network-ID and P-Access-Network-Info (RFC 7315,
//! TS 24.229 §7.2A.4, §7.2A.5), and the option tags and Expires.

use std::fmt;

use crate::header::Headers;
use crate::scan::{Params, header_params, is_token, quote, quoted_string, split_top, trim};
use crate::typed::digits;
use crate::{Error, Result};

pub const PATH: &str = "Path";
pub const SERVICE_ROUTE: &str = "Service-Route";
pub const P_ASSERTED_IDENTITY: &str = "P-Asserted-Identity";
pub const P_PREFERRED_IDENTITY: &str = "P-Preferred-Identity";
pub const P_ASSOCIATED_URI: &str = "P-Associated-URI";
pub const P_CALLED_PARTY_ID: &str = "P-Called-Party-ID";
/// RFC 5502: the user an S-CSCF serves a request to an AS for, with
/// `sescase` and `regstate`, or TS 24.229's `orig-cdiv`.
pub const P_SERVED_USER: &str = "P-Served-User";
/// TS 24.229 §7.2.11: `noresponse` in a 408 or 504, or the IMSI in an
/// INVITE, for P-CSCF restoration.
pub const RESTORATION_INFO: &str = "Restoration-Info";
pub const P_CHARGING_VECTOR: &str = "P-Charging-Vector";
pub const P_CHARGING_FUNCTION_ADDRESSES: &str = "P-Charging-Function-Addresses";
pub const P_VISITED_NETWORK_ID: &str = "P-Visited-Network-ID";
pub const P_ACCESS_NETWORK_INFO: &str = "P-Access-Network-Info";
pub const SECURITY_CLIENT: &str = "Security-Client";
pub const SECURITY_SERVER: &str = "Security-Server";
pub const SECURITY_VERIFY: &str = "Security-Verify";

/// Parameters written without a leading `;`: `a=1; b=2`.
fn bare_params(s: &str) -> Result<Params> {
    let s = trim(s);
    if s.is_empty() {
        return Ok(Params::default());
    }
    header_params(&format!(";{s}"))
}

fn write_bare(f: &mut fmt::Formatter<'_>, params: &Params) -> fmt::Result {
    let text = params.to_string();
    f.write_str(text.strip_prefix(';').unwrap_or(&text))
}

/// A parameter value as text: a quoted string unquoted, else as written.
fn unquoted(v: &str) -> String {
    match quoted_string(v) {
        Ok((s, rest)) if trim(rest).is_empty() => s,
        _ => v.to_owned(),
    }
}

/// P-Charging-Vector (RFC 7315 §5.6, TS 24.229 §7.2A.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChargingVector {
    /// Every parameter, in order, `icid-value` first.
    pub params: Params,
}

impl ChargingVector {
    /// A new vector with a fresh `icid-value` and `icid-generated-at`.
    pub fn new(generated_at: &str) -> ChargingVector {
        let mut params = Params::default();
        params.set("icid-value", Some(&new_icid()));
        params.set("icid-generated-at", Some(generated_at));
        ChargingVector { params }
    }

    pub fn parse(s: &str) -> Result<ChargingVector> {
        let params = bare_params(s)?;
        if !params
            .0
            .first()
            .is_some_and(|p| p.name.eq_ignore_ascii_case("icid-value"))
        {
            return Err(Error::Malformed("P-Charging-Vector icid-value"));
        }
        if params.value("icid-value").is_none() {
            return Err(Error::Malformed("P-Charging-Vector icid-value"));
        }
        Ok(ChargingVector { params })
    }

    pub fn icid(&self) -> String {
        unquoted(self.params.value("icid-value").unwrap_or_default())
    }

    pub fn orig_ioi(&self) -> Option<String> {
        self.params.value("orig-ioi").map(unquoted)
    }

    pub fn term_ioi(&self) -> Option<String> {
        self.params.value("term-ioi").map(unquoted)
    }

    /// Sets `orig-ioi`, quoting it if it is not a token.
    pub fn set_orig_ioi(&mut self, ioi: &str) {
        self.params.set("orig-ioi", Some(&gen_value(ioi)));
    }

    pub fn set_term_ioi(&mut self, ioi: &str) {
        self.params.set("term-ioi", Some(&gen_value(ioi)));
    }
}

impl fmt::Display for ChargingVector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_bare(f, &self.params)
    }
}

/// A value as a `gen-value`: a token as is, anything else quoted.
fn gen_value(v: &str) -> String {
    if is_token(v) { v.to_owned() } else { quote(v) }
}

/// An IMS Charging Identifier: 128 random bits in hex, unique for the
/// session (TS 32.260).
pub fn new_icid() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("random icid");
    crate::auth::hex(&bytes)
}

/// P-Charging-Function-Addresses (RFC 7315 §5.5): CCF and ECF addresses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChargingFunctionAddresses {
    pub params: Params,
}

impl ChargingFunctionAddresses {
    pub fn parse(s: &str) -> Result<ChargingFunctionAddresses> {
        let params = bare_params(s)?;
        if params.is_empty() {
            return Err(Error::Malformed("P-Charging-Function-Addresses"));
        }
        Ok(ChargingFunctionAddresses { params })
    }

    fn values(&self, name: &str) -> Vec<String> {
        self.params
            .iter()
            .filter(|p| p.name.eq_ignore_ascii_case(name))
            .filter_map(|p| p.value.as_deref().map(unquoted))
            .collect()
    }

    pub fn ccf(&self) -> Vec<String> {
        self.values("ccf")
    }

    pub fn ecf(&self) -> Vec<String> {
        self.values("ecf")
    }
}

impl fmt::Display for ChargingFunctionAddresses {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_bare(f, &self.params)
    }
}

/// A list element: a token or quoted string, then `;` parameters. The
/// shape of P-Visited-Network-ID and P-Access-Network-Info elements.
fn token_or_quoted_with_params(s: &str, what: &'static str) -> Result<(String, bool, Params)> {
    let s = trim(s);
    if s.starts_with('"') {
        let (name, rest) = quoted_string(s)?;
        return Ok((name, true, header_params(rest)?));
    }
    let (head, rest) = match s.find(';') {
        Some(i) => (trim(&s[..i]), &s[i..]),
        None => (s, ""),
    };
    if !is_token(head) {
        return Err(Error::Malformed(what));
    }
    Ok((head.to_owned(), false, header_params(rest)?))
}

/// One network of P-Visited-Network-ID (RFC 7315 §5.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisitedNetwork {
    /// The network identifier, unquoted.
    pub name: String,
    pub params: Params,
}

impl VisitedNetwork {
    /// Every network in the P-Visited-Network-ID headers.
    pub fn from_headers(headers: &Headers) -> Result<Vec<VisitedNetwork>> {
        let mut out = Vec::new();
        for v in headers.get_all(P_VISITED_NETWORK_ID) {
            for part in split_top(v, ',') {
                let (name, _, params) = token_or_quoted_with_params(part, "P-Visited-Network-ID")?;
                out.push(VisitedNetwork { name, params });
            }
        }
        Ok(out)
    }
}

impl fmt::Display for VisitedNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", gen_value(&self.name), self.params)
    }
}

/// One element of P-Access-Network-Info (RFC 7315 §5.4, TS 24.229
/// §7.2A.4): the access type, such as `3GPP-NR-FDD` or `IEEE-802.11`, and
/// its parameters, such as `nrcgi` or `utran-cell-id-3gpp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessNetworkInfo {
    pub access: String,
    pub params: Params,
}

impl AccessNetworkInfo {
    pub fn from_headers(headers: &Headers) -> Result<Vec<AccessNetworkInfo>> {
        let mut out = Vec::new();
        for v in headers.get_all(P_ACCESS_NETWORK_INFO) {
            for part in split_top(v, ',') {
                let (access, quoted, params) = token_or_quoted_with_params(part, "P-Access-Network-Info")?;
                if quoted {
                    return Err(Error::Malformed("P-Access-Network-Info"));
                }
                out.push(AccessNetworkInfo { access, params });
            }
        }
        Ok(out)
    }

    /// Whether the P-CSCF added it from what the network told it, rather
    /// than the UE (`network-provided`, TS 24.229 §7.2A.4.3).
    pub fn network_provided(&self) -> bool {
        self.params.has("network-provided")
    }
}

impl fmt::Display for AccessNetworkInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.access, self.params)
    }
}

/// The option tags of Supported, Require, Proxy-Require or Unsupported.
pub fn option_tags<'a>(headers: &'a Headers, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    headers.list(name).filter(|t| !t.is_empty())
}

/// Whether an option tag is listed in the header (case-insensitively).
pub fn has_option_tag(headers: &Headers, name: &str, tag: &str) -> bool {
    option_tags(headers, name).any(|t| t.eq_ignore_ascii_case(tag))
}

/// The Expires header (RFC 3261 §20.19): delta-seconds.
pub fn expires(headers: &Headers) -> Result<Option<u32>> {
    match headers.get("Expires") {
        None => Ok(None),
        // Values beyond 2^32-1 mean 2^32-1 (§25.1 delta-seconds).
        Some(v) => match digits::<u32>(v, "Expires") {
            Ok(n) => Ok(Some(n)),
            Err(_) if !v.trim().is_empty() && v.trim().bytes().all(|b| b.is_ascii_digit()) => Ok(Some(u32::MAX)),
            Err(e) => Err(e),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn charging_vector() {
        let v = ChargingVector::parse(
            "icid-value=\"AyretyU0dm+6O2IrT5tAFrbHLso=023551024\"; orig-ioi=home1.net; icid-generated-at=192.0.2.1",
        )
        .unwrap();
        assert_eq!(v.icid(), "AyretyU0dm+6O2IrT5tAFrbHLso=023551024");
        assert_eq!(v.orig_ioi().as_deref(), Some("home1.net"));
        assert_eq!(v.term_ioi(), None);

        let mut n = ChargingVector::new("pcscf.home1.net");
        assert_eq!(n.icid().len(), 32);
        n.set_term_ioi("home2 net");
        let text = n.to_string();
        assert!(text.starts_with("icid-value="), "{text}");
        assert!(text.ends_with(";term-ioi=\"home2 net\""), "{text}");
        assert_eq!(ChargingVector::parse(&text).unwrap(), n);

        assert!(ChargingVector::parse("orig-ioi=x; icid-value=1").is_err());
        assert!(ChargingVector::parse("icid-value").is_err());
    }

    #[test]
    fn charging_function_addresses() {
        let a =
            ChargingFunctionAddresses::parse("ccf=192.1.1.1; ccf=192.1.1.2; ecf=\"aaa://ecf.example.com\"").unwrap();
        assert_eq!(a.ccf(), ["192.1.1.1", "192.1.1.2"]);
        assert_eq!(a.ecf(), ["aaa://ecf.example.com"]);
        assert_eq!(
            a.to_string(),
            "ccf=192.1.1.1;ccf=192.1.1.2;ecf=\"aaa://ecf.example.com\""
        );
    }

    #[test]
    fn visited_network_and_access_info() {
        let mut h = Headers::default();
        h.push(P_VISITED_NETWORK_ID, "other.net, \"Visited network number 1\"");
        h.push(P_VISITED_NETWORK_ID, "visited.example;x=1");
        let nets = VisitedNetwork::from_headers(&h).unwrap();
        let names: Vec<_> = nets.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, ["other.net", "Visited network number 1", "visited.example"]);
        assert_eq!(nets[1].to_string(), "\"Visited network number 1\"");

        h.push(
            P_ACCESS_NETWORK_INFO,
            "3GPP-NR-FDD; nrcgi=001010000000000001;network-provided, IEEE-802.11",
        );
        let info = AccessNetworkInfo::from_headers(&h).unwrap();
        assert_eq!(info[0].access, "3GPP-NR-FDD");
        assert_eq!(info[0].params.value("nrcgi"), Some("001010000000000001"));
        assert!(info[0].network_provided());
        assert_eq!(info[1].access, "IEEE-802.11");
        assert_eq!(
            info[0].to_string(),
            "3GPP-NR-FDD;nrcgi=001010000000000001;network-provided"
        );
    }

    #[test]
    fn option_tags_and_expires() {
        let mut h = Headers::default();
        h.push("Supported", "path, gruu");
        h.push("k", "sec-agree");
        assert!(has_option_tag(&h, "Supported", "SEC-AGREE"));
        assert!(has_option_tag(&h, "Supported", "path"));
        assert!(!has_option_tag(&h, "Require", "path"));
        assert_eq!(expires(&h), Ok(None));
        h.push("Expires", "600000");
        assert_eq!(expires(&h), Ok(Some(600_000)));
        h.set("Expires", "99999999999");
        assert_eq!(expires(&h), Ok(Some(u32::MAX)));
        h.set("Expires", "soon");
        assert!(expires(&h).is_err());
    }
}
