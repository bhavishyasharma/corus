//! Typed views of the headers the core needs (RFC 3261 §20, §25.1).

use std::fmt;

use crate::message::Method;
use crate::scan::{Cursor, Params, find_unquoted, header_params, is_token, quote, quoted_string, split_top, trim};
use crate::uri::{Host, Uri, host_port};
use crate::{Error, Result};

/// The magic cookie that starts an RFC 3261 branch (§8.1.1.7).
pub const BRANCH_COOKIE: &str = "z9hG4bK";

/// One `via-parm`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Via {
    /// `SIP/2.0`.
    pub protocol: String,
    /// The transport, in upper case: `UDP`, `TCP`, `TLS`, `SCTP` or another.
    pub transport: String,
    pub host: Host,
    pub port: Option<u16>,
    pub params: Params,
}

impl Via {
    /// Parses every `via-parm` of a Via header value.
    pub fn parse_list(value: &str) -> Result<Vec<Via>> {
        split_top(value, ',').into_iter().map(Via::parse).collect()
    }

    /// Parses one `via-parm`.
    pub fn parse(s: &str) -> Result<Via> {
        let mut c = Cursor::new(trim(s));
        // sent-protocol, with SWS around each "/".
        let name = c.token("Via protocol")?;
        c.sws();
        c.expect('/', "Via protocol")?;
        c.sws();
        let version = c.token("Via protocol")?;
        c.sws();
        c.expect('/', "Via protocol")?;
        c.sws();
        let transport = c.token("Via transport")?;
        c.lws("Via sent-by")?;
        let rest = c.rest();
        let (sent_by, params) = match find_unquoted(rest, ';') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        // sent-by: host [COLON port], COLON allowing SWS.
        let sent_by: String = sent_by.chars().filter(|c| !c.is_whitespace()).collect();
        if sent_by.is_empty() {
            return Err(Error::Malformed("Via sent-by"));
        }
        let (host, port) = host_port(&sent_by)?;
        Ok(Via {
            protocol: format!("{}/{}", name.to_ascii_uppercase(), version),
            transport: transport.to_ascii_uppercase(),
            host,
            port,
            params: header_params(params)?,
        })
    }

    pub fn branch(&self) -> Option<&str> {
        self.params.value("branch")
    }

    /// The `received` parameter (RFC 3261 §18.2.1).
    pub fn received(&self) -> Option<&str> {
        self.params.value("received")
    }

    /// The `rport` parameter (RFC 3581): `Some(None)` if present without a
    /// value.
    pub fn rport(&self) -> Option<Option<&str>> {
        self.params.get("rport").map(|p| p.value.as_deref())
    }
}

impl fmt::Display for Via {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{} {}", self.protocol, self.transport, self.host)?;
        if let Some(port) = self.port {
            write!(f, ":{port}")?;
        }
        write!(f, "{}", self.params)
    }
}

/// A `name-addr` or `addr-spec` with header parameters: the value of
/// From, To, Contact, Route, Record-Route, Path, Service-Route,
/// P-Asserted-Identity and the like.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameAddr {
    /// The display name, unquoted and unescaped.
    pub display: Option<String>,
    pub uri: Uri,
    pub params: Params,
}

impl NameAddr {
    pub fn new(uri: Uri) -> NameAddr {
        NameAddr {
            display: None,
            uri,
            params: Params::default(),
        }
    }

    pub fn parse(s: &str) -> Result<NameAddr> {
        let s = trim(s);
        if s.starts_with('"') {
            // A quoted display name must be closed before the `<`.
            quoted_string(s)?;
        }
        if let Some(lt) = find_unquoted(s, '<') {
            let display = trim(&s[..lt]);
            let display = if display.is_empty() {
                None
            } else if display.starts_with('"') {
                let (name, rest) = quoted_string(display)?;
                if !trim(rest).is_empty() {
                    return Err(Error::Malformed("display name"));
                }
                Some(name)
            } else {
                // *(token LWS)
                let words: Vec<&str> = display.split([' ', '\t']).filter(|w| !w.is_empty()).collect();
                if !words.iter().all(|w| is_token(w)) {
                    return Err(Error::Malformed("display name"));
                }
                Some(words.join(" "))
            };
            let inner = &s[lt + 1..];
            let gt = inner.find('>').ok_or(Error::Malformed("name-addr"))?;
            Ok(NameAddr {
                display,
                uri: Uri::parse(&inner[..gt])?,
                params: header_params(&inner[gt + 1..])?,
            })
        } else {
            // addr-spec: a URI with `;`, `,` or `?` must be in `<>`, so the
            // first `;` starts the header parameters.
            let (uri, params) = match s.find(';') {
                Some(i) => (trim(&s[..i]), &s[i..]),
                None => (s, ""),
            };
            if uri.contains(['?', ',']) {
                return Err(Error::Malformed("addr-spec needs <>"));
            }
            Ok(NameAddr {
                display: None,
                uri: Uri::parse(uri)?,
                params: header_params(params)?,
            })
        }
    }

    /// Parses a list of `name-addr`s (Route, Record-Route, Path and the
    /// like).
    pub fn parse_list(value: &str) -> Result<Vec<NameAddr>> {
        split_top(value, ',').into_iter().map(NameAddr::parse).collect()
    }

    /// The `tag` parameter of From and To.
    pub fn tag(&self) -> Option<&str> {
        self.params.value("tag")
    }
}

impl fmt::Display for NameAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(d) = &self.display {
            write!(f, "{} ", quote(d))?;
        }
        write!(f, "<{}>{}", self.uri, self.params)
    }
}

/// The value of Contact headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Contacts {
    /// `*`, in a REGISTER that removes every binding.
    Wildcard,
    List(Vec<NameAddr>),
}

impl Contacts {
    /// Parses the values of all Contact header lines of a message.
    pub fn parse<'a>(values: impl IntoIterator<Item = &'a str>) -> Result<Contacts> {
        let values: Vec<&str> = values.into_iter().collect();
        if let [only] = values.as_slice()
            && trim(only) == "*"
        {
            return Ok(Contacts::Wildcard);
        }
        let mut list = Vec::new();
        for v in values {
            list.extend(NameAddr::parse_list(v)?);
        }
        Ok(Contacts::List(list))
    }
}

/// The CSeq header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CSeq {
    pub seq: u32,
    pub method: Method,
}

impl CSeq {
    /// The sequence number must be less than 2^31 (RFC 3261 §8.1.1.5).
    pub fn parse(s: &str) -> Result<CSeq> {
        let mut parts = s.split([' ', '\t']).filter(|w| !w.is_empty());
        let (Some(seq), Some(method), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(Error::Malformed("CSeq"));
        };
        let seq = digits::<u32>(seq, "CSeq")?;
        if seq >= 1 << 31 {
            return Err(Error::Malformed("CSeq"));
        }
        Ok(CSeq {
            seq,
            method: Method::parse(method)?,
        })
    }
}

impl fmt::Display for CSeq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.seq, self.method)
    }
}

/// `1*DIGIT` that fits in `T`.
pub(crate) fn digits<T: std::str::FromStr>(s: &str, what: &'static str) -> Result<T> {
    let s = trim(s);
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::Malformed(what));
    }
    s.parse().map_err(|_| Error::Malformed(what))
}

/// Max-Forwards: 0 to 255.
pub fn parse_max_forwards(s: &str) -> Result<u8> {
    digits(s, "Max-Forwards")
}

/// Call-ID: `word ["@" word]`.
pub fn parse_call_id(s: &str) -> Result<&str> {
    let s = trim(s);
    if s.is_empty() || s.contains(char::is_whitespace) || s.matches('@').count() > 1 {
        return Err(Error::Malformed("Call-ID"));
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn via_with_whitespace_everywhere() {
        let vias = Via::parse_list(
            "SIP  / 2.0  / TCP     spindle.example.com   ;   branch  =   z9hG4bK9ikj8  , \
             SIP  /    2.0   / UDP  192.168.255.111   ; branch= z9hG4bK30239",
        )
        .unwrap();
        assert_eq!(vias.len(), 2);
        assert_eq!(vias[0].transport, "TCP");
        assert_eq!(vias[0].branch(), Some("z9hG4bK9ikj8"));
        assert_eq!(vias[1].host, Host::V4("192.168.255.111".parse().unwrap()));
        assert_eq!(vias[1].to_string(), "SIP/2.0/UDP 192.168.255.111;branch=z9hG4bK30239");
    }

    #[test]
    fn via_port_rport_and_ipv6() {
        let v = Via::parse("SIP/2.0/TLS [2001:db8::9]:5061;rport;branch=z9hG4bKx").unwrap();
        assert_eq!(v.port, Some(5061));
        assert_eq!(v.rport(), Some(None));
        assert!(Via::parse("SIP/2.0/UDP 192.0.2.15;;").is_err());
        assert!(Via::parse("SIP/2.0/UDP").is_err());
    }

    #[test]
    fn name_addr_forms() {
        let a = NameAddr::parse(r#""J Rosenberg \\\""       <sip:jdrosen@example.com> ; tag = 98asjd8"#).unwrap();
        assert_eq!(a.display.as_deref(), Some(r#"J Rosenberg \""#));
        assert_eq!(a.tag(), Some("98asjd8"));

        let b = NameAddr::parse("sip:vivekg@chair-dnrc.example.com ;   tag    = 1918181833n").unwrap();
        assert_eq!(b.display, None);
        assert_eq!(b.tag(), Some("1918181833n"));

        let c = NameAddr::parse("caller<sip:caller@example.com>;tag=323").unwrap();
        assert_eq!(c.display.as_deref(), Some("caller"));
        assert_eq!(c.to_string(), r#""caller" <sip:caller@example.com>;tag=323"#);

        for bad in [
            "Bell, Alexander <sip:a.g.bell@example.com>;tag=43",
            r#""Watson, Thomas" < sip:t.watson@example.org >"#,
            "sip:user@example.com?Route=%3Csip:sip.example.com%3E",
            r#""Mr J. User <sip:j.user@example.com>"#,
        ] {
            assert!(NameAddr::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn contacts_and_cseq() {
        assert_eq!(Contacts::parse(["*"]).unwrap(), Contacts::Wildcard);
        let Contacts::List(l) = Contacts::parse(["<sip:a@x>, <sip:b@y>;expires=60", "<sip:c@z>"]).unwrap() else {
            panic!()
        };
        assert_eq!(l.len(), 3);

        let c = CSeq::parse("0009 INVITE").unwrap();
        assert_eq!((c.seq, c.method), (9, Method::Invite));
        assert!(CSeq::parse("36893488147419103232 REGISTER").is_err());
        assert!(CSeq::parse("2147483648 INVITE").is_err());
        assert!(parse_max_forwards("300").is_err());
    }
}
