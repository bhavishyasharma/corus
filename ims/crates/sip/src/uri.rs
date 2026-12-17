//! URIs: SIP and SIPS (RFC 3261 §19.1), tel (RFC 3966), and others kept as
//! written.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::scan::{Param, Params, check_escaped, is_unreserved};
use crate::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Uri {
    Sip(SipUri),
    Tel(TelUri),
    /// Any other `absoluteURI`, as written.
    Other(String),
}

/// A `sip:` or `sips:` URI. The user, password and parameter values are kept
/// in their escaped form, as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SipUri {
    /// `sips:`.
    pub secure: bool,
    pub user: Option<String>,
    pub password: Option<String>,
    pub host: Host,
    pub port: Option<u16>,
    pub params: Params,
    /// `?name=value&...`.
    pub headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    /// A host name, as written.
    Name(String),
    V4(Ipv4Addr),
    V6(Ipv6Addr),
}

/// A `tel:` URI (RFC 3966): the number as written, and its parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelUri {
    pub number: String,
    pub params: Params,
}

impl Uri {
    /// Parses a URI. It may not contain whitespace or be enclosed in `<>`.
    pub fn parse(s: &str) -> Result<Uri> {
        let colon = s.find(':').ok_or(Error::Malformed("URI scheme"))?;
        let (scheme, rest) = (&s[..colon], &s[colon + 1..]);
        let mut chars = scheme.chars();
        if !chars.next().is_some_and(|c| c.is_ascii_alphabetic())
            || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        {
            return Err(Error::Malformed("URI scheme"));
        }
        if scheme.eq_ignore_ascii_case("sip") {
            SipUri::parse_rest(rest, false).map(Uri::Sip)
        } else if scheme.eq_ignore_ascii_case("sips") {
            SipUri::parse_rest(rest, true).map(Uri::Sip)
        } else if scheme.eq_ignore_ascii_case("tel") {
            TelUri::parse_rest(rest).map(Uri::Tel)
        } else {
            if rest.is_empty() || rest.chars().any(|c| c.is_whitespace() || "<>\"".contains(c)) {
                return Err(Error::Malformed("URI"));
            }
            Ok(Uri::Other(s.to_owned()))
        }
    }

    pub fn as_sip(&self) -> Option<&SipUri> {
        match self {
            Uri::Sip(u) => Some(u),
            _ => None,
        }
    }
}

impl std::str::FromStr for Uri {
    type Err = Error;
    fn from_str(s: &str) -> Result<Uri> {
        Uri::parse(s)
    }
}

fn is_user_char(c: char) -> bool {
    is_unreserved(c) || "&=+$,;?/".contains(c)
}

fn is_password_char(c: char) -> bool {
    is_unreserved(c) || "&=+$,".contains(c)
}

fn is_param_char(c: char) -> bool {
    is_unreserved(c) || "[]/:&+$".contains(c)
}

fn is_header_char(c: char) -> bool {
    is_unreserved(c) || "[]/?:+$".contains(c)
}

/// URI parameters: `;name[=value]` with no whitespace.
fn uri_params(s: &str) -> Result<Params> {
    let mut params = Vec::new();
    for part in s.split(';') {
        let (name, value) = match part.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (part, None),
        };
        if name.is_empty() {
            return Err(Error::Malformed("URI parameter"));
        }
        check_escaped(name, is_param_char, "URI parameter")?;
        if let Some(v) = value {
            if v.is_empty() {
                return Err(Error::Malformed("URI parameter"));
            }
            check_escaped(v, is_param_char, "URI parameter")?;
        }
        params.push(Param {
            name: name.to_owned(),
            value: value.map(str::to_owned),
        });
    }
    Ok(Params(params))
}

impl SipUri {
    fn parse_rest(s: &str, secure: bool) -> Result<SipUri> {
        // `@` cannot appear unescaped after the userinfo, and `?` and `;` can
        // appear in the user part, so the userinfo is split off first.
        let (userinfo, rest) = match s.find('@') {
            Some(at) => (Some(&s[..at]), &s[at + 1..]),
            None => (None, s),
        };
        let (user, password) = match userinfo {
            None => (None, None),
            Some(ui) => {
                let (user, password) = match ui.split_once(':') {
                    Some((u, p)) => (u, Some(p)),
                    None => (ui, None),
                };
                if user.is_empty() {
                    return Err(Error::Malformed("URI user"));
                }
                check_escaped(user, is_user_char, "URI user")?;
                if let Some(p) = password {
                    check_escaped(p, is_password_char, "URI password")?;
                }
                (Some(user.to_owned()), password.map(str::to_owned))
            }
        };
        let (rest, headers) = match rest.split_once('?') {
            Some((r, h)) => (r, Some(h)),
            None => (rest, None),
        };
        let (hostport, params) = match rest.split_once(';') {
            Some((hp, p)) => (hp, uri_params(p)?),
            None => (rest, Params::default()),
        };
        let (host, port) = host_port(hostport)?;
        let headers = match headers {
            None => Vec::new(),
            Some(h) => h
                .split('&')
                .map(|kv| {
                    let (k, v) = kv.split_once('=').ok_or(Error::Malformed("URI header"))?;
                    if k.is_empty() {
                        return Err(Error::Malformed("URI header"));
                    }
                    check_escaped(k, is_header_char, "URI header")?;
                    check_escaped(v, is_header_char, "URI header")?;
                    Ok((k.to_owned(), v.to_owned()))
                })
                .collect::<Result<_>>()?,
        };
        Ok(SipUri {
            secure,
            user,
            password,
            host,
            port,
            params,
            headers,
        })
    }

    /// The user part with escapes decoded, if it is valid UTF-8.
    pub fn user_unescaped(&self) -> Option<String> {
        unescape(self.user.as_deref()?)
    }
}

/// `host [":" port]`, for URIs and Via `sent-by`.
pub(crate) fn host_port(s: &str) -> Result<(Host, Option<u16>)> {
    let (host, port) = if let Some(v6) = s.strip_prefix('[') {
        let end = v6.find(']').ok_or(Error::Malformed("IPv6 reference"))?;
        let addr = v6[..end].parse().map_err(|_| Error::Malformed("IPv6 reference"))?;
        (Host::V6(addr), &v6[end + 1..])
    } else {
        let end = s.find(':').unwrap_or(s.len());
        (Host::parse(&s[..end])?, &s[end..])
    };
    let port = match port {
        "" => None,
        p => {
            let digits = p.strip_prefix(':').ok_or(Error::Malformed("host"))?;
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::Malformed("port"));
            }
            Some(digits.parse().map_err(|_| Error::Malformed("port"))?)
        }
    };
    Ok((host, port))
}

impl Host {
    /// A host name or an IPv4 address (IPv6 references are handled by the
    /// callers, which see the brackets).
    pub(crate) fn parse(s: &str) -> Result<Host> {
        if let Ok(v4) = s.parse() {
            return Ok(Host::V4(v4));
        }
        let name = s.strip_suffix('.').unwrap_or(s);
        let valid = !name.is_empty()
            && name.split('.').all(|label| {
                !label.is_empty()
                    && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                    && !label.starts_with('-')
                    && !label.ends_with('-')
            });
        if !valid {
            return Err(Error::Malformed("host"));
        }
        Ok(Host::Name(s.to_owned()))
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Name(n) => f.write_str(n),
            Host::V4(a) => write!(f, "{a}"),
            Host::V6(a) => write!(f, "[{a}]"),
        }
    }
}

impl TelUri {
    fn parse_rest(s: &str) -> Result<TelUri> {
        let (number, params) = match s.split_once(';') {
            Some((n, p)) => (n, uri_params(p)?),
            None => (s, Params::default()),
        };
        // global-number-digits and local-number-digits, with visual
        // separators.
        if number.is_empty() || !number.chars().all(|c| c.is_ascii_hexdigit() || "+*#-.()".contains(c)) {
            return Err(Error::Malformed("tel URI number"));
        }
        Ok(TelUri {
            number: number.to_owned(),
            params,
        })
    }
}

impl fmt::Display for Uri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Uri::Sip(u) => u.fmt(f),
            Uri::Tel(t) => write!(f, "tel:{}{}", t.number, t.params),
            Uri::Other(s) => f.write_str(s),
        }
    }
}

impl fmt::Display for SipUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.secure { "sips:" } else { "sip:" })?;
        if let Some(user) = &self.user {
            f.write_str(user)?;
            if let Some(p) = &self.password {
                write!(f, ":{p}")?;
            }
            f.write_str("@")?;
        }
        write!(f, "{}", self.host)?;
        if let Some(port) = self.port {
            write!(f, ":{port}")?;
        }
        write!(f, "{}", self.params)?;
        for (i, (k, v)) in self.headers.iter().enumerate() {
            write!(f, "{}{k}={v}", if i == 0 { '?' } else { '&' })?;
        }
        Ok(())
    }
}

/// Decodes `%HH` escapes; `None` if the result is not UTF-8.
pub fn unescape(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let Some(h) = s.get(i + 1..i + 3)
            && let Ok(v) = u8::from_str_radix(h, 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sip(s: &str) -> SipUri {
        match Uri::parse(s).unwrap() {
            Uri::Sip(u) => u,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn full_sip_uri() {
        let u = sip("sips:alice:secret@[2001:db8::1]:5061;transport=tcp;lr?Subject=hi&Priority=urgent");
        assert!(u.secure);
        assert_eq!(u.user.as_deref(), Some("alice"));
        assert_eq!(u.password.as_deref(), Some("secret"));
        assert_eq!(u.host, Host::V6("2001:db8::1".parse().unwrap()));
        assert_eq!(u.port, Some(5061));
        assert_eq!(u.params.value("transport"), Some("tcp"));
        assert!(u.params.has("lr"));
        assert_eq!(u.headers.len(), 2);
        assert_eq!(
            u.to_string(),
            "sips:alice:secret@[2001:db8::1]:5061;transport=tcp;lr?Subject=hi&Priority=urgent"
        );
    }

    #[test]
    fn user_part_may_hold_semicolons_and_escapes() {
        let u = sip("sip:user;par=u%40example.net@example.com");
        assert_eq!(u.user.as_deref(), Some("user;par=u%40example.net"));
        assert_eq!(u.host, Host::Name("example.com".into()));
        assert_eq!(
            sip("sip:%75se%72@example.com").user_unescaped().as_deref(),
            Some("user")
        );
    }

    #[test]
    fn tel_and_other_schemes() {
        let Uri::Tel(t) = Uri::parse("tel:+1-201-555-0123;phone-context=example.com").unwrap() else {
            panic!()
        };
        assert_eq!(t.number, "+1-201-555-0123");
        assert_eq!(t.params.value("phone-context"), Some("example.com"));
        assert_eq!(
            Uri::parse("urn:service:sos").unwrap(),
            Uri::Other("urn:service:sos".into())
        );
    }

    #[test]
    fn rejects_malformed() {
        for bad in [
            "<sip:user@example.com>",
            "sip:user@example.com; lr",
            "sip:user@exa mple.com",
            "sip:@example.com",
            "sip:user@example.com:99999",
            "sip:user@-bad.com",
            "sip:a%zz@example.com",
            "1sip:x",
        ] {
            assert!(Uri::parse(bad).is_err(), "{bad}");
        }
    }
}
