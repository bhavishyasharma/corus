//! HTTP Digest in SIP (RFC 3261 §22, RFC 2617), and Digest AKA (RFC 3310)
//! as IMS uses it (TS 24.229 §5.4.1.2, TS 33.203 §6.1).
//!
//! The S-CSCF challenges with `WWW-Authenticate: Digest` and
//! `algorithm=AKAv1-MD5`. The nonce carries RAND and AUTN; on the way to
//! the P-CSCF the challenge also carries `ck` and `ik`, which the P-CSCF
//! removes. The UE answers with `Authorization`, its response computed
//! with RES as the password; after a synchronisation failure it sends
//! `auts` instead.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use md5::{Digest, Md5};

use crate::message::Method;
use crate::scan::{Cursor, find_unquoted, is_token, is_token_char, quote, quoted_string, split_top, trim};
use crate::{Error, Result};

/// The algorithm of Digest AKA version 1 (RFC 3310 §3.1).
pub const AKA_V1_MD5: &str = "AKAv1-MD5";

/// One `auth-param`: a name and its value, unquoted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthParam {
    pub name: String,
    pub value: String,
    /// Whether the value is written as a quoted string.
    pub quoted: bool,
}

/// The value of `WWW-Authenticate`, `Proxy-Authenticate`, `Authorization`
/// or `Proxy-Authorization`: a scheme and its comma-separated parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Auth {
    pub scheme: String,
    pub params: Vec<AuthParam>,
}

/// A Digest challenge (`WWW-Authenticate`, `Proxy-Authenticate`).
pub type Challenge = Auth;
/// Digest credentials (`Authorization`, `Proxy-Authorization`).
pub type Credentials = Auth;

impl Auth {
    /// A Digest challenge or credentials with no parameters yet.
    pub fn digest() -> Auth {
        Auth {
            scheme: "Digest".to_owned(),
            params: Vec::new(),
        }
    }

    pub fn parse(s: &str) -> Result<Auth> {
        let mut c = Cursor::new(trim(s));
        let scheme = c.token("auth scheme")?.to_owned();
        let rest = trim(c.rest());
        let mut params = Vec::new();
        if !rest.is_empty() {
            if !s.trim_start()[scheme.len()..].starts_with([' ', '\t']) {
                return Err(Error::Malformed("auth scheme"));
            }
            for part in split_top(rest, ',') {
                let part = trim(part);
                let eq = find_unquoted(part, '=').ok_or(Error::Malformed("auth-param"))?;
                let name = trim(&part[..eq]);
                let value = trim(&part[eq + 1..]);
                if !is_token(name) {
                    return Err(Error::Malformed("auth-param name"));
                }
                let param = if value.starts_with('"') {
                    let (v, after) = quoted_string(value)?;
                    if !trim(after).is_empty() {
                        return Err(Error::Malformed("auth-param value"));
                    }
                    AuthParam {
                        name: name.to_owned(),
                        value: v,
                        quoted: true,
                    }
                } else {
                    if !is_token(value) {
                        return Err(Error::Malformed("auth-param value"));
                    }
                    AuthParam {
                        name: name.to_owned(),
                        value: value.to_owned(),
                        quoted: false,
                    }
                };
                params.push(param);
            }
        }
        Ok(Auth { scheme, params })
    }

    pub fn is_digest(&self) -> bool {
        self.scheme.eq_ignore_ascii_case("Digest")
    }

    /// A parameter's value, unquoted. Names compare case-insensitively.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
            .map(|p| p.value.as_str())
    }

    /// Sets a parameter, replacing any with the same name.
    pub fn set(&mut self, name: &str, value: &str, quoted: bool) {
        let param = AuthParam {
            name: name.to_owned(),
            value: value.to_owned(),
            quoted,
        };
        match self.params.iter_mut().find(|p| p.name.eq_ignore_ascii_case(name)) {
            Some(p) => *p = param,
            None => self.params.push(param),
        }
    }

    /// Sets a parameter written as a quoted string.
    pub fn set_quoted(&mut self, name: &str, value: &str) {
        self.set(name, value, true);
    }

    /// Sets a parameter written as a token.
    pub fn set_token(&mut self, name: &str, value: &str) {
        self.set(name, value, false);
    }

    pub fn remove(&mut self, name: &str) -> Option<AuthParam> {
        let i = self.params.iter().position(|p| p.name.eq_ignore_ascii_case(name))?;
        Some(self.params.remove(i))
    }

    pub fn realm(&self) -> Option<&str> {
        self.get("realm")
    }

    pub fn nonce(&self) -> Option<&str> {
        self.get("nonce")
    }

    pub fn username(&self) -> Option<&str> {
        self.get("username")
    }

    pub fn algorithm(&self) -> Option<&str> {
        self.get("algorithm")
    }

    /// Whether the algorithm is AKAv1-MD5.
    pub fn is_aka_v1(&self) -> bool {
        self.algorithm().is_some_and(|a| a.eq_ignore_ascii_case(AKA_V1_MD5))
    }

    /// The `qop` options of a challenge (`qop="auth,auth-int"`).
    pub fn qop_options(&self) -> Vec<&str> {
        self.get("qop")
            .map(|q| q.split(',').map(trim).filter(|o| !o.is_empty()).collect())
            .unwrap_or_default()
    }

    /// RAND and AUTN from an AKA nonce.
    pub fn aka_nonce(&self) -> Option<([u8; 16], [u8; 16])> {
        parse_aka_nonce(self.nonce()?)
    }

    /// The `auts` of credentials after a synchronisation failure (RFC 3310
    /// §3.4): 14 octets.
    pub fn auts(&self) -> Option<[u8; 14]> {
        BASE64.decode(self.get("auts")?).ok()?.try_into().ok()
    }

    /// The `ck` of a challenge from the S-CSCF to the P-CSCF (TS 24.229
    /// §7.2A.1): 32 hex digits.
    pub fn ck(&self) -> Option<[u8; 16]> {
        hex16(self.get("ck")?)
    }

    /// The `ik` of a challenge from the S-CSCF to the P-CSCF.
    pub fn ik(&self) -> Option<[u8; 16]> {
        hex16(self.get("ik")?)
    }

    /// The `integrity-protected` parameter the P-CSCF adds to
    /// `Authorization` (TS 24.229 §7.2A.2).
    pub fn integrity_protected(&self) -> Option<IntegrityProtected> {
        IntegrityProtected::parse(self.get("integrity-protected")?)
    }

    /// Checks Digest credentials against the password (RES for AKA):
    /// the response for this request's method and body.
    pub fn verify(&self, method: &Method, password: &[u8], body: &[u8]) -> bool {
        let Some(expected) = self.get("response") else {
            return false;
        };
        let Some(computed) = self.compute_response(method.as_str(), password, body) else {
            return false;
        };
        constant_time_eq(expected.to_ascii_lowercase().as_bytes(), computed.as_bytes())
    }

    /// Computes the response these credentials carry, or should carry,
    /// from their username, realm, nonce, uri, qop, nc and cnonce.
    fn compute_response(&self, method: &str, password: &[u8], body: &[u8]) -> Option<String> {
        digest_response(&DigestInput {
            username: self.username()?,
            realm: self.realm()?,
            password,
            method,
            uri: self.get("uri")?,
            nonce: self.nonce()?,
            qop: self.get("qop"),
            nc: self.get("nc"),
            cnonce: self.get("cnonce"),
            body,
        })
    }

    /// The credentials a UE sends in answer to a Digest challenge: with
    /// `qop=auth` when the challenge offers it.
    pub fn answer(
        challenge: &Challenge,
        username: &str,
        uri: &str,
        method: &Method,
        password: &[u8],
        cnonce: &str,
        nc: u32,
    ) -> Option<Credentials> {
        let mut c = Auth::digest();
        c.set_quoted("username", username);
        c.set_quoted("realm", challenge.realm()?);
        c.set_quoted("nonce", challenge.nonce()?);
        c.set_quoted("uri", uri);
        if let Some(alg) = challenge.algorithm() {
            c.set_token("algorithm", alg);
        }
        if challenge.qop_options().iter().any(|q| q.eq_ignore_ascii_case("auth")) {
            c.set_token("qop", "auth");
            c.set_token("nc", &format!("{nc:08x}"));
            c.set_quoted("cnonce", cnonce);
        }
        if let Some(opaque) = challenge.get("opaque") {
            c.set_quoted("opaque", opaque);
        }
        let response = c.compute_response(method.as_str(), password, &[])?;
        c.set_quoted("response", &response);
        Some(c)
    }
}

impl fmt::Display for Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.scheme)?;
        for (i, p) in self.params.iter().enumerate() {
            let sep = if i == 0 { " " } else { ", " };
            if p.quoted || !p.value.chars().all(is_token_char) || p.value.is_empty() {
                write!(f, "{sep}{}={}", p.name, quote(&p.value))?;
            } else {
                write!(f, "{sep}{}={}", p.name, p.value)?;
            }
        }
        Ok(())
    }
}

/// The values of `integrity-protected` (TS 24.229 §7.2A.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegrityProtected {
    Yes,
    No,
    TlsPending,
    TlsYes,
    IpAssocPending,
    IpAssocYes,
    AuthDone,
}

impl IntegrityProtected {
    pub fn parse(s: &str) -> Option<IntegrityProtected> {
        use IntegrityProtected::*;
        Some(match s.to_ascii_lowercase().as_str() {
            "yes" => Yes,
            "no" => No,
            "tls-pending" => TlsPending,
            "tls-yes" => TlsYes,
            "ip-assoc-pending" => IpAssocPending,
            "ip-assoc-yes" => IpAssocYes,
            "auth-done" => AuthDone,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        use IntegrityProtected::*;
        match self {
            Yes => "yes",
            No => "no",
            TlsPending => "tls-pending",
            TlsYes => "tls-yes",
            IpAssocPending => "ip-assoc-pending",
            IpAssocYes => "ip-assoc-yes",
            AuthDone => "auth-done",
        }
    }
}

/// What a Digest response is computed from (RFC 2617 §3.2.2).
#[derive(Debug, Clone, Copy)]
pub struct DigestInput<'a> {
    pub username: &'a str,
    pub realm: &'a str,
    /// The password; for Digest AKA, RES as octets (RFC 3310 §3.4).
    pub password: &'a [u8],
    pub method: &'a str,
    /// The `uri` parameter (digest-uri), as written.
    pub uri: &'a str,
    pub nonce: &'a str,
    /// `auth` or `auth-int`; None for the RFC 2069 form.
    pub qop: Option<&'a str>,
    pub nc: Option<&'a str>,
    pub cnonce: Option<&'a str>,
    /// The message body, for `auth-int`.
    pub body: &'a [u8],
}

/// The `request-digest` of RFC 2617 §3.2.2.1, in lower-case hex. None for a
/// `qop` other than `auth` and `auth-int`, or without `nc` and `cnonce`.
pub fn digest_response(input: &DigestInput<'_>) -> Option<String> {
    let mut a1 = Md5::new();
    a1.update(input.username.as_bytes());
    a1.update(b":");
    a1.update(input.realm.as_bytes());
    a1.update(b":");
    a1.update(input.password);
    let ha1 = hex(&a1.finalize());

    let mut a2 = format!("{}:{}", input.method, input.uri);
    match input.qop {
        None => {}
        Some(q) if q.eq_ignore_ascii_case("auth") => {}
        Some(q) if q.eq_ignore_ascii_case("auth-int") => {
            a2.push(':');
            a2.push_str(&hex(&Md5::digest(input.body)));
        }
        Some(_) => return None,
    }
    let ha2 = hex(&Md5::digest(a2.as_bytes()));

    let kd = match input.qop {
        None => format!("{ha1}:{}:{ha2}", input.nonce),
        Some(q) => format!("{ha1}:{}:{}:{}:{}:{ha2}", input.nonce, input.nc?, input.cnonce?, q),
    };
    Some(hex(&Md5::digest(kd.as_bytes())))
}

/// An AKA nonce (RFC 3310 §3.2): base64 of RAND and AUTN.
pub fn aka_nonce(rand: &[u8; 16], autn: &[u8; 16]) -> String {
    let mut data = [0u8; 32];
    data[..16].copy_from_slice(rand);
    data[16..].copy_from_slice(autn);
    BASE64.encode(data)
}

/// RAND and AUTN from an AKA nonce. Server data after them is ignored.
pub fn parse_aka_nonce(nonce: &str) -> Option<([u8; 16], [u8; 16])> {
    let data = BASE64.decode(nonce).ok()?;
    if data.len() < 32 {
        return None;
    }
    Some((data[..16].try_into().ok()?, data[16..32].try_into().ok()?))
}

/// The `auts` parameter value: base64 of AUTS.
pub fn encode_auts(auts: &[u8; 14]) -> String {
    BASE64.encode(auts)
}

/// Lower-case hex, as `ck` and `ik` are written.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn hex16(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 2617 §3.5, adapted to the A1 of a plain password.
    #[test]
    fn rfc2617_example() {
        let r = digest_response(&DigestInput {
            username: "Mufasa",
            realm: "testrealm@host.com",
            password: b"Circle Of Life",
            method: "GET",
            uri: "/dir/index.html",
            nonce: "dcd98b7102dd2f0e8b11d0f600bfb0c093",
            qop: Some("auth"),
            nc: Some("00000001"),
            cnonce: Some("0a4f113b"),
            body: b"",
        });
        assert_eq!(r.as_deref(), Some("6629fae49393a05397450978507c4ef1"));
    }

    #[test]
    fn challenge_round_trip() {
        let rand = [0x23u8; 16];
        let autn = [0x55u8; 16];
        let mut ch = Auth::digest();
        ch.set_quoted("realm", "ims.mnc001.mcc001.3gppnetwork.org");
        ch.set_quoted("nonce", &aka_nonce(&rand, &autn));
        ch.set_token("algorithm", AKA_V1_MD5);
        ch.set_quoted("qop", "auth,auth-int");
        ch.set_quoted("ck", &hex(&[0xabu8; 16]));
        ch.set_quoted("ik", &hex(&[0x01u8; 16]));
        let text = ch.to_string();
        assert!(text.starts_with("Digest realm=\"ims."), "{text}");
        assert!(text.contains(", algorithm=AKAv1-MD5, "), "{text}");

        let back = Auth::parse(&text).unwrap();
        assert_eq!(back, ch);
        assert!(back.is_digest() && back.is_aka_v1());
        assert_eq!(back.aka_nonce(), Some((rand, autn)));
        assert_eq!(back.qop_options(), ["auth", "auth-int"]);
        assert_eq!(back.ck(), Some([0xab; 16]));
        assert_eq!(back.ik(), Some([0x01; 16]));
    }

    #[test]
    fn aka_answer_verifies() {
        let mut ch = Auth::digest();
        ch.set_quoted("realm", "ims.example");
        ch.set_quoted("nonce", &aka_nonce(&[1; 16], &[2; 16]));
        ch.set_token("algorithm", AKA_V1_MD5);
        ch.set_quoted("qop", "auth");
        let res = [0xa5u8; 8];
        let creds = Auth::answer(
            &ch,
            "001010000000001@ims.example",
            "sip:ims.example",
            &Method::Register,
            &res,
            "c0ffee",
            1,
        )
        .unwrap();
        let wire = creds.to_string();
        let parsed = Auth::parse(&wire).unwrap();
        assert_eq!(parsed.get("nc"), Some("00000001"));
        assert!(parsed.verify(&Method::Register, &res, b""));
        assert!(!parsed.verify(&Method::Register, &[0u8; 8], b""));
        assert!(!parsed.verify(&Method::Invite, &res, b""));
    }

    #[test]
    fn credentials_forms() {
        let c = Auth::parse(
            "Digest username=\"user1_private@home1.net\" ,realm = \"registrar.home1.net\",\
             nonce=\"\", uri=\"sip:registrar.home1.net\", response=\"\", \
             integrity-protected=\"no\"",
        )
        .unwrap();
        assert_eq!(c.username(), Some("user1_private@home1.net"));
        assert_eq!(c.nonce(), Some(""));
        assert_eq!(c.integrity_protected(), Some(IntegrityProtected::No));
        let mut c = c;
        c.set_token("integrity-protected", IntegrityProtected::IpAssocYes.as_str());
        assert!(c.to_string().ends_with("integrity-protected=ip-assoc-yes"));

        let auts = [9u8; 14];
        let mut r = Auth::digest();
        r.set_quoted("auts", &encode_auts(&auts));
        assert_eq!(Auth::parse(&r.to_string()).unwrap().auts(), Some(auts));

        for bad in [
            "Digest realm",
            "Digest realm=\"x\" nonce=\"y\"",
            "Digestrealm=\"x\"",
            "Digest a=b c",
        ] {
            assert!(Auth::parse(bad).is_err(), "{bad}");
        }
    }
}
