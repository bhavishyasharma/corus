//! The security mechanism agreement (RFC 3329) and its IMS use (TS 33.203
//! §7, Annex H; TS 24.229 §7.2A.7): Security-Client, Security-Server and
//! Security-Verify, with the `ipsec-3gpp` parameters.

use std::fmt;

use crate::header::Headers;
use crate::scan::{Params, header_params, is_token, split_top, trim};
use crate::typed::digits;
use crate::{Error, Result};

/// The IMS IPsec mechanism (TS 33.203 Annex H).
pub const IPSEC_3GPP: &str = "ipsec-3gpp";

/// One `sec-mechanism`: a mechanism name and its parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecMechanism {
    pub mechanism: String,
    pub params: Params,
}

impl SecMechanism {
    pub fn parse(s: &str) -> Result<SecMechanism> {
        let s = trim(s);
        let (name, rest) = match s.find(';') {
            Some(i) => (trim(&s[..i]), &s[i..]),
            None => (s, ""),
        };
        if !is_token(name) {
            return Err(Error::Malformed("sec-mechanism"));
        }
        Ok(SecMechanism {
            mechanism: name.to_owned(),
            params: header_params(rest)?,
        })
    }

    /// Every mechanism in the headers with this name.
    pub fn from_headers(headers: &Headers, name: &str) -> Result<Vec<SecMechanism>> {
        let mut out = Vec::new();
        for v in headers.get_all(name) {
            for part in split_top(v, ',') {
                out.push(SecMechanism::parse(part)?);
            }
        }
        Ok(out)
    }

    pub fn is_ipsec_3gpp(&self) -> bool {
        self.mechanism.eq_ignore_ascii_case(IPSEC_3GPP)
    }

    /// The preference `q` (RFC 3329 §2.2), 0 to 1; 0.001 when absent, the
    /// lowest a mechanism with no preference ranks.
    pub fn q(&self) -> f32 {
        self.params
            .value("q")
            .and_then(|q| q.parse::<f32>().ok())
            .filter(|q| (0.0..=1.0).contains(q))
            .unwrap_or(0.001)
    }

    /// Reads the `ipsec-3gpp` parameters.
    pub fn ipsec(&self) -> Result<Ipsec3gpp> {
        if !self.is_ipsec_3gpp() {
            return Err(Error::Malformed("not ipsec-3gpp"));
        }
        let p = &self.params;
        let need = |name: &'static str| p.value(name).ok_or(Error::Malformed(name));
        Ok(Ipsec3gpp {
            alg: need("alg")?.to_owned(),
            ealg: p.value("ealg").unwrap_or("null").to_owned(),
            prot: p.value("prot").unwrap_or("esp").to_owned(),
            mode: p.value("mod").unwrap_or("trans").to_owned(),
            spi_c: digits(need("spi-c")?, "spi-c")?,
            spi_s: digits(need("spi-s")?, "spi-s")?,
            port_c: digits(need("port-c")?, "port-c")?,
            port_s: digits(need("port-s")?, "port-s")?,
        })
    }
}

impl fmt::Display for SecMechanism {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.mechanism, self.params)
    }
}

/// The parameters of an `ipsec-3gpp` mechanism.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipsec3gpp {
    /// The integrity algorithm: `hmac-sha-1-96` or `hmac-md5-96`.
    pub alg: String,
    /// The encryption algorithm: `null`, `aes-cbc` or `des-ede3-cbc`.
    pub ealg: String,
    /// `esp` (the only one TS 33.203 allows) or `ah`.
    pub prot: String,
    /// `trans` or `tun`.
    pub mode: String,
    pub spi_c: u32,
    pub spi_s: u32,
    pub port_c: u16,
    pub port_s: u16,
}

impl Ipsec3gpp {
    pub fn to_mechanism(&self) -> SecMechanism {
        let mut params = Params::default();
        params.set("alg", Some(&self.alg));
        params.set("ealg", Some(&self.ealg));
        params.set("prot", Some(&self.prot));
        params.set("mod", Some(&self.mode));
        params.set("spi-c", Some(&self.spi_c.to_string()));
        params.set("spi-s", Some(&self.spi_s.to_string()));
        params.set("port-c", Some(&self.port_c.to_string()));
        params.set("port-s", Some(&self.port_s.to_string()));
        SecMechanism {
            mechanism: IPSEC_3GPP.to_owned(),
            params,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_client() {
        let mut h = Headers::default();
        h.push(
            "Security-Client",
            "ipsec-3gpp; alg=hmac-sha-1-96; spi-c=23456789; spi-s=12345678; port-c=2468; port-s=1357, \
             ipsec-3gpp;alg=hmac-md5-96;ealg=aes-cbc;spi-c=1;spi-s=2;port-c=3;port-s=4;q=0.5",
        );
        h.push("Security-Client", "digest");
        let m = SecMechanism::from_headers(&h, "Security-Client").unwrap();
        assert_eq!(m.len(), 3);
        let a = m[0].ipsec().unwrap();
        assert_eq!(
            (a.alg.as_str(), a.ealg.as_str(), a.spi_c, a.spi_s, a.port_c, a.port_s),
            ("hmac-sha-1-96", "null", 23_456_789, 12_345_678, 2468, 1357)
        );
        assert_eq!(m[1].q(), 0.5);
        assert_eq!(m[0].q(), 0.001);
        assert!(!m[2].is_ipsec_3gpp());
        assert!(m[2].ipsec().is_err());

        let s = a.to_mechanism();
        assert_eq!(
            s.to_string(),
            "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;prot=esp;mod=trans;spi-c=23456789;spi-s=12345678;port-c=2468;port-s=1357"
        );
        assert_eq!(SecMechanism::parse(&s.to_string()).unwrap().ipsec().unwrap(), a);

        assert!(
            SecMechanism::parse("ipsec-3gpp;alg=hmac-sha-1-96;spi-c=1")
                .unwrap()
                .ipsec()
                .is_err()
        );
        assert!(SecMechanism::parse("ipsec 3gpp").is_err());
    }
}
