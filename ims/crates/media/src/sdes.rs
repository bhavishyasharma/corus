//! SDES (RFC 4568): SRTP keys in SDP, `a=crypto:<tag> <suite> inline:<key||salt>`.
//!
//! The suites of [`crate::srtp`] only. A line with an MKI, more than one
//! key, or session parameters is not one this side takes. A lifetime is
//! accepted and ignored: no stream here lives for 2^31 packets.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use corus_sip::sdp::{Attribute, Media};

use crate::srtp::{MasterKey, Suite};

/// One `a=crypto` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Crypto {
    pub tag: u32,
    pub key: MasterKey,
}

impl Crypto {
    /// The value of an `a=crypto` attribute, if this side takes it.
    pub fn parse(value: &str) -> Option<Crypto> {
        let mut parts = value.split_whitespace();
        let tag = parts.next()?.parse().ok()?;
        let suite = Suite::parse(parts.next()?)?;
        let params = parts.next()?;
        if parts.next().is_some() || params.contains(';') {
            return None;
        }
        let inline = params.strip_prefix("inline:")?;
        let mut fields = inline.split('|');
        let bytes = STANDARD.decode(fields.next()?).ok()?;
        let bytes: [u8; 30] = bytes.try_into().ok()?;
        // A lifetime; an MKI (`n:len`) is not taken.
        for f in fields {
            if f.contains(':') {
                return None;
            }
        }
        Some(Crypto {
            tag,
            key: MasterKey::from_bytes(suite, &bytes),
        })
    }

    pub fn attribute(&self) -> Attribute {
        Attribute::value(
            "crypto",
            format!(
                "{} {} inline:{}",
                self.tag,
                self.key.suite.name(),
                STANDARD.encode(self.key.to_bytes())
            ),
        )
    }
}

/// The first `a=crypto` line of a media description this side takes.
pub fn offered(media: &Media) -> Option<Crypto> {
    media
        .attributes
        .iter()
        .filter(|a| a.name == "crypto")
        .find_map(|a| Crypto::parse(a.value.as_deref()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines() {
        // RFC 4568 §4's example key.
        let c = Crypto::parse("1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR|2^20|1:4");
        assert_eq!(c, None, "an MKI is not taken");
        let c =
            Crypto::parse("1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR|2^20").unwrap();
        assert_eq!((c.tag, c.key.suite), (1, Suite::AesCm128HmacSha1_80));
        assert_eq!(&c.key.key[..3], b"=-n");
        let again = Crypto::parse(c.attribute().value.as_deref().unwrap()).unwrap();
        assert_eq!(again, c);

        assert!(Crypto::parse("2 F8_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR").is_none());
        assert!(Crypto::parse("1 AES_CM_128_HMAC_SHA1_80 inline:c2hvcnQ=").is_none());
        assert!(
            Crypto::parse("1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR UNENCRYPTED_SRTP")
                .is_none()
        );
    }
}
