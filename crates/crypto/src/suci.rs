//! SUCI concealment and de-concealment with ECIES (TS 33.501 Annex C.3):
//! Profile A (X25519) and Profile B (secp256r1, compressed points), both
//! with the ANSI X9.63 KDF over SHA-256, AES-128 in CTR mode and an 8-octet
//! HMAC-SHA-256 tag.
//!
//! The scheme output is the UE's ephemeral public key, the ciphertext and
//! the MAC tag. The home network (the SIDF in the UDM) de-conceals it with
//! its private key; [`conceal`] is the UE's side, for tests and simulators.

use aes::Aes128;
use aes::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Protection Scheme Identifier of Profile A (TS 33.501 Annex C.1).
pub const PROFILE_A: u8 = 1;
/// Protection Scheme Identifier of Profile B.
pub const PROFILE_B: u8 = 2;

/// Octets of the MAC tag (`maclen`).
const MAC_LEN: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SuciError {
    #[error("not a protection scheme with ECIES (Profile A or B)")]
    UnknownScheme,
    #[error("not a valid key for the protection scheme")]
    InvalidKey,
    /// Too short, or its ephemeral public key is not a valid point.
    #[error("the scheme output is malformed")]
    InvalidOutput,
    #[error("the MAC tag does not verify")]
    MacMismatch,
}

/// A home network private key, of Profile A or B.
pub enum PrivateKey {
    A(x25519_dalek::StaticSecret),
    B(p256::SecretKey),
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PrivateKey(profile {})", self.scheme())
    }
}

impl PrivateKey {
    /// A private key of a protection scheme from its 32 octets (for Profile
    /// B, the big-endian scalar).
    pub fn from_bytes(scheme: u8, bytes: &[u8]) -> Result<Self, SuciError> {
        match scheme {
            PROFILE_A => {
                let bytes: [u8; 32] = bytes.try_into().map_err(|_| SuciError::InvalidKey)?;
                Ok(PrivateKey::A(x25519_dalek::StaticSecret::from(bytes)))
            }
            PROFILE_B => p256::SecretKey::from_slice(bytes)
                .map(PrivateKey::B)
                .map_err(|_| SuciError::InvalidKey),
            _ => Err(SuciError::UnknownScheme),
        }
    }

    /// The Protection Scheme Identifier.
    pub fn scheme(&self) -> u8 {
        match self {
            PrivateKey::A(_) => PROFILE_A,
            PrivateKey::B(_) => PROFILE_B,
        }
    }

    /// The home network public key, as provisioned in the USIM: 32 octets
    /// for Profile A, the compressed point (33 octets) for Profile B.
    pub fn public_key(&self) -> Vec<u8> {
        match self {
            PrivateKey::A(secret) => x25519_dalek::PublicKey::from(secret).as_bytes().to_vec(),
            PrivateKey::B(secret) => secret.public_key().to_encoded_point(true).as_bytes().to_vec(),
        }
    }

    /// De-conceal a scheme output (TS 33.501 Annex C.3.3): the scheme input,
    /// such as the MSIN in packed BCD ([`msin_from_bcd`]). The MAC tag is
    /// checked before anything is decrypted.
    pub fn deconceal(&self, output: &[u8]) -> Result<Vec<u8>, SuciError> {
        let key_len = match self {
            PrivateKey::A(_) => 32,
            PrivateKey::B(_) => 33,
        };
        if output.len() <= key_len + MAC_LEN {
            return Err(SuciError::InvalidOutput);
        }
        let (eph_public, rest) = output.split_at(key_len);
        let (ciphertext, tag) = rest.split_at(rest.len() - MAC_LEN);
        let shared = match self {
            PrivateKey::A(secret) => {
                let public: [u8; 32] = eph_public.try_into().expect("32 octets");
                x25519(secret, &public)?
            }
            PrivateKey::B(secret) => {
                // A compressed point only (Annex C.3.4.2), not SEC1's
                // other 33-octet encodings.
                if !matches!(eph_public[0], 0x02 | 0x03) {
                    return Err(SuciError::InvalidOutput);
                }
                let public = p256::PublicKey::from_sec1_bytes(eph_public).map_err(|_| SuciError::InvalidOutput)?;
                let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
                (*shared.raw_secret_bytes()).into()
            }
        };
        let keys = Keys::derive(&shared, eph_public);
        let mut mac = HmacSha256::new_from_slice(&keys.mac).expect("HMAC takes keys of any length");
        mac.update(ciphertext);
        mac.verify_truncated_left(tag).map_err(|_| SuciError::MacMismatch)?;
        let mut plaintext = ciphertext.to_vec();
        keys.apply_ctr(&mut plaintext);
        Ok(plaintext)
    }
}

/// X25519 with the check that the shared secret is not all zeros (a
/// low-order public key from the UE).
fn x25519(secret: &x25519_dalek::StaticSecret, public: &[u8; 32]) -> Result<[u8; 32], SuciError> {
    let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(*public));
    if !shared.was_contributory() {
        return Err(SuciError::InvalidOutput);
    }
    Ok(*shared.as_bytes())
}

/// Conceal a scheme input as a UE does (TS 33.501 Annex C.3.2), with the
/// given ephemeral private key: the scheme output.
pub fn conceal(scheme: u8, hn_public: &[u8], eph_private: &[u8], input: &[u8]) -> Result<Vec<u8>, SuciError> {
    let (eph_public, shared) = match PrivateKey::from_bytes(scheme, eph_private)? {
        PrivateKey::A(secret) => {
            let public: [u8; 32] = hn_public.try_into().map_err(|_| SuciError::InvalidKey)?;
            let shared = x25519(&secret, &public)?;
            (x25519_dalek::PublicKey::from(&secret).as_bytes().to_vec(), shared)
        }
        PrivateKey::B(secret) => {
            let public = p256::PublicKey::from_sec1_bytes(hn_public).map_err(|_| SuciError::InvalidKey)?;
            let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
            let eph_public = secret.public_key().to_encoded_point(true).as_bytes().to_vec();
            (eph_public, (*shared.raw_secret_bytes()).into())
        }
    };
    let keys = Keys::derive(&shared, &eph_public);
    let mut ciphertext = input.to_vec();
    keys.apply_ctr(&mut ciphertext);
    let mut mac = HmacSha256::new_from_slice(&keys.mac).expect("HMAC takes keys of any length");
    mac.update(&ciphertext);
    let tag = mac.finalize().into_bytes();
    Ok([eph_public.as_slice(), &ciphertext, &tag[..MAC_LEN]].concat())
}

/// The keys of Annex C.3.2: EK, ICB and MK, from the ANSI X9.63 KDF with
/// the ephemeral public key as SharedInfo1.
struct Keys {
    enc: [u8; 16],
    icb: [u8; 16],
    mac: [u8; 32],
}

impl Keys {
    fn derive(shared: &[u8; 32], eph_public: &[u8]) -> Self {
        let block = |counter: u32| -> [u8; 32] {
            Sha256::new()
                .chain_update(shared)
                .chain_update(counter.to_be_bytes())
                .chain_update(eph_public)
                .finalize()
                .into()
        };
        let (first, second) = (block(1), block(2));
        Keys {
            enc: first[..16].try_into().expect("16 octets"),
            icb: first[16..].try_into().expect("16 octets"),
            mac: second,
        }
    }

    /// AES-128 in CTR mode from the ICB, incrementing its last 32 bits
    /// (Annex C.3.4.0, NIST SP 800-38A B.1 with m = 32).
    fn apply_ctr(&self, data: &mut [u8]) {
        let mut cipher = ctr::Ctr32BE::<Aes128>::new((&self.enc).into(), (&self.icb).into());
        cipher.apply_keystream(data);
    }
}

/// The MSIN from packed BCD, the digits of each octet low nibble first and
/// an odd count padded with `F` (TS 33.501 Annex C.3.1, TS 24.501 Figure
/// 9.11.3.4.3a). `None` if it is not that.
pub fn msin_from_bcd(bcd: &[u8]) -> Option<String> {
    let mut digits = String::with_capacity(bcd.len() * 2);
    for (i, &octet) in bcd.iter().enumerate() {
        for (j, nibble) in [octet & 0x0f, octet >> 4].into_iter().enumerate() {
            match nibble {
                0..=9 => digits.push(char::from(b'0' + nibble)),
                0x0f if i == bcd.len() - 1 && j == 1 => {}
                _ => return None,
            }
        }
    }
    (!digits.is_empty()).then_some(digits)
}

/// The MSIN in packed BCD, for [`conceal`].
pub fn msin_to_bcd(msin: &str) -> Vec<u8> {
    let digit = |c: u8| c.wrapping_sub(b'0') & 0x0f;
    msin.as_bytes()
        .chunks(2)
        .map(|pair| digit(pair[0]) | pair.get(1).map_or(0xf0, |&c| digit(c) << 4))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    /// TS 33.501 Annex C.4.3.1: Profile A, IMSI-based SUPI.
    #[test]
    fn profile_a() {
        let hn = PrivateKey::from_bytes(
            PROFILE_A,
            &h("c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d"),
        )
        .unwrap();
        assert_eq!(
            hn.public_key(),
            h("5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650")
        );
        let output = h("b2e92f836055a255837debf850b528997ce0201cb82adfe4be1f587d07d8457dcb02352410cddd9e730ef3fa87");
        let input = hn.deconceal(&output).unwrap();
        assert_eq!(input, h("00012080f6"));
        assert_eq!(msin_from_bcd(&input).unwrap(), "001002086");

        let concealed = conceal(
            PROFILE_A,
            &hn.public_key(),
            &h("c80949f13ebe61af4ebdbd293ea4f942696b9e815d7e8f0096bbf6ed7de62256"),
            &msin_to_bcd("001002086"),
        )
        .unwrap();
        assert_eq!(concealed, output);
    }

    /// TS 33.501 Annex C.4.3.2: Profile A, network specific identifier.
    #[test]
    fn profile_a_nai() {
        let hn = PrivateKey::from_bytes(
            PROFILE_A,
            &h("c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d"),
        )
        .unwrap();
        let output = h(concat!(
            "977d8b2fdaa7b64aa700d04227d5b440630ea4ec50f9082273a26bb678c92222",
            "8e358a1582adb15322c10e515141d2039a",
            "12e1d7783a97f1ac"
        ));
        assert_eq!(hn.deconceal(&output).unwrap(), b"verylongusername1");
    }

    /// TS 33.501 Annex C.4.4.1: Profile B, IMSI-based SUPI.
    #[test]
    fn profile_b() {
        let hn = PrivateKey::from_bytes(
            PROFILE_B,
            &h("f1ab1074477ebcc7f554ea1c5fc368b1616730155e0041ac447d6301975fecda"),
        )
        .unwrap();
        assert_eq!(
            hn.public_key(),
            h("0272da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd1")
        );
        let output = h("039aab8376597021e855679a9778ea0b67396e68c66df32c0f41e9acca2da9b9d146a33fc2716ac7dae96aa30a4d");
        assert_eq!(msin_from_bcd(&hn.deconceal(&output).unwrap()).unwrap(), "001002086");

        let concealed = conceal(
            PROFILE_B,
            &hn.public_key(),
            &h("99798858a1dc6a2c68637149a4b1dbfd1fdff5addd62a2142f06699ed7602529"),
            &msin_to_bcd("001002086"),
        )
        .unwrap();
        assert_eq!(concealed, output);
    }

    #[test]
    fn failures() {
        let hn = PrivateKey::from_bytes(
            PROFILE_A,
            &h("c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d"),
        )
        .unwrap();
        let mut output =
            h("b2e92f836055a255837debf850b528997ce0201cb82adfe4be1f587d07d8457dcb02352410cddd9e730ef3fa87");
        *output.last_mut().unwrap() ^= 1;
        assert_eq!(hn.deconceal(&output), Err(SuciError::MacMismatch));
        assert_eq!(hn.deconceal(&output[..40]), Err(SuciError::InvalidOutput));
        // A low-order point gives an all-zero shared secret.
        let mut zero = vec![0u8; 32];
        zero.extend_from_slice(&[0; 13]);
        assert_eq!(hn.deconceal(&zero), Err(SuciError::InvalidOutput));

        let b = PrivateKey::from_bytes(
            PROFILE_B,
            &h("f1ab1074477ebcc7f554ea1c5fc368b1616730155e0041ac447d6301975fecda"),
        )
        .unwrap();
        for tag in [0x05u8, 0x03] {
            // A compact point, and an x that is not on the curve.
            let mut bad = vec![tag; 33];
            bad[1..].fill(if tag == 0x03 { 0xff } else { 0x05 });
            bad.extend_from_slice(&[0; 13]);
            assert_eq!(b.deconceal(&bad), Err(SuciError::InvalidOutput));
        }
        assert_eq!(
            PrivateKey::from_bytes(PROFILE_B, &[0; 32]).unwrap_err(),
            SuciError::InvalidKey
        );
        assert_eq!(
            PrivateKey::from_bytes(3, &[1; 32]).unwrap_err(),
            SuciError::UnknownScheme
        );
    }

    #[test]
    fn bcd() {
        assert_eq!(msin_to_bcd("0123456789"), h("1032547698"));
        assert_eq!(msin_from_bcd(&h("1032547698")).unwrap(), "0123456789");
        assert_eq!(msin_from_bcd(&h("10f2")).unwrap(), "012");
        assert_eq!(msin_from_bcd(&h("f210")), None, "F only as the last nibble");
        assert_eq!(msin_from_bcd(&h("1a")), None);
    }
}
