//! Security protected 5GMM messages (TS 24.501 §4.4, §9.1.1): the header,
//! and protecting and checking a message with a NAS security context.

use corus_crypto::nas::{CipheringAlgorithm, Direction, IntegrityAlgorithm, NAS_BEARER_3GPP};
use subtle_eq::ct_eq;

use crate::buf::Reader;
use crate::{EPD_5GMM, Error};

/// Security header types (TS 24.501 §9.3.1).
pub mod header_type {
    pub const PLAIN: u8 = 0;
    pub const INTEGRITY_PROTECTED: u8 = 1;
    pub const INTEGRITY_PROTECTED_AND_CIPHERED: u8 = 2;
    /// Integrity protected with a new 5G NAS security context (the Security
    /// Mode Command).
    pub const INTEGRITY_PROTECTED_NEW_CONTEXT: u8 = 3;
    /// Integrity protected and ciphered with a new context (the Security
    /// Mode Complete).
    pub const INTEGRITY_PROTECTED_AND_CIPHERED_NEW_CONTEXT: u8 = 4;
}

/// A security protected 5GMM message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protected {
    pub header_type: u8,
    pub mac: [u8; 4],
    /// The 8 least significant bits of the NAS COUNT.
    pub sequence_number: u8,
    /// The plain NAS message, ciphered when the header type says so.
    pub message: Vec<u8>,
}

impl Protected {
    pub fn decode(octets: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(octets);
        if r.u8()? != EPD_5GMM {
            return Err(Error::Invalid("not a 5GMM message"));
        }
        let header_type = r.u8()? & 0x0f;
        if !(1..=4).contains(&header_type) {
            return Err(Error::Invalid("not a security protected header type"));
        }
        Ok(Protected {
            header_type,
            mac: r.array()?,
            sequence_number: r.u8()?,
            message: r.rest().to_vec(),
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![EPD_5GMM, self.header_type];
        out.extend_from_slice(&self.mac);
        out.push(self.sequence_number);
        out.extend_from_slice(&self.message);
        out
    }

    pub fn is_ciphered(&self) -> bool {
        matches!(
            self.header_type,
            header_type::INTEGRITY_PROTECTED_AND_CIPHERED | header_type::INTEGRITY_PROTECTED_AND_CIPHERED_NEW_CONTEXT
        )
    }
}

/// The algorithms and keys of a 5G NAS security context.
#[derive(Clone)]
pub struct NasKeys {
    pub integrity: IntegrityAlgorithm,
    pub ciphering: CipheringAlgorithm,
    pub k_nas_int: [u8; 16],
    pub k_nas_enc: [u8; 16],
}

impl std::fmt::Debug for NasKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NasKeys")
            .field("integrity", &self.integrity)
            .field("ciphering", &self.ciphering)
            .finish_non_exhaustive()
    }
}

/// Protect a plain NAS message with `keys` at NAS COUNT `count` (TS 24.501
/// §4.4.3): cipher it if `header_type` says so, then compute the MAC over the
/// sequence number and the (ciphered) message.
pub fn protect(
    keys: &NasKeys,
    header_type: u8,
    count: u32,
    direction: Direction,
    plain: &[u8],
) -> Result<Protected, Error> {
    let mut message = plain.to_vec();
    let mut protected = Protected {
        header_type,
        mac: [0; 4],
        sequence_number: count as u8,
        message: Vec::new(),
    };
    if protected.is_ciphered() {
        keys.ciphering
            .apply(&keys.k_nas_enc, count, NAS_BEARER_3GPP, direction, &mut message)
            .map_err(|_| Error::UnsupportedAlgorithm)?;
    }
    protected.message = message;
    protected.mac = mac(keys, count, direction, &protected)?;
    Ok(protected)
}

/// Check a protected message's MAC with `keys` at NAS COUNT `count`, and
/// return the plain NAS message (deciphered if it was ciphered).
pub fn unprotect(keys: &NasKeys, count: u32, direction: Direction, protected: &Protected) -> Result<Vec<u8>, Error> {
    let expected = mac(keys, count, direction, protected)?;
    // NIA0 sends an all-zero MAC; it is not checked (TS 33.501 §D.1).
    if keys.integrity != IntegrityAlgorithm::Nia0 && !ct_eq(&expected, &protected.mac) {
        return Err(Error::MacMismatch);
    }
    let mut message = protected.message.clone();
    if protected.is_ciphered() {
        keys.ciphering
            .apply(&keys.k_nas_enc, count, NAS_BEARER_3GPP, direction, &mut message)
            .map_err(|_| Error::UnsupportedAlgorithm)?;
    }
    Ok(message)
}

fn mac(keys: &NasKeys, count: u32, direction: Direction, protected: &Protected) -> Result<[u8; 4], Error> {
    let mut input = Vec::with_capacity(protected.message.len() + 1);
    input.push(protected.sequence_number);
    input.extend_from_slice(&protected.message);
    keys.integrity
        .mac(&keys.k_nas_int, count, NAS_BEARER_3GPP, direction, &input)
        .map_err(|_| Error::UnsupportedAlgorithm)
}

mod subtle_eq {
    /// Compare MACs in constant time.
    pub fn ct_eq(a: &[u8; 4], b: &[u8; 4]) -> bool {
        a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }
}
