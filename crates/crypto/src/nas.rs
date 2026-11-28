//! NAS ciphering and integrity algorithms (TS 33.501 §5.11, Annex D):
//! NEA0/NIA0 and the AES-based 128-NEA2/128-NIA2, which are 128-EEA2 and
//! 128-EIA2 of TS 33.401 Annex B. The SNOW 3G (NEA1/NIA1) and ZUC
//! (NEA3/NIA3) based algorithms are not implemented yet.
//!
//! These work on whole octets, as NAS messages are octet-aligned.

use aes::Aes128;
use aes::cipher::{KeyIvInit, StreamCipher};
use cmac::{Cmac, Mac};

/// Message direction (TS 33.501 Annex D.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Direction {
    Uplink = 0,
    Downlink = 1,
}

/// The BEARER value for NAS over 3GPP access (TS 33.501 §6.4.3.1).
pub const NAS_BEARER_3GPP: u8 = 0x01;

/// NAS ciphering algorithms (TS 33.501 §5.11.1.1). The value is the
/// algorithm identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipheringAlgorithm {
    Nea0 = 0,
    Nea1 = 1,
    Nea2 = 2,
    Nea3 = 3,
}

/// NAS integrity algorithms (TS 33.501 §5.11.1.2). The value is the
/// algorithm identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegrityAlgorithm {
    Nia0 = 0,
    Nia1 = 1,
    Nia2 = 2,
    Nia3 = 3,
}

/// The algorithm is defined but not implemented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unsupported;

impl std::fmt::Display for Unsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("security algorithm not implemented")
    }
}

impl std::error::Error for Unsupported {}

impl CipheringAlgorithm {
    pub fn supported(self) -> bool {
        matches!(self, CipheringAlgorithm::Nea0 | CipheringAlgorithm::Nea2)
    }

    /// Encrypt or decrypt `data` in place (the same operation for these
    /// stream ciphers).
    pub fn apply(
        self,
        key: &[u8; 16],
        count: u32,
        bearer: u8,
        direction: Direction,
        data: &mut [u8],
    ) -> Result<(), Unsupported> {
        match self {
            CipheringAlgorithm::Nea0 => Ok(()),
            CipheringAlgorithm::Nea2 => {
                nea2(key, count, bearer, direction, data);
                Ok(())
            }
            CipheringAlgorithm::Nea1 | CipheringAlgorithm::Nea3 => Err(Unsupported),
        }
    }
}

impl IntegrityAlgorithm {
    pub fn supported(self) -> bool {
        matches!(self, IntegrityAlgorithm::Nia0 | IntegrityAlgorithm::Nia2)
    }

    /// The 32-bit MAC of `message`. NIA0's is all zeros (TS 33.501 Annex D.1).
    pub fn mac(
        self,
        key: &[u8; 16],
        count: u32,
        bearer: u8,
        direction: Direction,
        message: &[u8],
    ) -> Result<[u8; 4], Unsupported> {
        match self {
            IntegrityAlgorithm::Nia0 => Ok([0; 4]),
            IntegrityAlgorithm::Nia2 => Ok(nia2(key, count, bearer, direction, message)),
            IntegrityAlgorithm::Nia1 | IntegrityAlgorithm::Nia3 => Err(Unsupported),
        }
    }
}

/// The 4th octet of the initial block: BEARER (5 bits), then DIRECTION.
fn bearer_direction(bearer: u8, direction: Direction) -> u8 {
    ((bearer & 0x1f) << 3) | ((direction as u8) << 2)
}

/// 128-NEA2: AES-128 in CTR mode with the initial counter block
/// COUNT ‖ BEARER ‖ DIRECTION ‖ 0^26 ‖ 0^64 (TS 33.401 Annex B.1.3).
pub fn nea2(key: &[u8; 16], count: u32, bearer: u8, direction: Direction, data: &mut [u8]) {
    let mut iv = [0u8; 16];
    iv[0..4].copy_from_slice(&count.to_be_bytes());
    iv[4] = bearer_direction(bearer, direction);
    let mut cipher = ctr::Ctr128BE::<Aes128>::new(key.into(), &iv.into());
    cipher.apply_keystream(data);
}

/// 128-NIA2: AES-128 CMAC over COUNT ‖ BEARER ‖ DIRECTION ‖ 0^26 ‖ MESSAGE,
/// truncated to 32 bits (TS 33.401 Annex B.2.3).
pub fn nia2(key: &[u8; 16], count: u32, bearer: u8, direction: Direction, message: &[u8]) -> [u8; 4] {
    let mut mac = <Cmac<Aes128> as Mac>::new(key.into());
    mac.update(&count.to_be_bytes());
    mac.update(&[bearer_direction(bearer, direction), 0, 0, 0]);
    mac.update(message);
    mac.finalize().into_bytes()[..4].try_into().unwrap()
}
