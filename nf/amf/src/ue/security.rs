//! The UE's 5G NAS security context in the AMF (TS 33.501 §6.7, TS 24.501
//! §4.4): algorithm selection, keys, and NAS COUNTs.

use corus_crypto::kdf::{self, AlgorithmType};
use corus_crypto::nas::{CipheringAlgorithm, Direction, IntegrityAlgorithm};
use corus_nas::Error;
use corus_nas::security::{NasKeys, Protected, protect, unprotect};
use corus_nas::types::UeSecurityCapability;

use crate::config::SecurityConfig;

/// The configured algorithm preferences.
#[derive(Debug, Clone)]
pub struct Algorithms {
    pub integrity: Vec<IntegrityAlgorithm>,
    pub ciphering: Vec<CipheringAlgorithm>,
}

pub fn algorithms(config: &SecurityConfig) -> anyhow::Result<Algorithms> {
    let integrity = config
        .integrity
        .iter()
        .map(|n| match n.to_ascii_uppercase().as_str() {
            "NIA0" => Ok(IntegrityAlgorithm::Nia0),
            "NIA2" => Ok(IntegrityAlgorithm::Nia2),
            "NIA1" | "NIA3" => anyhow::bail!("{n} is not implemented yet"),
            _ => anyhow::bail!("unknown integrity algorithm {n:?}"),
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let ciphering = config
        .ciphering
        .iter()
        .map(|n| match n.to_ascii_uppercase().as_str() {
            "NEA0" => Ok(CipheringAlgorithm::Nea0),
            "NEA2" => Ok(CipheringAlgorithm::Nea2),
            "NEA1" | "NEA3" => anyhow::bail!("{n} is not implemented yet"),
            _ => anyhow::bail!("unknown ciphering algorithm {n:?}"),
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    anyhow::ensure!(
        !integrity.is_empty() && !ciphering.is_empty(),
        "configure security algorithms"
    );
    Ok(Algorithms { integrity, ciphering })
}

impl Algorithms {
    /// The most preferred algorithms the UE supports (TS 33.501 §6.7.1).
    /// NIA0 is only chosen if configured and nothing else is possible.
    pub fn select(&self, ue: &UeSecurityCapability) -> Option<(IntegrityAlgorithm, CipheringAlgorithm)> {
        let integrity = *self.integrity.iter().find(|a| ue.supports_nia(**a as u8))?;
        let ciphering = *self.ciphering.iter().find(|a| ue.supports_nea(**a as u8))?;
        Some((integrity, ciphering))
    }
}

/// A current 5G NAS security context.
#[derive(Debug)]
pub struct SecurityContext {
    pub ngksi: u8,
    pub kamf: [u8; 32],
    pub keys: NasKeys,
    /// The next downlink NAS COUNT to use.
    pub dl_count: u32,
    /// The uplink NAS COUNT of the last message that verified, if any.
    pub ul_count: Option<u32>,
    /// The NH chain of the current AS security context (TS 33.501
    /// §6.9.2.1.1): the last NH and its NH chaining count.
    pub nh: [u8; 32],
    pub ncc: u8,
}

impl SecurityContext {
    pub fn new(ngksi: u8, kamf: [u8; 32], integrity: IntegrityAlgorithm, ciphering: CipheringAlgorithm) -> Self {
        let keys = NasKeys {
            integrity,
            ciphering,
            k_nas_int: kdf::algorithm_key(&kamf, AlgorithmType::NasInt, integrity as u8),
            k_nas_enc: kdf::algorithm_key(&kamf, AlgorithmType::NasEnc, ciphering as u8),
        };
        SecurityContext {
            ngksi,
            kamf,
            keys,
            dl_count: 0,
            ul_count: None,
            nh: [0; 32],
            ncc: 0,
        }
    }

    /// Protect a downlink message with the next downlink COUNT.
    pub fn protect(&mut self, header_type: u8, plain: &[u8]) -> Result<Vec<u8>, Error> {
        let protected = protect(&self.keys, header_type, self.dl_count, Direction::Downlink, plain)?;
        self.dl_count = (self.dl_count + 1) & 0x00ff_ffff;
        Ok(protected.encode())
    }

    /// Check and decipher an uplink message. The COUNT is estimated from the
    /// sequence number and the last COUNT that verified (TS 33.501 §6.4.3.1);
    /// it is only advanced when the MAC verifies.
    pub fn unprotect(&mut self, protected: &Protected) -> Result<Vec<u8>, Error> {
        let sn = u32::from(protected.sequence_number);
        let count = match self.ul_count {
            None => sn,
            Some(last) => {
                let overflow = last >> 8;
                let candidate = (overflow << 8) | sn;
                if candidate <= last {
                    ((overflow + 1) << 8) | sn
                } else {
                    candidate
                }
            }
        };
        let plain = unprotect(&self.keys, count & 0x00ff_ffff, Direction::Uplink, protected)?;
        self.ul_count = Some(count & 0x00ff_ffff);
        Ok(plain)
    }

    /// Decipher the value of a NAS message container in the uplink message
    /// that last verified, at its COUNT (TS 24.501 §4.4.6).
    pub fn decipher(&self, container: &[u8]) -> Result<Vec<u8>, Error> {
        let mut plain = container.to_vec();
        self.keys
            .ciphering
            .apply(
                &self.keys.k_nas_enc,
                self.ul_count.unwrap_or(0),
                corus_crypto::nas::NAS_BEARER_3GPP,
                Direction::Uplink,
                &mut plain,
            )
            .map_err(|_| Error::UnsupportedAlgorithm)?;
        Ok(plain)
    }

    /// K_gNB for a new AS security context, from the current uplink COUNT
    /// (TS 33.501 Annex A.9). It has NCC 0 and starts the NH chain: the NH
    /// derived from it has NCC 1 (§6.9.2.1.1).
    pub fn start_as(&mut self) -> [u8; 32] {
        let kgnb = kdf::kgnb(&self.kamf, self.ul_count.unwrap_or(0));
        self.nh = kdf::nh(&self.kamf, &kgnb);
        self.ncc = 1;
        kgnb
    }

    /// The next {NH, NCC} pair for a handover's target gNB (TS 33.501
    /// §6.9.2.3.3, §6.9.2.3.4): NCC goes up by one and the NH is derived
    /// from the last. The NCC sent is three bits.
    pub fn next_hop(&mut self) -> ([u8; 32], u8) {
        self.nh = kdf::nh(&self.kamf, &self.nh);
        self.ncc = self.ncc.wrapping_add(1);
        (self.nh, self.ncc & 0x07)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_follows_preference_and_ue_support() {
        let algs = algorithms(&SecurityConfig::default()).unwrap();
        // NEA0, NEA2 and NIA2 (bit 8 is algorithm 0).
        let ue = UeSecurityCapability::decode(&[0xa0, 0x20]).unwrap();
        assert_eq!(
            algs.select(&ue),
            Some((IntegrityAlgorithm::Nia2, CipheringAlgorithm::Nea2))
        );
        // Without NIA2 there is nothing to select.
        let no_nia2 = UeSecurityCapability::decode(&[0xa0, 0x40]).unwrap();
        assert_eq!(algs.select(&no_nia2), None);
    }

    #[test]
    fn uplink_count_follows_sequence_number_overflow() {
        let ue = SecurityContext::new(0, [7; 32], IntegrityAlgorithm::Nia2, CipheringAlgorithm::Nea2);
        let mut amf = SecurityContext::new(0, [7; 32], IntegrityAlgorithm::Nia2, CipheringAlgorithm::Nea2);
        for count in [0u32, 1, 255, 256, 300] {
            let p = protect(&ue.keys, 2, count, Direction::Uplink, b"\x7e\x00\x43").unwrap();
            assert_eq!(amf.unprotect(&p).unwrap(), b"\x7e\x00\x43", "count {count}");
            assert_eq!(amf.ul_count, Some(count));
        }
        // A replay of an old message does not verify at the next COUNT.
        let old = protect(&ue.keys, 2, 300, Direction::Uplink, b"\x7e\x00\x43").unwrap();
        assert!(amf.unprotect(&old).is_err());
    }
}
