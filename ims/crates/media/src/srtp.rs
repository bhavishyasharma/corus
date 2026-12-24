//! SRTP and SRTCP (RFC 3711) with the AES-CM and HMAC-SHA1 transforms
//! of RFC 4568's suites `AES_CM_128_HMAC_SHA1_80` and `_32`: what the
//! IMS-AGW needs for media security between UEs and the access edge
//! (TS 33.328).
//!
//! - Session keys derived from the master key and salt with a key
//!   derivation rate of 0 (§4.3): one set for the session's life.
//! - Payloads encrypted in AES counter mode (§4.1.1); RTP packets
//!   authenticated with HMAC-SHA1 over the packet and the roll-over
//!   counter, the tag 80 or 32 bits (§4.2); SRTCP always 80 bits, every
//!   packet encrypted (E set), with its 31-bit index (§3.4).
//! - For each SSRC, the roll-over counter and highest sequence number
//!   (Appendix A), and a 64-packet replay window (§3.3.2).
//!
//! Not here: MKI, key derivation rates other than 0, and re-keying.

use std::collections::HashMap;
use std::fmt;

use aes::Aes128;
use aes::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use sha1::Sha1;

type AesCtr = ctr::Ctr128BE<Aes128>;
type HmacSha1 = Hmac<Sha1>;

const REPLAY_WINDOW: u64 = 64;
/// SRTCP's authentication tag, for both suites (RFC 4568 §6.2).
const RTCP_TAG: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suite {
    AesCm128HmacSha1_80,
    AesCm128HmacSha1_32,
}

impl Suite {
    pub fn name(self) -> &'static str {
        match self {
            Suite::AesCm128HmacSha1_80 => "AES_CM_128_HMAC_SHA1_80",
            Suite::AesCm128HmacSha1_32 => "AES_CM_128_HMAC_SHA1_32",
        }
    }

    pub fn parse(name: &str) -> Option<Suite> {
        match name {
            "AES_CM_128_HMAC_SHA1_80" => Some(Suite::AesCm128HmacSha1_80),
            "AES_CM_128_HMAC_SHA1_32" => Some(Suite::AesCm128HmacSha1_32),
            _ => None,
        }
    }

    /// The RTP authentication tag's length.
    fn tag(self) -> usize {
        match self {
            Suite::AesCm128HmacSha1_80 => 10,
            Suite::AesCm128HmacSha1_32 => 4,
        }
    }
}

/// A master key and salt, as SDES carries them.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MasterKey {
    pub suite: Suite,
    pub key: [u8; 16],
    pub salt: [u8; 14],
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterKey")
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

impl MasterKey {
    /// A new random key and salt.
    pub fn random(suite: Suite) -> MasterKey {
        let mut b = [0u8; 30];
        getrandom::fill(&mut b).expect("random");
        MasterKey::from_bytes(suite, &b)
    }

    /// From the key followed by the salt (30 octets).
    pub fn from_bytes(suite: Suite, b: &[u8; 30]) -> MasterKey {
        let mut key = [0u8; 16];
        let mut salt = [0u8; 14];
        key.copy_from_slice(&b[..16]);
        salt.copy_from_slice(&b[16..]);
        MasterKey { suite, key, salt }
    }

    pub fn to_bytes(&self) -> [u8; 30] {
        let mut b = [0u8; 30];
        b[..16].copy_from_slice(&self.key);
        b[16..].copy_from_slice(&self.salt);
        b
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SrtpError {
    #[error("too short")]
    Short,
    #[error("authentication failed")]
    Auth,
    #[error("replayed")]
    Replay,
}

/// The session keys of one direction (§4.3).
#[derive(Clone)]
struct Keys {
    enc: [u8; 16],
    auth: [u8; 20],
    salt: [u8; 14],
}

/// AES-CM keystream applied to `data` from the IV `iv` (§4.1.1).
fn ctr(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) {
    let mut c = AesCtr::new(key.into(), iv.into());
    c.apply_keystream(data);
}

/// The key derivation (§4.3.1, rate 0): `len` octets for `label`.
fn derive(master: &MasterKey, label: u8, out: &mut [u8]) {
    let mut iv = [0u8; 16];
    iv[..14].copy_from_slice(&master.salt);
    iv[7] ^= label;
    out.fill(0);
    ctr(&master.key, &iv, out);
}

impl Keys {
    fn new(master: &MasterKey, rtcp: bool) -> Keys {
        let base = if rtcp { 3 } else { 0 };
        let mut k = Keys {
            enc: [0; 16],
            auth: [0; 20],
            salt: [0; 14],
        };
        derive(master, base, &mut k.enc);
        derive(master, base + 1, &mut k.auth);
        derive(master, base + 2, &mut k.salt);
        k
    }

    /// The IV for `ssrc` and the packet index `index` (§4.1.1).
    fn iv(&self, ssrc: u32, index: u64) -> [u8; 16] {
        let mut iv = [0u8; 16];
        iv[..14].copy_from_slice(&self.salt);
        for (i, b) in ssrc.to_be_bytes().iter().enumerate() {
            iv[4 + i] ^= b;
        }
        for (i, b) in index.to_be_bytes()[2..].iter().enumerate() {
            iv[8 + i] ^= b;
        }
        iv
    }

    fn mac(&self, parts: &[&[u8]]) -> [u8; 20] {
        let mut m = <HmacSha1 as Mac>::new_from_slice(&self.auth).expect("any key length");
        for p in parts {
            m.update(p);
        }
        m.finalize().into_bytes().into()
    }
}

/// What is kept for each SSRC (Appendix A, §3.3.2).
#[derive(Debug, Clone, Copy, Default)]
struct Source {
    roc: u32,
    /// The highest sequence number seen, once one is.
    highest: Option<u16>,
    /// Packets received below the highest index, as bits (receiving).
    window: u64,
}

impl Source {
    /// The roll-over counter a packet with `seq` most likely has.
    fn guess(&self, seq: u16) -> u32 {
        let Some(s_l) = self.highest else {
            return self.roc;
        };
        if s_l < 0x8000 {
            if seq > s_l && seq - s_l > 0x8000 {
                return self.roc.wrapping_sub(1);
            }
        } else if s_l - 0x8000 > seq {
            return self.roc.wrapping_add(1);
        }
        self.roc
    }

    fn index(&self) -> Option<u64> {
        Some((u64::from(self.roc) << 16) | u64::from(self.highest?))
    }

    /// Whether `index` was seen, or is too old.
    fn replayed(&self, index: u64) -> bool {
        match self.index() {
            Some(top) if index <= top => top - index >= REPLAY_WINDOW || self.window & (1 << (top - index)) != 0,
            _ => false,
        }
    }

    fn accept(&mut self, roc: u32, seq: u16) {
        let index = (u64::from(roc) << 16) | u64::from(seq);
        match self.index() {
            Some(top) if index <= top => self.window |= 1 << (top - index),
            Some(top) => {
                let shift = index - top;
                self.window = if shift >= REPLAY_WINDOW {
                    0
                } else {
                    self.window << shift
                };
                self.window |= 1;
                self.roc = roc;
                self.highest = Some(seq);
            }
            None => {
                self.window = 1;
                self.roc = roc;
                self.highest = Some(seq);
            }
        }
    }
}

/// The RTP header's length: fixed part, CSRCs and any extension.
fn header_len(p: &[u8]) -> Option<usize> {
    if p.len() < 12 {
        return None;
    }
    let mut len = 12 + 4 * usize::from(p[0] & 0x0f);
    if p[0] & 0x10 != 0 {
        let ext = p.get(len + 2..len + 4)?;
        len += 4 + 4 * usize::from(u16::from_be_bytes([ext[0], ext[1]]));
    }
    (len <= p.len()).then_some(len)
}

/// One direction of an SRTP session: what one party sends, protected by
/// its master key.
pub struct Context {
    suite: Suite,
    rtp: Keys,
    rtcp: Keys,
    sources: HashMap<u32, Source>,
    /// The next SRTCP index, when protecting.
    rtcp_index: u32,
    /// The highest SRTCP index received, and the window below it, by SSRC.
    rtcp_seen: HashMap<u32, (u32, u64)>,
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context")
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

impl Context {
    pub fn new(master: &MasterKey) -> Context {
        Context {
            suite: master.suite,
            rtp: Keys::new(master, false),
            rtcp: Keys::new(master, true),
            sources: HashMap::new(),
            rtcp_index: 0,
            rtcp_seen: HashMap::new(),
        }
    }

    /// An RTP packet protected.
    pub fn protect_rtp(&mut self, packet: &[u8]) -> Result<Vec<u8>, SrtpError> {
        let header = header_len(packet).ok_or(SrtpError::Short)?;
        let ssrc = u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]);
        let seq = u16::from_be_bytes([packet[2], packet[3]]);
        let source = self.sources.entry(ssrc).or_default();
        let roc = source.guess(seq);
        source.accept(roc, seq);
        let index = (u64::from(roc) << 16) | u64::from(seq);
        let mut out = packet.to_vec();
        ctr(&self.rtp.enc, &self.rtp.iv(ssrc, index), &mut out[header..]);
        let tag = self.rtp.mac(&[&out, &roc.to_be_bytes()]);
        out.extend_from_slice(&tag[..self.suite.tag()]);
        Ok(out)
    }

    /// An SRTP packet checked, decrypted and its tag removed.
    pub fn unprotect_rtp(&mut self, packet: &[u8]) -> Result<Vec<u8>, SrtpError> {
        let tag_len = self.suite.tag();
        let body = packet.len().checked_sub(tag_len).ok_or(SrtpError::Short)?;
        let (data, tag) = packet.split_at(body);
        let header = header_len(data).ok_or(SrtpError::Short)?;
        let ssrc = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
        let seq = u16::from_be_bytes([data[2], data[3]]);
        let mut source = self.sources.get(&ssrc).copied().unwrap_or_default();
        let roc = source.guess(seq);
        let index = (u64::from(roc) << 16) | u64::from(seq);
        if source.replayed(index) {
            return Err(SrtpError::Replay);
        }
        let expected = self.rtp.mac(&[data, &roc.to_be_bytes()]);
        if !constant_eq(&expected[..tag_len], tag) {
            return Err(SrtpError::Auth);
        }
        source.accept(roc, seq);
        self.sources.insert(ssrc, source);
        let mut out = data.to_vec();
        ctr(&self.rtp.enc, &self.rtp.iv(ssrc, index), &mut out[header..]);
        Ok(out)
    }

    /// An RTCP compound packet protected, encrypted.
    pub fn protect_rtcp(&mut self, packet: &[u8]) -> Result<Vec<u8>, SrtpError> {
        if packet.len() < 8 {
            return Err(SrtpError::Short);
        }
        let ssrc = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
        let index = self.rtcp_index;
        self.rtcp_index = (self.rtcp_index + 1) & 0x7fff_ffff;
        let mut out = packet.to_vec();
        ctr(&self.rtcp.enc, &self.rtcp.iv(ssrc, u64::from(index)), &mut out[8..]);
        out.extend_from_slice(&(index | 0x8000_0000).to_be_bytes());
        let tag = self.rtcp.mac(&[&out]);
        out.extend_from_slice(&tag[..RTCP_TAG]);
        Ok(out)
    }

    /// An SRTCP packet checked, decrypted if it was encrypted, and its
    /// index and tag removed.
    pub fn unprotect_rtcp(&mut self, packet: &[u8]) -> Result<Vec<u8>, SrtpError> {
        let body = packet
            .len()
            .checked_sub(RTCP_TAG + 4)
            .filter(|b| *b >= 8)
            .ok_or(SrtpError::Short)?;
        let (signed, tag) = packet.split_at(body + 4);
        let expected = self.rtcp.mac(&[signed]);
        if !constant_eq(&expected[..RTCP_TAG], tag) {
            return Err(SrtpError::Auth);
        }
        let (data, e_index) = signed.split_at(body);
        let e_index = u32::from_be_bytes([e_index[0], e_index[1], e_index[2], e_index[3]]);
        let index = e_index & 0x7fff_ffff;
        let ssrc = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        let (top, window) = self.rtcp_seen.get(&ssrc).copied().unwrap_or((0, 0));
        if window != 0 && index <= top {
            let back = u64::from(top - index);
            if back >= REPLAY_WINDOW || window & (1 << back) != 0 {
                return Err(SrtpError::Replay);
            }
            self.rtcp_seen.insert(ssrc, (top, window | (1 << back)));
        } else {
            let shift = u64::from(index.wrapping_sub(top));
            let window = if window == 0 || shift >= REPLAY_WINDOW {
                0
            } else {
                window << shift
            };
            self.rtcp_seen.insert(ssrc, (index, window | 1));
        }
        let mut out = data.to_vec();
        if e_index & 0x8000_0000 != 0 {
            ctr(&self.rtcp.enc, &self.rtcp.iv(ssrc, u64::from(index)), &mut out[8..]);
        }
        Ok(out)
    }
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn master() -> MasterKey {
        let mut b = [0u8; 30];
        b[..16].copy_from_slice(&hex("E1F97A0D3E018BE0D64FA32C06DE4139"));
        b[16..].copy_from_slice(&hex("0EC675AD498AFEEBB6960B3AABE6"));
        MasterKey::from_bytes(Suite::AesCm128HmacSha1_80, &b)
    }

    /// RFC 3711 Appendix B.3: the session keys from a master key.
    #[test]
    fn key_derivation() {
        let k = Keys::new(&master(), false);
        assert_eq!(k.enc.to_vec(), hex("C61E7A93744F39EE10734AFE3FF7A087"));
        assert_eq!(k.salt.to_vec(), hex("30CBBC08863D8C85D49DB34A9AE1"));
        assert_eq!(k.auth.to_vec(), hex("CEBE321F6FF7716B6FD4AB49AF256A156D38BAA4"));
    }

    /// RFC 3711 Appendix B.2: the AES-CM keystream from a session key and
    /// IV.
    #[test]
    fn keystream() {
        let key: [u8; 16] = hex("2B7E151628AED2A6ABF7158809CF4F3C").try_into().unwrap();
        let iv: [u8; 16] = hex("F0F1F2F3F4F5F6F7F8F9FAFBFCFD0000").try_into().unwrap();
        let mut out = [0u8; 48];
        ctr(&key, &iv, &mut out);
        assert_eq!(
            out.to_vec(),
            hex("E03EAD0935C95E80E166B16DD92B4EB4 D23513162B02D0F72A43A2FE4A5F97AB 41E95B3BB0A2E8DD477901E4FCA894C0")
        );
    }

    fn rtp(seq: u16, ssrc: u32) -> Vec<u8> {
        let mut p = vec![0x80, 0];
        p.extend(seq.to_be_bytes());
        p.extend([0, 0, 0, 160]);
        p.extend(ssrc.to_be_bytes());
        p.extend((0..160).map(|i| i as u8));
        p
    }

    #[test]
    fn rtp_both_ways() {
        for suite in [Suite::AesCm128HmacSha1_80, Suite::AesCm128HmacSha1_32] {
            let key = MasterKey::random(suite);
            let (mut tx, mut rx) = (Context::new(&key), Context::new(&key));
            for seq in [1u16, 2, 3, 10] {
                let p = rtp(seq, 7);
                let s = tx.protect_rtp(&p).unwrap();
                assert_eq!(s.len(), p.len() + suite.tag());
                assert_ne!(&s[12..p.len()], &p[12..], "the payload is encrypted");
                assert_eq!(&s[..12], &p[..12], "the header is not");
                assert_eq!(rx.unprotect_rtp(&s).unwrap(), p);
            }
        }
    }

    #[test]
    fn tampering_replay_and_other_keys_are_refused() {
        let key = MasterKey::random(Suite::AesCm128HmacSha1_80);
        let (mut tx, mut rx) = (Context::new(&key), Context::new(&key));
        let s = tx.protect_rtp(&rtp(5, 1)).unwrap();
        let mut bad = s.clone();
        bad[20] ^= 1;
        assert_eq!(rx.unprotect_rtp(&bad), Err(SrtpError::Auth));
        assert!(rx.unprotect_rtp(&s).is_ok());
        assert_eq!(rx.unprotect_rtp(&s), Err(SrtpError::Replay));
        let mut other = Context::new(&MasterKey::random(Suite::AesCm128HmacSha1_80));
        assert_eq!(
            other.unprotect_rtp(&tx.protect_rtp(&rtp(6, 1)).unwrap()),
            Err(SrtpError::Auth)
        );
        // Late but inside the window: taken.
        let s8 = tx.protect_rtp(&rtp(8, 1)).unwrap();
        let s7 = tx.protect_rtp(&rtp(7, 1)).unwrap();
        assert!(rx.unprotect_rtp(&s8).is_ok());
        assert!(rx.unprotect_rtp(&s7).is_ok());
    }

    #[test]
    fn the_roll_over_counter() {
        let key = MasterKey::random(Suite::AesCm128HmacSha1_80);
        let (mut tx, mut rx) = (Context::new(&key), Context::new(&key));
        for seq in [65533u16, 65534, 65535, 0, 1, 2] {
            let p = rtp(seq, 9);
            assert_eq!(rx.unprotect_rtp(&tx.protect_rtp(&p).unwrap()).unwrap(), p, "seq {seq}");
        }
        assert_eq!(rx.sources[&9].roc, 1);
    }

    #[test]
    fn rtcp_both_ways() {
        let key = MasterKey::random(Suite::AesCm128HmacSha1_32);
        let (mut tx, mut rx) = (Context::new(&key), Context::new(&key));
        // A receiver report with no blocks, and a BYE.
        let p = [0x80, 201, 0, 1, 0, 0, 0, 7, 0x81, 203, 0, 1, 0, 0, 0, 7];
        for _ in 0..3 {
            let s = tx.protect_rtcp(&p).unwrap();
            assert_eq!(s.len(), p.len() + 4 + RTCP_TAG, "80-bit tags for SRTCP");
            assert_ne!(&s[8..16], &p[8..]);
            assert_eq!(rx.unprotect_rtcp(&s).unwrap(), p);
            assert_eq!(rx.unprotect_rtcp(&s), Err(SrtpError::Replay));
        }
    }
}
