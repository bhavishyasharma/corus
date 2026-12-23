//! EAP-AKA' (RFC 9048) as 5G uses it (TS 33.501 §6.1.3.1, Annex F): the
//! keys from CK' and IK', AT_MAC, and the EAP packets of a full
//! authentication: AKA'-Challenge, the peer's answers, Success and Failure.
//!
//! The 5G profile: AT_KDF is 1, AT_KDF_INPUT is the serving network name,
//! the Identity in MK is the SUPI's value (for an IMSI, its digits: TS
//! 33.501 Annex F.3), and K_AUSF is the first 256 bits of EMSK.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// EAP codes (RFC 3748 §4).
pub mod code {
    pub const REQUEST: u8 = 1;
    pub const RESPONSE: u8 = 2;
    pub const SUCCESS: u8 = 3;
    pub const FAILURE: u8 = 4;
}

/// EAP method type of EAP-AKA' (RFC 9048 §6).
pub const TYPE_AKA_PRIME: u8 = 50;

/// EAP-AKA' subtypes (RFC 4187 §11).
pub mod subtype {
    pub const CHALLENGE: u8 = 1;
    pub const AUTHENTICATION_REJECT: u8 = 2;
    pub const SYNCHRONIZATION_FAILURE: u8 = 4;
    pub const IDENTITY: u8 = 5;
    pub const NOTIFICATION: u8 = 12;
    pub const REAUTHENTICATION: u8 = 13;
    pub const CLIENT_ERROR: u8 = 14;
}

/// Attribute types (RFC 4187 §11, RFC 9048 §6).
pub mod attribute {
    pub const AT_RAND: u8 = 1;
    pub const AT_AUTN: u8 = 2;
    pub const AT_RES: u8 = 3;
    pub const AT_AUTS: u8 = 4;
    pub const AT_MAC: u8 = 11;
    pub const AT_CLIENT_ERROR_CODE: u8 = 22;
    pub const AT_KDF_INPUT: u8 = 23;
    pub const AT_KDF: u8 = 24;
}

/// The key derivation function AT_KDF names: 1, PRF' (RFC 9048 §3.2).
pub const KDF_PRF_PRIME: u16 = 1;

/// The keys of a full authentication (RFC 9048 §3.3).
#[derive(Clone)]
pub struct Keys {
    pub k_encr: [u8; 16],
    pub k_aut: [u8; 32],
    pub k_re: [u8; 32],
    pub msk: [u8; 64],
    pub emsk: [u8; 64],
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Keys { .. }")
    }
}

impl Keys {
    /// MK = PRF'(IK' ‖ CK', "EAP-AKA'" ‖ Identity), split into K_encr,
    /// K_aut, K_re, MSK and EMSK.
    pub fn derive(ik_prime: &[u8; 16], ck_prime: &[u8; 16], identity: &str) -> Keys {
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(ik_prime);
        key[16..].copy_from_slice(ck_prime);
        let mut s = b"EAP-AKA'".to_vec();
        s.extend_from_slice(identity.as_bytes());
        let mk = prf_prime(&key, &s, 208);
        Keys {
            k_encr: mk[0..16].try_into().expect("16"),
            k_aut: mk[16..48].try_into().expect("32"),
            k_re: mk[48..80].try_into().expect("32"),
            msk: mk[80..144].try_into().expect("64"),
            emsk: mk[144..208].try_into().expect("64"),
        }
    }

    /// K_AUSF: the most significant 256 bits of EMSK (TS 33.501 §6.1.3.1).
    pub fn kausf(&self) -> [u8; 32] {
        self.emsk[..32].try_into().expect("32")
    }
}

/// PRF'(K, S) = T1 ‖ T2 ‖ …, T1 = HMAC-SHA-256(K, S ‖ 0x01),
/// Tn = HMAC-SHA-256(K, Tn-1 ‖ S ‖ n) (RFC 9048 §3.4), `len` octets.
pub fn prf_prime(key: &[u8], s: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 32);
    let mut t: Vec<u8> = Vec::new();
    let mut n: u8 = 1;
    while out.len() < len {
        let mut mac = HmacSha256::new_from_slice(key).expect("HMAC takes keys of any length");
        mac.update(&t);
        mac.update(s);
        mac.update(&[n]);
        t = mac.finalize().into_bytes().to_vec();
        out.extend_from_slice(&t);
        n = n.wrapping_add(1);
    }
    out.truncate(len);
    out
}

/// An EAP-AKA' attribute: its type and value (after the type and length
/// octets, padding included).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    pub kind: u8,
    pub value: Vec<u8>,
}

/// An EAP packet: Success and Failure have no method data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub code: u8,
    pub identifier: u8,
    /// EAP-AKA' Request or Response: its subtype and attributes.
    pub aka: Option<(u8, Vec<Attribute>)>,
}

/// An EAP packet that is not EAP-AKA' as the 5G profile has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed(pub &'static str);

impl std::fmt::Display for Malformed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "malformed EAP-AKA' packet: {}", self.0)
    }
}

impl std::error::Error for Malformed {}

impl Packet {
    pub fn success(identifier: u8) -> Packet {
        Packet {
            code: code::SUCCESS,
            identifier,
            aka: None,
        }
    }

    pub fn failure(identifier: u8) -> Packet {
        Packet {
            code: code::FAILURE,
            identifier,
            aka: None,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.code, self.identifier, 0, 0];
        if let Some((subtype, attributes)) = &self.aka {
            out.extend_from_slice(&[TYPE_AKA_PRIME, *subtype, 0, 0]);
            for a in attributes {
                let units = (2 + a.value.len()).div_ceil(4);
                out.push(a.kind);
                out.push(u8::try_from(units).expect("attributes are short"));
                out.extend_from_slice(&a.value);
                out.resize(out.len() + units * 4 - 2 - a.value.len(), 0);
            }
        }
        let len = u16::try_from(out.len()).expect("EAP packets are short");
        out[2..4].copy_from_slice(&len.to_be_bytes());
        out
    }

    pub fn decode(octets: &[u8]) -> Result<Packet, Malformed> {
        if octets.len() < 4 {
            return Err(Malformed("shorter than its header"));
        }
        let len = usize::from(u16::from_be_bytes([octets[2], octets[3]]));
        if len < 4 || len > octets.len() {
            return Err(Malformed("length"));
        }
        let octets = &octets[..len];
        let (code, identifier) = (octets[0], octets[1]);
        let aka = match code {
            code::SUCCESS | code::FAILURE => None,
            code::REQUEST | code::RESPONSE => {
                if octets.len() < 8 || octets[4] != TYPE_AKA_PRIME {
                    return Err(Malformed("not EAP-AKA'"));
                }
                let mut attributes = Vec::new();
                let mut rest = &octets[8..];
                while !rest.is_empty() {
                    if rest.len() < 4 {
                        return Err(Malformed("attribute header"));
                    }
                    let units = usize::from(rest[1]);
                    if units == 0 || units * 4 > rest.len() {
                        return Err(Malformed("attribute length"));
                    }
                    attributes.push(Attribute {
                        kind: rest[0],
                        value: rest[2..units * 4].to_vec(),
                    });
                    rest = &rest[units * 4..];
                }
                Some((octets[5], attributes))
            }
            _ => return Err(Malformed("code")),
        };
        Ok(Packet { code, identifier, aka })
    }

    pub fn subtype(&self) -> Option<u8> {
        self.aka.as_ref().map(|(s, _)| *s)
    }

    pub fn attribute(&self, kind: u8) -> Option<&[u8]> {
        self.aka
            .as_ref()?
            .1
            .iter()
            .find(|a| a.kind == kind)
            .map(|a| a.value.as_slice())
    }
}

/// AT_MAC's value: HMAC-SHA-256-128 with K_aut over the packet, AT_MAC's
/// MAC zeroed (RFC 9048 §3.4.1). `packet` must carry AT_MAC.
pub fn mac(k_aut: &[u8; 32], packet: &Packet) -> [u8; 16] {
    let mut zeroed = packet.clone();
    if let Some((_, attributes)) = &mut zeroed.aka {
        for a in attributes.iter_mut().filter(|a| a.kind == attribute::AT_MAC) {
            a.value = vec![0; 18];
        }
    }
    let mut hmac = HmacSha256::new_from_slice(k_aut).expect("HMAC takes keys of any length");
    hmac.update(&zeroed.encode());
    hmac.finalize().into_bytes()[..16].try_into().expect("16")
}

/// Whether the packet's AT_MAC verifies.
pub fn mac_verifies(k_aut: &[u8; 32], packet: &Packet) -> bool {
    match packet.attribute(attribute::AT_MAC) {
        Some(value) if value.len() == 18 => bool::from(value[2..].ct_eq(&mac(k_aut, packet))),
        _ => false,
    }
}

/// Fill in AT_MAC (as the last attribute) and encode.
fn with_mac(k_aut: &[u8; 32], mut packet: Packet) -> Packet {
    if let Some((_, attributes)) = &mut packet.aka {
        attributes.push(Attribute {
            kind: attribute::AT_MAC,
            value: vec![0; 18],
        });
    }
    let value = mac(k_aut, &packet);
    if let Some((_, attributes)) = &mut packet.aka
        && let Some(a) = attributes.last_mut()
    {
        a.value[2..].copy_from_slice(&value);
    }
    packet
}

/// A two-octet reserved field, then `v`.
fn reserved(v: &[u8]) -> Vec<u8> {
    let mut out = vec![0, 0];
    out.extend_from_slice(v);
    out
}

/// A two-octet length (in octets, or bits for AT_RES), then `v`.
fn counted(len: usize, v: &[u8]) -> Vec<u8> {
    let mut out = u16::try_from(len).expect("short").to_be_bytes().to_vec();
    out.extend_from_slice(v);
    out
}

/// EAP-Request/AKA'-Challenge (RFC 9048 §3.1): AT_RAND, AT_AUTN, AT_KDF 1,
/// AT_KDF_INPUT with the serving network name, AT_MAC.
pub fn challenge(identifier: u8, rand: &[u8; 16], autn: &[u8; 16], network_name: &str, k_aut: &[u8; 32]) -> Packet {
    let attributes = vec![
        Attribute {
            kind: attribute::AT_RAND,
            value: reserved(rand),
        },
        Attribute {
            kind: attribute::AT_AUTN,
            value: reserved(autn),
        },
        Attribute {
            kind: attribute::AT_KDF,
            value: KDF_PRF_PRIME.to_be_bytes().to_vec(),
        },
        Attribute {
            kind: attribute::AT_KDF_INPUT,
            value: counted(network_name.len(), network_name.as_bytes()),
        },
    ];
    with_mac(
        k_aut,
        Packet {
            code: code::REQUEST,
            identifier,
            aka: Some((subtype::CHALLENGE, attributes)),
        },
    )
}

/// What a challenge carries for the peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub rand: [u8; 16],
    pub autn: [u8; 16],
    pub network_name: String,
}

impl Challenge {
    /// Read an AKA'-Challenge (its MAC is checked once the peer has its
    /// keys, with [`mac_verifies`]).
    pub fn read(packet: &Packet) -> Result<Challenge, Malformed> {
        if packet.code != code::REQUEST || packet.subtype() != Some(subtype::CHALLENGE) {
            return Err(Malformed("not an AKA'-Challenge"));
        }
        let fixed = |kind, what| {
            packet
                .attribute(kind)
                .and_then(|v| v.get(2..18))
                .and_then(|v| <[u8; 16]>::try_from(v).ok())
                .ok_or(Malformed(what))
        };
        let kdf = packet.attribute(attribute::AT_KDF).ok_or(Malformed("no AT_KDF"))?;
        if kdf.get(..2) != Some(&KDF_PRF_PRIME.to_be_bytes()[..]) {
            return Err(Malformed("AT_KDF is not 1"));
        }
        let input = packet
            .attribute(attribute::AT_KDF_INPUT)
            .ok_or(Malformed("no AT_KDF_INPUT"))?;
        let len = usize::from(u16::from_be_bytes([input[0], input[1]]));
        let name = input.get(2..2 + len).ok_or(Malformed("AT_KDF_INPUT length"))?;
        Ok(Challenge {
            rand: fixed(attribute::AT_RAND, "AT_RAND")?,
            autn: fixed(attribute::AT_AUTN, "AT_AUTN")?,
            network_name: String::from_utf8(name.to_vec()).map_err(|_| Malformed("AT_KDF_INPUT"))?,
        })
    }
}

/// EAP-Response/AKA'-Challenge: AT_RES (`res`, its length in bits) and
/// AT_MAC.
pub fn challenge_response(identifier: u8, res: &[u8], k_aut: &[u8; 32]) -> Packet {
    let attributes = vec![Attribute {
        kind: attribute::AT_RES,
        value: counted(res.len() * 8, res),
    }];
    with_mac(
        k_aut,
        Packet {
            code: code::RESPONSE,
            identifier,
            aka: Some((subtype::CHALLENGE, attributes)),
        },
    )
}

/// The RES of an AKA'-Challenge response.
pub fn res(packet: &Packet) -> Option<&[u8]> {
    let v = packet.attribute(attribute::AT_RES)?;
    let bits = usize::from(u16::from_be_bytes([*v.first()?, *v.get(1)?]));
    if bits % 8 != 0 {
        return None;
    }
    v.get(2..2 + bits / 8)
}

/// EAP-Response/AKA'-Synchronization-Failure: AT_AUTS (RFC 4187 §9.6).
pub fn synchronization_failure(identifier: u8, auts: &[u8; 14]) -> Packet {
    Packet {
        code: code::RESPONSE,
        identifier,
        aka: Some((
            subtype::SYNCHRONIZATION_FAILURE,
            vec![Attribute {
                kind: attribute::AT_AUTS,
                value: auts.to_vec(),
            }],
        )),
    }
}

/// The AUTS of a synchronization failure.
pub fn auts(packet: &Packet) -> Option<[u8; 14]> {
    packet.attribute(attribute::AT_AUTS)?.get(..14)?.try_into().ok()
}

/// EAP-Response/AKA'-Client-Error (RFC 4187 §9.9) with its
/// AT_CLIENT_ERROR_CODE.
pub fn client_error(identifier: u8, error_code: u16) -> Packet {
    Packet {
        code: code::RESPONSE,
        identifier,
        aka: Some((
            subtype::CLIENT_ERROR,
            vec![Attribute {
                kind: attribute::AT_CLIENT_ERROR_CODE,
                value: error_code.to_be_bytes().to_vec(),
            }],
        )),
    }
}

/// EAP-Response/AKA'-Authentication-Reject (RFC 4187 §9.5).
pub fn authentication_reject(identifier: u8) -> Packet {
    Packet {
        code: code::RESPONSE,
        identifier,
        aka: Some((subtype::AUTHENTICATION_REJECT, Vec::new())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_round_trip() {
        let keys = Keys::derive(&[1; 16], &[2; 16], "001010000000001");
        let name = "5G:mnc001.mcc001.3gppnetwork.org";
        let request = challenge(7, &[3; 16], &[4; 16], name, &keys.k_aut);
        let octets = request.encode();
        assert_eq!(octets.len() % 4, 0);
        let back = Packet::decode(&octets).unwrap();
        assert_eq!(back, request);
        assert!(mac_verifies(&keys.k_aut, &back));
        let c = Challenge::read(&back).unwrap();
        assert_eq!((c.rand, c.autn, c.network_name.as_str()), ([3; 16], [4; 16], name));

        let response = challenge_response(7, &[9; 8], &keys.k_aut);
        let back = Packet::decode(&response.encode()).unwrap();
        assert!(mac_verifies(&keys.k_aut, &back));
        assert_eq!(res(&back), Some(&[9u8; 8][..]));
        let other = Keys::derive(&[1; 16], &[2; 16], "001010000000002");
        assert!(!mac_verifies(&other.k_aut, &back), "another identity, other keys");
    }

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s.replace(' ', "")).unwrap()
    }

    /// RFC 9048 Appendix D, test case 1.
    #[test]
    fn rfc_9048_test_case_1() {
        let ck: [u8; 16] = h("5349 fbe0 9864 9f94 8f5d 2e97 3a81 c00f").try_into().unwrap();
        let ik: [u8; 16] = h("9744 871a d32b f9bb d1dd 5ce5 4e3e 2e5a").try_into().unwrap();
        let autn = h("bb52 e91c 747a c3ab 2a5c 23d1 5ee3 51d5");
        let sqn_xor_ak: [u8; 6] = autn[..6].try_into().unwrap();
        let (ck_p, ik_p) = crate::kdf::ck_ik_prime(&ck, &ik, "WLAN", &sqn_xor_ak);
        assert_eq!(ck_p.to_vec(), h("0093 962d 0dd8 4aa5 684b 045c 9edf fa04"));
        assert_eq!(ik_p.to_vec(), h("ccfc 230c a74f cc96 c0a5 d611 64f5 a76c"));
        let keys = Keys::derive(&ik_p, &ck_p, "0555444333222111");
        assert_eq!(keys.k_encr.to_vec(), h("766f a0a6 c317 174b 812d 52fb cd11 a179"));
        assert_eq!(
            keys.k_aut.to_vec(),
            h("0842 ea72 2ff6 835b fa20 3249 9fc3 ec23 c2f0 e388 b4f0 7543 ffc6 77f1 696d 71ea")
        );
        assert_eq!(
            keys.emsk.to_vec(),
            h(
                "f861 703c d775 590e 16c7 679e a387 4ada 8663 11de 2907 64d7 60cf 76df 647e a01c \
               313f 6992 4bdd 7650 ca9b ac14 1ea0 75c4 ef9e 8029 c0e2 90cd bad5 638b 63bc 23fb"
            )
        );
    }

    #[test]
    fn success_and_failure() {
        assert_eq!(Packet::success(3).encode(), [3, 3, 0, 4]);
        assert_eq!(Packet::decode(&[4, 9, 0, 4]).unwrap(), Packet::failure(9));
    }
}
