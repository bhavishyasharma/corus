//! 5G-AKA in the home network (TS 33.501 §6.1.3.2): generating
//! authentication vectors in the UDM, and resynchronisation (TS 33.102 §6.3.5).

use subtle::ConstantTimeEq;

use crate::kdf;
use crate::milenage::Milenage;

/// The authentication and key generation functions of a subscriber (TS
/// 33.102 §6.3), with its long-term key: [`Milenage`] or
/// [`Tuak`](crate::tuak::Tuak).
pub trait AkaFunctions: Send + Sync {
    /// f1: the network authentication code MAC-A.
    fn f1(&self, rand: &[u8; 16], sqn: &[u8; 6], amf: &[u8; 2]) -> [u8; 8];
    /// f1*: the resynchronisation authentication code MAC-S.
    fn f1_star(&self, rand: &[u8; 16], sqn: &[u8; 6], amf: &[u8; 2]) -> [u8; 8];
    /// f2, f3, f4 and f5.
    fn f2345(&self, rand: &[u8; 16]) -> Outputs;
    /// f5*: the anonymity key used in resynchronisation.
    fn f5_star(&self, rand: &[u8; 16]) -> [u8; 6];
}

/// The outputs of f2, f3, f4 and f5 for one RAND.
#[derive(Clone, PartialEq, Eq)]
pub struct Outputs {
    /// f2: the response RES (32 to 128 bits).
    pub res: Vec<u8>,
    /// f3: the cipher key CK.
    pub ck: [u8; 16],
    /// f4: the integrity key IK.
    pub ik: [u8; 16],
    /// f5: the anonymity key AK.
    pub ak: [u8; 6],
}

impl std::fmt::Debug for Outputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Outputs { .. }")
    }
}

impl AkaFunctions for Milenage {
    fn f1(&self, rand: &[u8; 16], sqn: &[u8; 6], amf: &[u8; 2]) -> [u8; 8] {
        Milenage::f1(self, rand, sqn, amf).0
    }

    fn f1_star(&self, rand: &[u8; 16], sqn: &[u8; 6], amf: &[u8; 2]) -> [u8; 8] {
        Milenage::f1(self, rand, sqn, amf).1
    }

    fn f2345(&self, rand: &[u8; 16]) -> Outputs {
        let out = Milenage::f2345(self, rand);
        Outputs {
            res: out.res.to_vec(),
            ck: out.ck,
            ik: out.ik,
            ak: out.ak,
        }
    }

    fn f5_star(&self, rand: &[u8; 16]) -> [u8; 6] {
        Milenage::f5_star(self, rand)
    }
}

/// A 5G home environment authentication vector (TS 33.501 §6.1.3.2.0).
#[derive(Clone, PartialEq, Eq)]
pub struct HeAv {
    pub rand: [u8; 16],
    /// AUTN = (SQN ⊕ AK) ‖ AMF ‖ MAC-A.
    pub autn: [u8; 16],
    pub xres_star: [u8; 16],
    pub kausf: [u8; 32],
}

impl std::fmt::Debug for HeAv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeAv").field("rand", &self.rand).finish_non_exhaustive()
    }
}

/// Generate a 5G HE AV for `sqn`, the authentication management field `amf`
/// and a fresh `rand`, for the given serving network.
pub fn generate_he_av(
    m: &dyn AkaFunctions,
    sqn: &[u8; 6],
    amf: &[u8; 2],
    rand: &[u8; 16],
    serving_network_name: &str,
) -> HeAv {
    let mac_a = m.f1(rand, sqn, amf);
    let out = m.f2345(rand);
    let sqn_xor_ak: [u8; 6] = std::array::from_fn(|i| sqn[i] ^ out.ak[i]);

    let mut autn = [0u8; 16];
    autn[0..6].copy_from_slice(&sqn_xor_ak);
    autn[6..8].copy_from_slice(amf);
    autn[8..16].copy_from_slice(&mac_a);

    HeAv {
        rand: *rand,
        autn,
        xres_star: kdf::res_star(&out.ck, &out.ik, serving_network_name, rand, &out.res),
        kausf: kdf::kausf(&out.ck, &out.ik, serving_network_name, &sqn_xor_ak),
    }
}

/// A transformed authentication vector for EAP-AKA' (TS 33.501 §6.1.3.1
/// step 2): RAND, AUTN, XRES, CK', IK'.
#[derive(Clone, PartialEq, Eq)]
pub struct EapAv {
    pub rand: [u8; 16],
    pub autn: [u8; 16],
    pub xres: Vec<u8>,
    pub ck_prime: [u8; 16],
    pub ik_prime: [u8; 16],
}

impl std::fmt::Debug for EapAv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EapAv")
            .field("rand", &self.rand)
            .finish_non_exhaustive()
    }
}

/// Generate an EAP-AKA' vector, as [`generate_he_av`] for 5G-AKA.
pub fn generate_eap_av(
    m: &dyn AkaFunctions,
    sqn: &[u8; 6],
    amf: &[u8; 2],
    rand: &[u8; 16],
    serving_network_name: &str,
) -> EapAv {
    let mac_a = m.f1(rand, sqn, amf);
    let out = m.f2345(rand);
    let sqn_xor_ak: [u8; 6] = std::array::from_fn(|i| sqn[i] ^ out.ak[i]);
    let mut autn = [0u8; 16];
    autn[0..6].copy_from_slice(&sqn_xor_ak);
    autn[6..8].copy_from_slice(amf);
    autn[8..16].copy_from_slice(&mac_a);
    let (ck_prime, ik_prime) = kdf::ck_ik_prime(&out.ck, &out.ik, serving_network_name, &sqn_xor_ak);
    EapAv {
        rand: *rand,
        autn,
        xres: out.res,
        ck_prime,
        ik_prime,
    }
}

/// A UMTS authentication vector (TS 33.102 §6.3.2): RAND, XRES, CK, IK and
/// AUTN, used as is for IMS AKA (TS 33.203 §6.1).
#[derive(Clone, PartialEq, Eq)]
pub struct UmtsAv {
    pub rand: [u8; 16],
    pub xres: Vec<u8>,
    pub ck: [u8; 16],
    pub ik: [u8; 16],
    pub autn: [u8; 16],
}

impl std::fmt::Debug for UmtsAv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UmtsAv")
            .field("rand", &self.rand)
            .finish_non_exhaustive()
    }
}

/// Generate a UMTS AV, as [`generate_he_av`] for 5G-AKA but with no key
/// derivation from CK and IK.
pub fn generate_umts_av(m: &dyn AkaFunctions, sqn: &[u8; 6], amf: &[u8; 2], rand: &[u8; 16]) -> UmtsAv {
    let mac_a = m.f1(rand, sqn, amf);
    let out = m.f2345(rand);
    let mut autn = [0u8; 16];
    for i in 0..6 {
        autn[i] = sqn[i] ^ out.ak[i];
    }
    autn[6..8].copy_from_slice(amf);
    autn[8..16].copy_from_slice(&mac_a);
    UmtsAv {
        rand: *rand,
        xres: out.res,
        ck: out.ck,
        ik: out.ik,
        autn,
    }
}

/// AUTS did not verify: MAC-S is wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidAuts;

impl std::fmt::Display for InvalidAuts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AUTS does not verify")
    }
}

impl std::error::Error for InvalidAuts {}

/// Verify a resynchronisation token AUTS = (SQN_MS ⊕ AK*) ‖ MAC-S sent by the
/// UE for `rand`, and return the UE's SQN_MS (TS 33.102 §6.3.3, §6.3.5).
/// MAC-S is computed with the dummy AMF 0x0000.
pub fn resync(m: &dyn AkaFunctions, rand: &[u8; 16], auts: &[u8; 14]) -> Result<[u8; 6], InvalidAuts> {
    let ak_star = m.f5_star(rand);
    let sqn_ms: [u8; 6] = std::array::from_fn(|i| auts[i] ^ ak_star[i]);
    let mac_s = m.f1_star(rand, &sqn_ms, &[0, 0]);
    if bool::from(mac_s.ct_eq(&auts[6..14])) {
        Ok(sqn_ms)
    } else {
        Err(InvalidAuts)
    }
}

/// Number of IND bits in SQN = SEQ ‖ IND (TS 33.102 Annex C.3.2; 5 is the
/// recommended value).
pub const IND_BITS: u32 = 5;

/// The next SQN to use after `sqn`: SEQ + 1 with IND 0 (TS 33.102 Annex C.3.2),
/// wrapping within 48 bits.
pub fn next_sqn(sqn: u64) -> u64 {
    let seq = sqn >> IND_BITS;
    ((seq + 1) << IND_BITS) & 0xffff_ffff_ffff
}

/// An SQN as 6 big-endian bytes.
pub fn sqn_bytes(sqn: u64) -> [u8; 6] {
    sqn.to_be_bytes()[2..8].try_into().unwrap()
}

/// An SQN from 6 big-endian bytes.
pub fn sqn_from_bytes(bytes: &[u8; 6]) -> u64 {
    let mut b = [0u8; 8];
    b[2..].copy_from_slice(bytes);
    u64::from_be_bytes(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h<const N: usize>(s: &str) -> [u8; N] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    const SN: &str = "5G:mnc001.mcc001.3gppnetwork.org";

    /// TS 35.208 test set 1, assembled into an AV.
    #[test]
    fn umts_av_from_test_set_1() {
        let sqn = h("ff9bb4d0b607");
        let av = generate_umts_av(&milenage(), &sqn, &[0xb9, 0xb9], &h("23553cbe9637a89d218ae64dae47bf35"));
        assert_eq!(av.xres, h::<8>("a54211d5e3ba50bf"));
        assert_eq!(av.ck, h::<16>("b40ba9a3c58b2a05bbf0d987b21bf8cb"));
        assert_eq!(av.ik, h::<16>("f769bcd751044604127672711c6d3441"));
        let ak: [u8; 6] = h("aa689c648370");
        let sqn_xor_ak: [u8; 6] = std::array::from_fn(|i| sqn[i] ^ ak[i]);
        assert_eq!(av.autn[0..6], sqn_xor_ak);
        assert_eq!(av.autn[6..8], [0xb9, 0xb9]);
        assert_eq!(av.autn[8..16], h::<8>("4a9ffac354dfafb3"));
    }

    fn milenage() -> Milenage {
        Milenage::from_op(
            &h("465b5ce8b199b49faa5f0a2ee238a6bc"),
            &h("cdc202d5123e20f62b6d676ac72cb318"),
        )
    }

    /// Play the USIM's part (TS 33.102 §6.3.3, TS 33.501 §6.1.3.2): check
    /// AUTN and compute RES* and K_AUSF from the UE's side.
    fn usim(m: &Milenage, rand: &[u8; 16], autn: &[u8; 16]) -> ([u8; 16], [u8; 32]) {
        let out = m.f2345(rand);
        let sqn_xor_ak: [u8; 6] = autn[0..6].try_into().unwrap();
        let sqn: [u8; 6] = std::array::from_fn(|i| sqn_xor_ak[i] ^ out.ak[i]);
        let (xmac, _) = m.f1(rand, &sqn, &autn[6..8].try_into().unwrap());
        assert_eq!(&xmac, &autn[8..16], "the USIM accepts AUTN");
        (
            kdf::res_star(&out.ck, &out.ik, SN, rand, &out.res),
            kdf::kausf(&out.ck, &out.ik, SN, &sqn_xor_ak),
        )
    }

    #[test]
    fn ue_and_home_network_agree() {
        let m = milenage();
        let rand = h("23553cbe9637a89d218ae64dae47bf35");
        let av = generate_he_av(&m, &h("ff9bb4d0b607"), &h("8000"), &rand, SN);
        let (res_star, kausf) = usim(&m, &rand, &av.autn);
        assert_eq!(res_star, av.xres_star);
        assert_eq!(kausf, av.kausf);
        // AUTN's first part is SQN ⊕ AK with AK from TS 35.208 test set 1.
        assert_eq!(
            av.autn[0..6],
            [
                0xff ^ 0xaa,
                0x9b ^ 0x68,
                0xb4 ^ 0x9c,
                0xd0 ^ 0x64,
                0xb6 ^ 0x83,
                0x07 ^ 0x70
            ]
        );
    }

    #[test]
    fn resync_recovers_the_ue_sqn() {
        let m = milenage();
        let rand = h("23553cbe9637a89d218ae64dae47bf35");
        let sqn_ms = h::<6>("000000000a40");
        // The USIM builds AUTS = (SQN_MS ⊕ AK*) ‖ MAC-S, MAC-S with AMF 0x0000.
        let ak_star = m.f5_star(&rand);
        let (_, mac_s) = m.f1(&rand, &sqn_ms, &[0, 0]);
        let mut auts = [0u8; 14];
        for i in 0..6 {
            auts[i] = sqn_ms[i] ^ ak_star[i];
        }
        auts[6..].copy_from_slice(&mac_s);
        assert_eq!(resync(&m, &rand, &auts), Ok(sqn_ms));

        auts[13] ^= 1;
        assert_eq!(resync(&m, &rand, &auts), Err(InvalidAuts));
    }

    /// The home network and a USIM with TUAK, with RES of 128 bits.
    #[test]
    fn tuak_vectors() {
        use crate::tuak::{Parameters, Tuak};
        let parameters = Parameters {
            res_bits: 128,
            iterations: 1,
        };
        let m = Tuak::new(&[0x2b; 32], &[0x55; 32], parameters).unwrap();
        let (sqn, amf, rand) = (h("000000000a40"), h("8000"), [7; 16]);
        let out = m.f2345(&rand);
        let av = generate_he_av(&m, &sqn, &amf, &rand, SN);
        assert_eq!(av.xres_star, kdf::res_star(&out.ck, &out.ik, SN, &rand, &out.res));
        assert_eq!(av.autn[8..], m.f1(&rand, &sqn, &amf));
        assert_eq!(generate_eap_av(&m, &sqn, &amf, &rand, SN).xres.len(), 16);
        assert_eq!(generate_umts_av(&m, &sqn, &amf, &rand).xres, out.res);

        let ak_star = m.f5_star(&rand);
        let mut auts = [0u8; 14];
        for i in 0..6 {
            auts[i] = sqn[i] ^ ak_star[i];
        }
        auts[6..].copy_from_slice(&m.f1_star(&rand, &sqn, &[0, 0]));
        assert_eq!(resync(&m, &rand, &auts), Ok(sqn));
        auts[6] ^= 1;
        assert_eq!(resync(&m, &rand, &auts), Err(InvalidAuts));
    }

    #[test]
    fn sqn_arithmetic() {
        assert_eq!(next_sqn(0), 32);
        assert_eq!(next_sqn(0x21), 0x40, "IND is reset, SEQ incremented");
        assert_eq!(next_sqn(0xffff_ffff_ffe0), 0, "wraps within 48 bits");
        assert_eq!(sqn_from_bytes(&sqn_bytes(0x0102_0304_0506)), 0x0102_0304_0506);
    }
}
