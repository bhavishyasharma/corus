//! Key derivation: the generic KDF (TS 33.220 Annex B.2) and the 5G-AKA
//! derivations of TS 33.501 Annex A.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// The generic KDF: HMAC-SHA-256(key, S) with
/// S = FC ‖ P0 ‖ L0 ‖ P1 ‖ L1 ‖ …, where Li is the length of Pi as two
/// big-endian bytes (TS 33.220 Annex B.2).
pub fn kdf(key: &[u8], fc: u8, params: &[&[u8]]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC takes keys of any length");
    mac.update(&[fc]);
    for p in params {
        let len = u16::try_from(p.len()).expect("KDF parameters are under 64 KiB");
        mac.update(p);
        mac.update(&len.to_be_bytes());
    }
    mac.finalize().into_bytes().into()
}

/// The serving network name (TS 24.501 §9.12.1, TS 33.501 §6.1.1.4):
/// `5G:mnc<MNC>.mcc<MCC>.3gppnetwork.org`, with a two-digit MNC padded to three;
/// an SNPN's has `:<NID>` after it, in upper case (TS 33.501 §I.3.2).
pub fn serving_network_name(mcc: &str, mnc: &str, nid: Option<&str>) -> String {
    let nid = nid
        .map(|nid| format!(":{}", nid.to_ascii_uppercase()))
        .unwrap_or_default();
    format!("5G:mnc{mnc:0>3}.mcc{mcc}.3gppnetwork.org{nid}")
}

/// K_AUSF from CK ‖ IK (TS 33.501 Annex A.2).
pub fn kausf(ck: &[u8; 16], ik: &[u8; 16], serving_network_name: &str, sqn_xor_ak: &[u8; 6]) -> [u8; 32] {
    kdf(&ck_ik(ck, ik), 0x6a, &[serving_network_name.as_bytes(), sqn_xor_ak])
}

/// CK' and IK' for EAP-AKA' (TS 33.501 Annex A.3, TS 33.402 Annex A.2):
/// FC 0x20, the serving network name as access network identity, and
/// SQN ⊕ AK; CK' is the first 128 bits of the output, IK' the last.
pub fn ck_ik_prime(
    ck: &[u8; 16],
    ik: &[u8; 16],
    serving_network_name: &str,
    sqn_xor_ak: &[u8; 6],
) -> ([u8; 16], [u8; 16]) {
    let out = kdf(&ck_ik(ck, ik), 0x20, &[serving_network_name.as_bytes(), sqn_xor_ak]);
    (out[..16].try_into().unwrap(), out[16..].try_into().unwrap())
}

/// RES* or XRES* from CK ‖ IK: the 128 least significant bits of the KDF
/// output (TS 33.501 Annex A.4).
pub fn res_star(ck: &[u8; 16], ik: &[u8; 16], serving_network_name: &str, rand: &[u8; 16], res: &[u8]) -> [u8; 16] {
    let out = kdf(&ck_ik(ck, ik), 0x6b, &[serving_network_name.as_bytes(), rand, res]);
    out[16..].try_into().unwrap()
}

/// HRES* or HXRES*: the 128 least significant bits of SHA-256(RAND ‖ RES*)
/// (TS 33.501 Annex A.5).
pub fn hres_star(rand: &[u8; 16], res_star: &[u8; 16]) -> [u8; 16] {
    let digest = Sha256::new().chain_update(rand).chain_update(res_star).finalize();
    digest[16..].try_into().unwrap()
}

/// K_SEAF from K_AUSF (TS 33.501 Annex A.6).
pub fn kseaf(kausf: &[u8; 32], serving_network_name: &str) -> [u8; 32] {
    kdf(kausf, 0x6c, &[serving_network_name.as_bytes()])
}

/// The 128 least significant bits of a KDF output.
fn lsb128(out: [u8; 32]) -> [u8; 16] {
    out[16..].try_into().expect("16 octets")
}

/// SoR-MAC-I_AUSF (TS 33.501 Annex A.17): FC 0x77, the SoR header, the
/// CounterSoR and, if the request had any, the octets of the SoR
/// transparent container beyond octet 22 (the list or secured packet).
pub fn sor_mac_iausf(kausf: &[u8; 32], sor_header: u8, counter_sor: u16, list: Option<&[u8]>) -> [u8; 16] {
    let (header, counter) = ([sor_header], counter_sor.to_be_bytes());
    let out = match list {
        Some(list) => kdf(kausf, 0x77, &[&header, &counter, list]),
        None => kdf(kausf, 0x77, &[&header, &counter]),
    };
    lsb128(out)
}

/// SoR-MAC-I_UE and SoR-XMAC-I_UE (TS 33.501 Annex A.18): FC 0x78, the
/// SoR Acknowledgement (0x01) and the CounterSoR.
pub fn sor_mac_iue(kausf: &[u8; 32], counter_sor: u16) -> [u8; 16] {
    lsb128(kdf(kausf, 0x78, &[&[0x01], &counter_sor.to_be_bytes()]))
}

/// UPU-MAC-I_AUSF (TS 33.501 Annex A.19): FC 0x7B, the UE parameters
/// update list (TS 24.501 §9.11.3.53A from octet 23) and the CounterUPU.
pub fn upu_mac_iausf(kausf: &[u8; 32], update_data: &[u8], counter_upu: u16) -> [u8; 16] {
    lsb128(kdf(kausf, 0x7b, &[update_data, &counter_upu.to_be_bytes()]))
}

/// UPU-MAC-I_UE and UPU-XMAC-I_UE (TS 33.501 Annex A.20): FC 0x7C, the UPU
/// Acknowledgement (0x01) and the CounterUPU.
pub fn upu_mac_iue(kausf: &[u8; 32], counter_upu: u16) -> [u8; 16] {
    lsb128(kdf(kausf, 0x7c, &[&[0x01], &counter_upu.to_be_bytes()]))
}

/// The ABBA parameter for the initial set of 5GS security features
/// (TS 33.501 Annex A.7.1).
pub const ABBA_INITIAL: [u8; 2] = [0x00, 0x00];

/// K_AMF from K_SEAF (TS 33.501 Annex A.7). `supi` is the IMSI digits (for an
/// IMSI-based SUPI) or the NAI, as a character string.
pub fn kamf(kseaf: &[u8; 32], supi: &str, abba: &[u8]) -> [u8; 32] {
    kdf(kseaf, 0x6d, &[supi.as_bytes(), abba])
}

/// Algorithm type distinguishers (TS 33.501 Annex A.8, Table A.8-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AlgorithmType {
    NasEnc = 0x01,
    NasInt = 0x02,
    RrcEnc = 0x03,
    RrcInt = 0x04,
    UpEnc = 0x05,
    UpInt = 0x06,
}

/// A 128-bit algorithm key, such as K_NASint from K_AMF: the 128 least
/// significant bits of the KDF output (TS 33.501 Annex A.8). `algorithm` is
/// the algorithm identity (2 for 128-NIA2/128-NEA2).
pub fn algorithm_key(key: &[u8; 32], kind: AlgorithmType, algorithm: u8) -> [u8; 16] {
    let out = kdf(key, 0x69, &[&[kind as u8], &[algorithm & 0x0f]]);
    out[16..].try_into().unwrap()
}

/// K_gNB from K_AMF and the uplink NAS COUNT, for 3GPP access (TS 33.501
/// Annex A.9).
pub fn kgnb(kamf: &[u8; 32], uplink_nas_count: u32) -> [u8; 32] {
    kdf(kamf, 0x6e, &[&uplink_nas_count.to_be_bytes(), &[0x01]])
}

/// NH (Next Hop) from K_AMF and the sync input: the K_gNB of the initial
/// AS security context, then the previous NH (TS 33.501 Annex A.10).
pub fn nh(kamf: &[u8; 32], sync_input: &[u8; 32]) -> [u8; 32] {
    kdf(kamf, 0x6f, &[sync_input])
}

fn ck_ik(ck: &[u8; 16], ik: &[u8; 16]) -> [u8; 32] {
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(ck);
    key[16..].copy_from_slice(ik);
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    /// HMAC-SHA-256 over S as spelled out, for the Annex A.17–A.20 inputs.
    fn hmac(key: &[u8], s: &[u8]) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(key).unwrap();
        mac.update(s);
        mac.finalize().into_bytes().into()
    }

    #[test]
    fn sor_and_upu_macs() {
        let k = [0x5a; 32];
        let list = [0x00, 0xf1, 0x10, 0x08, 0x00];
        // FC ‖ P0 ‖ L0 ‖ P1 ‖ L1 ‖ P2 ‖ L2.
        let s = [
            &[0x77, 0x0e, 0x00, 0x01, 0x00, 0x01, 0x00, 0x02][..],
            &list,
            &[0x00, 0x05],
        ]
        .concat();
        assert_eq!(sor_mac_iausf(&k, 0x0e, 1, Some(&list)), hmac(&k, &s)[16..]);
        let s = [0x77, 0x02, 0x00, 0x01, 0x00, 0x02, 0x00, 0x02];
        assert_eq!(sor_mac_iausf(&k, 0x02, 2, None), hmac(&k, &s)[16..]);
        let s = [0x78, 0x01, 0x00, 0x01, 0x00, 0x07, 0x00, 0x02];
        assert_eq!(sor_mac_iue(&k, 7), hmac(&k, &s)[16..]);
        let data = [0x04, 0x00, 0x02, 0xf0, 0xff];
        let s = [&[0x7b][..], &data, &[0x00, 0x05, 0x00, 0x03, 0x00, 0x02]].concat();
        assert_eq!(upu_mac_iausf(&k, &data, 3), hmac(&k, &s)[16..]);
        let s = [0x7c, 0x01, 0x00, 0x01, 0x01, 0x00, 0x00, 0x02];
        assert_eq!(upu_mac_iue(&k, 0x0100), hmac(&k, &s)[16..]);
    }

    fn h<const N: usize>(s: &str) -> [u8; N] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    /// TS 33.501 gives no test data for these derivations. The expected values
    /// come from an independent implementation (Python's `hmac`/`hashlib`)
    /// of the same layout, with CK, IK, RAND, RES and SQN ⊕ AK from TS 35.208
    /// test set 1.
    #[test]
    fn derivations_match_a_reference_implementation() {
        let ck = h("b40ba9a3c58b2a05bbf0d987b21bf8cb");
        let ik = h("f769bcd751044604127672711c6d3441");
        let rand = h("23553cbe9637a89d218ae64dae47bf35");
        let res: [u8; 8] = h("a54211d5e3ba50bf");
        let sqn_xor_ak: [u8; 6] = std::array::from_fn(|i| h::<6>("ff9bb4d0b607")[i] ^ h::<6>("aa689c648370")[i]);
        let sn = "5G:mnc001.mcc001.3gppnetwork.org";

        let kausf = kausf(&ck, &ik, sn, &sqn_xor_ak);
        assert_eq!(
            kausf,
            h::<32>("474698caf02cc715db2ec0726510cfee6caa5bb1a649cb01224f2e23af94de1b")
        );
        let xres_star = res_star(&ck, &ik, sn, &rand, &res);
        assert_eq!(xres_star, h::<16>("f236a7417272bfb2d66d4d670733b527"));
        assert_eq!(
            hres_star(&rand, &xres_star),
            h::<16>("20a71900b01776bfd773e8c15a825446")
        );
        assert_eq!(
            kseaf(&kausf, sn),
            h::<32>("8dff166c02edd5b177950d50cdd3fe93756cc53951856a95cb5ee9aabd35e220")
        );
    }

    const KAMF: &str = "daae216bc3dc9c6e0db9e56d2b744ea247d67eed51fdf2411847d056ec45a666";
    const KNASINT: &str = "06c661bdcb505f1690bea90685d939f5";
    const KNASENC: &str = "d4c73a6303aa6b0cae734c0518134f1e";
    const KGNB: &str = "d5b4598dcce4a0ce1232001e8ebe0d4d312226c08928239324639f0865d7ea9d";

    /// Likewise from the Python reference, continuing from K_SEAF above.
    #[test]
    fn nas_key_hierarchy_matches_a_reference_implementation() {
        let kseaf = h::<32>("8dff166c02edd5b177950d50cdd3fe93756cc53951856a95cb5ee9aabd35e220");
        let kamf = kamf(&kseaf, "001010000000001", &ABBA_INITIAL);
        assert_eq!(kamf, h::<32>(KAMF));
        assert_eq!(algorithm_key(&kamf, AlgorithmType::NasInt, 2), h::<16>(KNASINT));
        assert_eq!(algorithm_key(&kamf, AlgorithmType::NasEnc, 2), h::<16>(KNASENC));
        assert_eq!(kgnb(&kamf, 0), h::<32>(KGNB));
    }

    #[test]
    fn next_hop() {
        let kamf: [u8; 32] = std::array::from_fn(|i| i as u8);
        let sync: [u8; 32] = std::array::from_fn(|i| 32 + i as u8);
        // HMAC-SHA-256(K_AMF, 0x6f ‖ sync ‖ 0x0020), computed independently.
        assert_eq!(
            nh(&kamf, &sync),
            h::<32>("d4d9e4c756cf51c9a58a854ce7b3921ec45c6d3794187fbfbd8370c7f0051d49")
        );
    }

    #[test]
    fn serving_network_names() {
        assert_eq!(
            serving_network_name("001", "01", None),
            "5G:mnc001.mcc001.3gppnetwork.org"
        );
        assert_eq!(
            serving_network_name("310", "410", None),
            "5G:mnc410.mcc310.3gppnetwork.org"
        );
        assert_eq!(
            serving_network_name("999", "70", Some("000007ed9d5")),
            "5G:mnc070.mcc999.3gppnetwork.org:000007ED9D5"
        );
    }
}
