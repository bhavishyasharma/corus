//! AKMA key derivations (TS 33.535 Annex A): K_AKMA and the A-TID from
//! K_AUSF, K_AF from K_AKMA, and the A-KID.

use base64::Engine;

use crate::kdf::kdf;

/// K_AKMA from K_AUSF (TS 33.535 Annex A.2): FC 0x80, "AKMA", the SUPI.
/// `supi` is the IMSI digits or the NAI, as for K_AMF (TS 33.501 Annex
/// A.7.0).
pub fn kakma(kausf: &[u8; 32], supi: &str) -> [u8; 32] {
    kdf(kausf, 0x80, &[b"AKMA", supi.as_bytes()])
}

/// The A-TID from K_AUSF (TS 33.535 Annex A.3): FC 0x81, "A-TID", the
/// SUPI.
pub fn a_tid(kausf: &[u8; 32], supi: &str) -> [u8; 32] {
    kdf(kausf, 0x81, &[b"A-TID", supi.as_bytes()])
}

/// The Ua security protocol identifier of HTTP digest authentication
/// (TS 33.220 Annex H.3): what an AF that authenticates the UE by HTTP
/// digest over TLS (TS 33.535 Annex B.1.2), such as Ut, puts in its AF_ID.
pub const UA_HTTP_DIGEST: [u8; 5] = [0x01, 0x00, 0x00, 0x00, 0x02];

/// AF_ID: the AF's FQDN ‖ its Ua* security protocol identifier
/// (TS 33.535 Annex A.4).
pub fn af_id(fqdn: &str, protocol: &[u8]) -> Vec<u8> {
    let mut id = fqdn.as_bytes().to_vec();
    id.extend_from_slice(protocol);
    id
}

/// K_AF from K_AKMA (TS 33.535 Annex A.4): FC 0x82, AF_ID.
pub fn kaf(kakma: &[u8; 32], af_id: &[u8]) -> [u8; 32] {
    kdf(kakma, 0x82, &[af_id])
}

/// The A-KID (TS 33.535 §6.1): an NAI whose username holds the routing
/// indicator and the A-TID, and whose realm names the home network.
/// TS 33.535 fixes no more than that; corus writes
/// `<RID>.<base64 A-TID>@akma.mnc<MNC>.mcc<MCC>.3gppnetwork.org`, with the
/// A-TID in base64 (RFC 4648 §4), as a B-TID carries its RAND
/// (TS 33.220 §4.5.2), and a three-digit MNC; of an SNPN, with `nid<NID>.`
/// before the MNC, as in its other domain names (TS 23.003 §28.2).
pub fn a_kid(rid: &str, a_tid: &[u8; 32], mcc: &str, mnc: &str, nid: Option<&str>) -> String {
    let nid = nid
        .map(|nid| format!("nid{}.", nid.to_ascii_lowercase()))
        .unwrap_or_default();
    let tid = base64::engine::general_purpose::STANDARD.encode(a_tid);
    format!("{rid}.{tid}@akma.{nid}mnc{mnc:0>3}.mcc{mcc}.3gppnetwork.org")
}

/// The routing indicator in an A-KID: what decides the AAnF that holds
/// its key (TS 33.535 §6.7).
pub fn a_kid_rid(a_kid: &str) -> Option<&str> {
    let (username, _) = a_kid.split_once('@')?;
    let (rid, _) = username.split_once('.')?;
    (!rid.is_empty() && rid.len() <= 4 && rid.bytes().all(|b| b.is_ascii_digit())).then_some(rid)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KAUSF: [u8; 32] = [7; 32];

    #[test]
    fn keys_differ_by_purpose_and_subscriber() {
        let supi = "001010000000001";
        let kakma = kakma(&KAUSF, supi);
        assert_ne!(kakma, a_tid(&KAUSF, supi));
        assert_ne!(kakma, super::kakma(&KAUSF, "001010000000002"));
        let xcap = af_id("xcap.ims.example.org", &UA_HTTP_DIGEST);
        assert_eq!(xcap.len(), "xcap.ims.example.org".len() + 5);
        assert_ne!(
            kaf(&kakma, &xcap),
            kaf(&kakma, &af_id("other.example.org", &UA_HTTP_DIGEST))
        );
    }

    #[test]
    fn the_input_strings() {
        // S = FC ‖ P0 ‖ L0 ‖ P1 ‖ L1 (TS 33.220 Annex B.2).
        let supi = "001010000000001";
        let mut s = vec![0x80];
        s.extend_from_slice(b"AKMA");
        s.extend_from_slice(&[0, 4]);
        s.extend_from_slice(supi.as_bytes());
        s.extend_from_slice(&[0, supi.len() as u8]);
        use hmac::{Hmac, Mac};
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&KAUSF).unwrap();
        mac.update(&s);
        let expected: [u8; 32] = mac.finalize().into_bytes().into();
        assert_eq!(kakma(&KAUSF, supi), expected);
    }

    #[test]
    fn a_kids() {
        let akid = a_kid("0", &[0; 32], "001", "01", None);
        assert_eq!(
            akid,
            "0.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@akma.mnc001.mcc001.3gppnetwork.org"
        );
        assert_eq!(a_kid_rid(&akid), Some("0"));
        assert_eq!(a_kid_rid("12345.x@realm"), None);
        assert_eq!(a_kid_rid("nope@realm"), None);
    }
}
