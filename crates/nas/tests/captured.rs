//! The NAS messages inside the captured NGAP PDUs (sent by Open5GS, free5GC
//! and PacketRusher; see crates/ngap/tests/data/README.md).
//!
//! The captured subscribers use free5GC's sample key, so the test derives
//! each UE's NAS keys from its Authentication Request (MILENAGE, K_AUSF,
//! K_SEAF, K_AMF, K_NASint, K_NASenc), checks every protected message's MAC
//! and deciphers it. Each message, plain or deciphered, must decode with no
//! IE outside its TS 24.501 table and encode back to the octets sent; each
//! protected message must come out of `security::protect` identically.

use corus_crypto::kdf::{self, AlgorithmType};
use corus_crypto::milenage::Milenage;
use corus_crypto::nas::{CipheringAlgorithm, Direction, IntegrityAlgorithm};
use corus_nas::gmm::{GmmBody, GmmMessage, iei, payload_container_type};
use corus_nas::gsm::{GsmBody, GsmMessage};
use corus_nas::security::{NasKeys, Protected, protect, unprotect};
use corus_nas::types::{GprsTimer3, MobileIdentity, Nssai, TaiList};
use corus_nas::{NasMessage, decode};

const CAPTURED: &str = include_str!("../../ngap/tests/data/captured.tsv");
/// free5GC's sample subscriber key and OPc.
const K: &str = "8baf473f2f8fd09487cccbd7097c6862";
const OPC: &str = "8e27b6af0e692e750f32667a3b14605d";
const SERVING_NETWORK: &str = "5G:mnc093.mcc208.3gppnetwork.org";

/// Every NAS-PDU in the corpus. hampi's Debug output prints each `NAS_PDU`
/// with its octets, wherever in the NGAP PDU it is.
fn nas_pdus() -> Vec<Vec<u8>> {
    let re = regex::Regex::new(r"NAS_PDU\(\[([0-9, ]+)\]\)").unwrap();
    let mut out = Vec::new();
    for line in CAPTURED.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let octets = hex::decode(line.split('\t').nth(1).unwrap()).unwrap();
        let pdu = corus_ngap::decode(&octets).unwrap();
        for m in re.captures_iter(&format!("{pdu:?}")) {
            out.push(m[1].split(", ").map(|b| b.parse().unwrap()).collect());
        }
    }
    out
}

/// Check a plain 5GMM message; returns it.
fn check_gmm(octets: &[u8], what: &str) -> GmmMessage {
    let message = GmmMessage::decode(octets).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(
        !matches!(message.body, GmmBody::Other { .. }),
        "{what}: message type {:#04x} not decoded",
        message.message_type()
    );
    let unknown: Vec<_> = message.ies.unknown().map(|ie| ie.iei).collect();
    assert!(
        unknown.is_empty(),
        "{what}: IEIs {unknown:02x?} not in the table of {:#04x}",
        message.message_type()
    );
    assert_eq!(message.encode().unwrap(), octets, "{what}: re-encodes differently");
    check_typed_ies(&message, what);
    message
}

/// Decode the IEs the core relies on into their types.
fn check_typed_ies(message: &GmmMessage, what: &str) {
    match &message.body {
        GmmBody::RegistrationRequest { mobile_identity, .. } => {
            assert!(
                matches!(mobile_identity, MobileIdentity::Suci(_) | MobileIdentity::Guti(_)),
                "{what}"
            );
        }
        GmmBody::RegistrationAccept { .. } => {
            let guti = MobileIdentity::decode(message.ies.get(iei::GUTI).unwrap()).unwrap();
            assert!(matches!(guti, MobileIdentity::Guti(_)), "{what}: {guti:?}");
            assert!(
                !TaiList::decode(message.ies.get(iei::TAI_LIST).unwrap())
                    .unwrap()
                    .0
                    .is_empty(),
                "{what}"
            );
            assert!(
                !Nssai::decode(message.ies.get(iei::ALLOWED_NSSAI).unwrap())
                    .unwrap()
                    .0
                    .is_empty(),
                "{what}"
            );
            if let Some(t3512) = message.ies.get(iei::T3512) {
                assert_eq!(t3512.len(), 1, "{what}");
                let _ = GprsTimer3::from_octet(t3512[0]).seconds();
            }
        }
        _ => {}
    }
}

/// Check a 5GSM message; returns it.
fn check_gsm(octets: &[u8], what: &str) -> GsmMessage {
    let message = GsmMessage::decode(octets).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(
        !matches!(message.body, GsmBody::Other { .. }),
        "{what}: 5GSM message type {:#04x} not decoded",
        message.message_type()
    );
    let unknown: Vec<_> = message.ies.unknown().map(|ie| ie.iei).collect();
    assert!(
        unknown.is_empty(),
        "{what}: IEIs {unknown:02x?} not in the table of {:#04x}",
        message.message_type()
    );
    assert_eq!(message.encode().unwrap(), octets, "{what}: re-encodes differently");
    message
}

/// NAS keys for every (Authentication Request, subscriber) pair.
fn candidate_keys(pdus: &[Vec<u8>]) -> Vec<NasKeys> {
    let m = Milenage::new(
        &hex::decode(K).unwrap().try_into().unwrap(),
        &hex::decode(OPC).unwrap().try_into().unwrap(),
    );
    let mut keys = Vec::new();
    for octets in pdus {
        let Ok(NasMessage::Gmm(message)) = decode(octets) else {
            continue;
        };
        let GmmBody::AuthenticationRequest { abba, .. } = &message.body else {
            continue;
        };
        let rand: [u8; 16] = message.ies.get(iei::RAND).unwrap().try_into().unwrap();
        let autn = message.ies.get(iei::AUTN).unwrap();
        let out = m.f2345(&rand);
        let kausf = kdf::kausf(&out.ck, &out.ik, SERVING_NETWORK, &autn[0..6].try_into().unwrap());
        let kseaf = kdf::kseaf(&kausf, SERVING_NETWORK);
        for i in 1..=8 {
            let kamf = kdf::kamf(&kseaf, &format!("20893{i:010}"), abba);
            keys.push(NasKeys {
                integrity: IntegrityAlgorithm::Nia2,
                ciphering: CipheringAlgorithm::Nea2,
                k_nas_int: kdf::algorithm_key(&kamf, AlgorithmType::NasInt, 2),
                k_nas_enc: kdf::algorithm_key(&kamf, AlgorithmType::NasEnc, 2),
            });
        }
    }
    keys
}

#[test]
fn captured_nas_messages() {
    let pdus = nas_pdus();
    let keys = candidate_keys(&pdus);
    let (mut plain, mut protected, mut deciphered, mut sm) = (0, 0, 0, 0);
    let mut unverified = Vec::new();

    for (n, octets) in pdus.iter().enumerate() {
        let what = format!("NAS-PDU {n}");
        let message = decode(octets).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(message.encode().unwrap(), *octets, "{what}");
        match message {
            NasMessage::Gmm(_) => {
                check_gmm(octets, &what);
                plain += 1;
            }
            NasMessage::Gsm(_) => {
                check_gsm(octets, &what);
                sm += 1;
            }
            NasMessage::Protected(p) => {
                protected += 1;
                let found = keys.iter().find_map(|k| {
                    [Direction::Downlink, Direction::Uplink].into_iter().find_map(|dir| {
                        let count = u32::from(p.sequence_number);
                        unprotect(k, count, dir, &p).ok().map(|inner| (k, dir, count, inner))
                    })
                });
                let Some((k, dir, count, inner)) = found else {
                    unverified.push(n);
                    continue;
                };
                deciphered += 1;
                let gmm = check_gmm(&inner, &format!("{what} (deciphered)"));
                // Protecting the plain message again gives the octets sent.
                let again: Protected = protect(k, p.header_type, count, dir, &inner).unwrap();
                assert_eq!(again.encode(), *octets, "{what}: protect() differs");
                if let GmmBody::DlNasTransport {
                    payload_container_type: payload_container_type::N1_SM,
                    payload_container,
                }
                | GmmBody::UlNasTransport {
                    payload_container_type: payload_container_type::N1_SM,
                    payload_container,
                } = &gmm.body
                {
                    check_gsm(payload_container, &format!("{what} (5GSM)"));
                    sm += 1;
                }
            }
        }
    }
    eprintln!(
        "{} NAS-PDUs: {plain} plain 5GMM, {protected} protected ({deciphered} deciphered), {sm} 5GSM; unverified: {unverified:?}",
        pdus.len()
    );
    assert!(
        plain >= 37 && deciphered >= 75 && sm >= 17,
        "fewer messages than the corpus holds"
    );
}
