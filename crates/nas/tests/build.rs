//! Building messages the way the AMF does, and NAS security edge cases.

use corus_crypto::nas::{CipheringAlgorithm, Direction, IntegrityAlgorithm};
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::security::{NasKeys, Protected, header_type, protect, unprotect};
use corus_nas::types::{GprsTimer3, Guti, MobileIdentity, Ngksi, Nssai, PartialTaiList, PlmnId, SNssai, TaiList};
use corus_nas::{Error, NasMessage, decode};

fn registration_accept() -> GmmMessage {
    let mut accept = GmmMessage::new(GmmBody::RegistrationAccept { result: vec![0x01] });
    let plmn = PlmnId::new("001", "01");
    let guti = MobileIdentity::Guti(Guti {
        plmn: plmn.clone(),
        amf_region_id: 1,
        amf_set_id: 1,
        amf_pointer: 0,
        tmsi: 0xc0ffee,
    });
    // Set out of order: the IEs still go in TS 24.501 order.
    accept
        .ies
        .set(iei::T3512, vec![GprsTimer3::from_seconds(3240).octet()])
        .unwrap();
    accept
        .ies
        .set(iei::ALLOWED_NSSAI, Nssai(vec![SNssai::new(1, None)]).encode())
        .unwrap();
    accept
        .ies
        .set(
            iei::TAI_LIST,
            TaiList(vec![PartialTaiList::Tacs {
                plmn,
                tacs: vec![[0, 0, 1]],
            }])
            .encode()
            .unwrap(),
        )
        .unwrap();
    accept.ies.set(iei::GUTI, guti.encode().unwrap()).unwrap();
    accept
}

#[test]
fn ies_are_placed_in_spec_order() {
    let accept = registration_accept();
    let order: Vec<u8> = accept.ies.iter().map(|ie| ie.iei).collect();
    assert_eq!(order, vec![iei::GUTI, iei::TAI_LIST, iei::ALLOWED_NSSAI, iei::T3512]);
    assert_eq!(accept.ies.name(iei::T3512), Some("T3512 value"));

    let octets = accept.encode().unwrap();
    let NasMessage::Gmm(decoded) = decode(&octets).unwrap() else {
        panic!()
    };
    assert_eq!(decoded, accept);
}

#[test]
fn set_checks_the_table() {
    let mut accept = registration_accept();
    // Not an IE of Registration Accept.
    assert_eq!(accept.ies.set(0x2e, vec![0xf0, 0xf0]), Err(Error::UnknownIe(0x2e)));
    // T3512 is TLV; any length is framed. 5GMM cause in DL NAS transport is TV 2.
    let mut dl = GmmMessage::new(GmmBody::DlNasTransport {
        payload_container_type: 1,
        payload_container: vec![],
    });
    assert!(
        dl.ies.set(iei::CAUSE, vec![1, 2]).is_err(),
        "TV value of the wrong length"
    );
    dl.ies.set(iei::CAUSE, vec![0x1b]).unwrap();
    // Replacing keeps one copy.
    accept.ies.set(iei::T3512, vec![0x21]).unwrap();
    assert_eq!(accept.ies.iter().filter(|ie| ie.iei == iei::T3512).count(), 1);
}

/// NETWORK SLICE-SPECIFIC AUTHENTICATION COMMAND (TS 24.501 §8.2.31): the
/// S-NSSAI as LV, then the EAP message as LV-E.
#[test]
fn nssaa_command() {
    let command = GmmMessage::new(GmmBody::NssaaCommand {
        s_nssai: SNssai::new(1, Some([0, 0, 1])),
        eap_message: vec![1, 1, 0, 5, 1],
    });
    let octets = command.encode().unwrap();
    assert_eq!(octets, [0x7e, 0, 0x50, 4, 1, 0, 0, 1, 0, 5, 1, 1, 0, 5, 1]);
    assert_eq!(GmmMessage::decode(&octets).unwrap(), command);
}

#[test]
fn half_octet_ies() {
    let mut smc = GmmMessage::new(GmmBody::SecurityModeCommand {
        algorithms: corus_nas::types::NasSecurityAlgorithms {
            ciphering: 2,
            integrity: 2,
        },
        ngksi: Ngksi { mapped: false, ksi: 0 },
        replayed_ue_security_capability: corus_nas::types::UeSecurityCapability::decode(&[0xf0, 0xf0]).unwrap(),
    });
    smc.ies.set(iei::IMEISV_REQUEST, vec![0x01]).unwrap();
    let octets = smc.encode().unwrap();
    assert_eq!(&octets[..], &[0x7e, 0x00, 0x5d, 0x22, 0x00, 0x02, 0xf0, 0xf0, 0xe1]);
    let NasMessage::Gmm(decoded) = decode(&octets).unwrap() else {
        panic!()
    };
    assert_eq!(decoded.ies.half(iei::IMEISV_REQUEST), Some(1));
}

fn keys(integrity: IntegrityAlgorithm, ciphering: CipheringAlgorithm) -> NasKeys {
    NasKeys {
        integrity,
        ciphering,
        k_nas_int: [0x11; 16],
        k_nas_enc: [0x22; 16],
    }
}

#[test]
fn protect_and_unprotect() {
    let plain = registration_accept().encode().unwrap();
    let k = keys(IntegrityAlgorithm::Nia2, CipheringAlgorithm::Nea2);
    let p = protect(
        &k,
        header_type::INTEGRITY_PROTECTED_AND_CIPHERED,
        0x0102,
        Direction::Downlink,
        &plain,
    )
    .unwrap();
    assert_eq!(p.sequence_number, 0x02);
    assert_ne!(p.message, plain, "ciphered");
    let octets = p.encode();
    let NasMessage::Protected(back) = decode(&octets).unwrap() else {
        panic!()
    };
    assert_eq!(unprotect(&k, 0x0102, Direction::Downlink, &back).unwrap(), plain);

    // Wrong COUNT, wrong direction or a flipped bit fail the MAC.
    assert_eq!(
        unprotect(&k, 0x0002, Direction::Downlink, &back),
        Err(Error::MacMismatch)
    );
    assert_eq!(unprotect(&k, 0x0102, Direction::Uplink, &back), Err(Error::MacMismatch));
    let mut tampered: Protected = back.clone();
    tampered.message[3] ^= 1;
    assert_eq!(
        unprotect(&k, 0x0102, Direction::Downlink, &tampered),
        Err(Error::MacMismatch)
    );

    // Integrity only: the message travels in the clear.
    let p = protect(&k, header_type::INTEGRITY_PROTECTED, 5, Direction::Uplink, &plain).unwrap();
    assert_eq!(p.message, plain);
}

#[test]
fn null_algorithms_and_unsupported_ones() {
    let plain = registration_accept().encode().unwrap();
    let null = keys(IntegrityAlgorithm::Nia0, CipheringAlgorithm::Nea0);
    let p = protect(
        &null,
        header_type::INTEGRITY_PROTECTED_AND_CIPHERED,
        1,
        Direction::Downlink,
        &plain,
    )
    .unwrap();
    assert_eq!(p.mac, [0; 4]);
    assert_eq!(p.message, plain);
    assert_eq!(unprotect(&null, 1, Direction::Downlink, &p).unwrap(), plain);

    let snow = keys(IntegrityAlgorithm::Nia1, CipheringAlgorithm::Nea2);
    assert_eq!(
        protect(&snow, header_type::INTEGRITY_PROTECTED, 1, Direction::Downlink, &plain),
        Err(Error::UnsupportedAlgorithm)
    );
}

#[test]
fn malformed_input_is_an_error_not_a_panic() {
    for octets in [
        &[][..],
        &[0x7e][..],
        &[0x7e, 0x00, 0x41, 0x79, 0x00, 0x20][..],
        &[0x7e, 0x02, 0x00][..],
        &[0x2e, 0x01, 0x01, 0xc2, 0x11, 0xff, 0xff][..],
        &[0x7e, 0x00, 0x42, 0x01, 0x01, 0x77, 0xff, 0xff][..],
        &[0x55, 0x00][..],
    ] {
        assert!(decode(octets).is_err(), "{octets:02x?}");
    }
}

/// Decoding never panics, whatever the octets. Inputs start like NAS
/// messages (a valid EPD and, often, a known message type) so they reach the
/// message and IE decoders.
#[test]
fn arbitrary_octets_never_panic() {
    let mut seed: u64 = 0x5eed;
    let mut next = || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (seed >> 33) as u8
    };
    for _ in 0..200_000 {
        let len = usize::from(next() % 48);
        let mut octets: Vec<u8> = (0..len).map(|_| next()).collect();
        if let Some(first) = octets.first_mut() {
            *first = if next() % 2 == 0 { 0x7e } else { 0x2e };
        }
        if octets.len() > 2 && octets[0] == 0x7e && next() % 2 == 0 {
            octets[1] = 0;
            octets[2] = 0x41 + next() % 0x28;
        }
        if octets.len() > 3 && octets[0] == 0x2e {
            octets[3] = 0xc1 + next() % 0x16;
        }
        if let Ok(message) = decode(&octets) {
            // Whatever decodes also encodes.
            let _ = message.encode();
        }
    }
}
