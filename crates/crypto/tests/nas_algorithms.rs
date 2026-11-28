//! 128-NEA2 and 128-NIA2 against the test data of TS 33.401 Annex C.1 and
//! C.2 (128-EEA2 and 128-EIA2, which they are).

use corus_crypto::nas::{Direction, nea2, nia2};

const DATA: &str = include_str!("data/ts33401-eea2-eia2.txt");

struct Set {
    alg: String,
    set: u32,
    key: [u8; 16],
    count: u32,
    bearer: u8,
    direction: Direction,
    bits: usize,
    input: Vec<u8>,
    output: Vec<u8>,
}

fn sets() -> Vec<Set> {
    DATA.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            Set {
                alg: f[0].into(),
                set: f[1].parse().unwrap(),
                key: hex::decode(f[2]).unwrap().try_into().unwrap(),
                count: u32::from_str_radix(f[3], 16).unwrap(),
                bearer: u8::from_str_radix(f[4], 16).unwrap(),
                direction: if f[5] == "1" {
                    Direction::Downlink
                } else {
                    Direction::Uplink
                },
                bits: f[6].parse().unwrap(),
                input: hex::decode(f[7]).unwrap(),
                output: hex::decode(f[8]).unwrap(),
            }
        })
        .collect()
}

/// The first `bits` bits of `octets`, with the rest of the last octet zeroed.
fn truncated(octets: &[u8], bits: usize) -> Vec<u8> {
    let mut out = octets[..bits.div_ceil(8)].to_vec();
    if !bits.is_multiple_of(8) {
        *out.last_mut().unwrap() &= 0xff << (8 - bits % 8);
    }
    out
}

/// All six EEA2 sets. CTR is a stream cipher, so the octet-wise result agrees
/// with the bit-oriented one over the message's bits.
#[test]
fn nea2_test_sets() {
    let sets: Vec<_> = sets().into_iter().filter(|s| s.alg == "eea2").collect();
    assert_eq!(sets.len(), 6);
    for s in sets {
        let mut data = s.input.clone();
        nea2(&s.key, s.count, s.bearer, s.direction, &mut data);
        assert_eq!(
            truncated(&data, s.bits),
            truncated(&s.output, s.bits),
            "EEA2 set {}",
            s.set
        );
        // Applying it again decrypts.
        nea2(&s.key, s.count, s.bearer, s.direction, &mut data);
        assert_eq!(
            truncated(&data, s.bits),
            truncated(&s.input, s.bits),
            "EEA2 set {}",
            s.set
        );
    }
}

/// The octet-aligned EIA2 sets (2, 5 and 8), which TS 33.401 Annex C.2 names
/// for implementations of octet-aligned messages.
#[test]
fn nia2_test_sets() {
    let sets: Vec<_> = sets()
        .into_iter()
        .filter(|s| s.alg == "eia2" && s.bits.is_multiple_of(8))
        .collect();
    assert_eq!(sets.iter().map(|s| s.set).collect::<Vec<_>>(), vec![2, 5, 8]);
    for s in sets {
        let mac = nia2(&s.key, s.count, s.bearer, s.direction, &s.input[..s.bits / 8]);
        assert_eq!(mac.to_vec(), s.output, "EIA2 set {}", s.set);
    }
}
