//! TUAK (TS 35.231): the second example set of the 3GPP authentication and
//! key generation functions f1, f1*, f2, f3, f4, f5 and f5*, built on the
//! Keccak-f\[1600\] permutation.
//!
//! The algorithm has lengths to choose. Here the outputs are those that
//! other 3GPP specifications can use (§7.2): MAC-A and MAC-S of 64 bits,
//! CK and IK of 128 bits, RES of 32 to 128 bits. K is 128 or 256 bits.

use keccak::Keccak;

use crate::aka::{AkaFunctions, Outputs};

/// What an operator chooses for its USIMs besides TOP (TS 35.231 §7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parameters {
    /// The length of RES: 32, 64 or 128 bits.
    pub res_bits: u16,
    /// How often the Keccak permutation is applied.
    pub iterations: u8,
}

impl Default for Parameters {
    /// RES as long as MILENAGE's, and one permutation.
    fn default() -> Self {
        Parameters {
            res_bits: 64,
            iterations: 1,
        }
    }
}

impl Parameters {
    /// Whether the parameters are ones TUAK has.
    pub fn valid(&self) -> bool {
        matches!(self.res_bits, 32 | 64 | 128) && self.iterations > 0
    }
}

/// The long-term key K has neither 128 nor 256 bits, or the parameters are
/// not TUAK's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("K is not of 128 or 256 bits, or the TUAK parameters are invalid")]
pub struct Invalid;

/// A subscriber's long-term key K with its operator variant TOPc.
#[derive(Clone)]
pub struct Tuak {
    k: Vec<u8>,
    topc: [u8; 32],
    parameters: Parameters,
}

impl std::fmt::Debug for Tuak {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Tuak { .. }")
    }
}

/// ALGONAME (§5.3).
const NAME: &[u8; 7] = b"TUAK1.0";

// INSTANCE (§6): its first bit, the most significant one, is INSTANCE[0].
const F1: u8 = 0x00;
const F1_STAR: u8 = 0x80;
const F2345: u8 = 0x40;
const F5_STAR: u8 = 0xc0;
#[cfg(test)]
const CK_256: u8 = 0x04;
#[cfg(test)]
const IK_256: u8 = 0x02;
const K_256: u8 = 0x01;

/// INSTANCE[2] to INSTANCE[4]: the length of a MAC or of RES.
fn length(bits: u16) -> u8 {
    match bits {
        64 => 0x08,
        128 => 0x10,
        256 => 0x20,
        _ => 0,
    }
}

/// The octets of the permutation's input and output, where every value is
/// last octet first (§6).
struct State([u8; 200]);

impl State {
    fn put(&mut self, at: usize, value: &[u8]) {
        for (to, from) in self.0[at..].iter_mut().zip(value.iter().rev()) {
            *to = *from;
        }
    }

    fn take(&self, at: usize, len: usize) -> Vec<u8> {
        self.0[at..at + len].iter().rev().copied().collect()
    }

    fn array<const N: usize>(&self, at: usize) -> [u8; N] {
        std::array::from_fn(|i| self.0[at + N - 1 - i])
    }

    fn permute(&mut self, iterations: u8) {
        let mut lanes: [u64; 25] =
            std::array::from_fn(|i| u64::from_le_bytes(std::array::from_fn(|j| self.0[8 * i + j])));
        Keccak::new().with_f1600(|f1600| {
            for _ in 0..iterations {
                f1600(&mut lanes);
            }
        });
        for (octets, lane) in self.0.as_chunks_mut::<8>().0.iter_mut().zip(lanes) {
            *octets = lane.to_le_bytes();
        }
    }
}

/// The permutation's output for `variant` (TOP or TOPc), INSTANCE without
/// the length of K, and the inputs.
fn run(variant: &[u8; 32], instance: u8, inputs: &[(usize, &[u8])], k: &[u8], iterations: u8) -> State {
    let mut state = State([0; 200]);
    state.put(0, variant);
    state.0[32] = instance | if k.len() == 32 { K_256 } else { 0 };
    state.put(33, NAME);
    for (at, value) in inputs {
        state.put(*at, value);
    }
    state.put(64, k);
    // The padding: bits 768 to 772, and 1087.
    state.0[96] = 0x1f;
    state.0[135] = 0x80;
    state.permute(iterations);
    state
}

// Where RAND, AMF and SQN go, in octets.
const RAND: usize = 40;
const AMF: usize = 56;
const SQN: usize = 58;

impl Tuak {
    /// From K and the precomputed TOPc.
    pub fn new(k: &[u8], topc: &[u8; 32], parameters: Parameters) -> Result<Self, Invalid> {
        if !matches!(k.len(), 16 | 32) || !parameters.valid() {
            return Err(Invalid);
        }
        Ok(Tuak {
            k: k.to_vec(),
            topc: *topc,
            parameters,
        })
    }

    /// From K and the operator variant TOP, computing TOPc (§6.1).
    pub fn from_top(k: &[u8], top: &[u8; 32], parameters: Parameters) -> Result<Self, Invalid> {
        let mut tuak = Self::new(k, top, parameters)?;
        tuak.topc = run(top, 0, &[], k, parameters.iterations).array(0);
        Ok(tuak)
    }

    pub fn topc(&self) -> [u8; 32] {
        self.topc
    }

    fn run(&self, instance: u8, inputs: &[(usize, &[u8])]) -> State {
        run(&self.topc, instance, inputs, &self.k, self.parameters.iterations)
    }

    /// f1 (§6.2) or f1* (§6.3).
    fn mac(&self, function: u8, bits: u16, rand: &[u8; 16], sqn: &[u8; 6], amf: &[u8; 2]) -> State {
        self.run(function | length(bits), &[(RAND, rand), (AMF, amf), (SQN, sqn)])
    }
}

impl AkaFunctions for Tuak {
    fn f1(&self, rand: &[u8; 16], sqn: &[u8; 6], amf: &[u8; 2]) -> [u8; 8] {
        self.mac(F1, 64, rand, sqn, amf).array(0)
    }

    fn f1_star(&self, rand: &[u8; 16], sqn: &[u8; 6], amf: &[u8; 2]) -> [u8; 8] {
        self.mac(F1_STAR, 64, rand, sqn, amf).array(0)
    }

    fn f2345(&self, rand: &[u8; 16]) -> Outputs {
        let bits = self.parameters.res_bits;
        let out = self.run(F2345 | length(bits), &[(RAND, rand)]);
        Outputs {
            res: out.take(0, usize::from(bits / 8)),
            ck: out.array(32),
            ik: out.array(64),
            ak: out.array(96),
        }
    }

    fn f5_star(&self, rand: &[u8; 16]) -> [u8; 6] {
        self.run(F5_STAR, &[(RAND, rand)]).array(96)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    const DATA: &str = include_str!("../tests/data/ts35233-test-sets.txt");

    fn test_sets() -> Vec<HashMap<&'static str, Vec<u8>>> {
        let mut sets = Vec::new();
        for line in DATA.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let (name, value) = line.split_once(' ').unwrap();
            if name == "set" {
                sets.push(HashMap::new());
            } else {
                sets.last_mut().unwrap().insert(name, hex::decode(value).unwrap());
            }
        }
        sets
    }

    fn get<const N: usize>(set: &HashMap<&str, Vec<u8>>, name: &str) -> [u8; N] {
        set[name].clone().try_into().unwrap()
    }

    /// All test sets, also with the lengths that only the tests use.
    #[test]
    fn ts_35_233_test_sets() {
        let sets = test_sets();
        assert_eq!(sets.len(), 6);
        for (n, set) in sets.iter().enumerate() {
            let n = n + 1;
            let parameters = Parameters {
                iterations: set["iterations"][0],
                ..Parameters::default()
            };
            let tuak = Tuak::from_top(&set["K"], &get(set, "TOP"), parameters).unwrap();
            assert_eq!(tuak.topc(), get::<32>(set, "TOPc"), "TOPc, set {n}");
            let (rand, sqn, amf) = (get(set, "RAND"), get(set, "SQN"), get(set, "AMF"));
            for (name, function) in [("f1", F1), ("f1*", F1_STAR)] {
                let mac = &set[name];
                let out = tuak.mac(function, mac.len() as u16 * 8, &rand, &sqn, &amf);
                assert_eq!(out.take(0, mac.len()), *mac, "{name}, set {n}");
            }
            let (res, ck, ik) = (&set["f2"], &set["f3"], &set["f4"]);
            let lengths = length(res.len() as u16 * 8)
                | if ck.len() == 32 { CK_256 } else { 0 }
                | if ik.len() == 32 { IK_256 } else { 0 };
            let out = tuak.run(F2345 | lengths, &[(RAND, &rand)]);
            assert_eq!(out.take(0, res.len()), *res, "f2, set {n}");
            assert_eq!(out.take(32, ck.len()), *ck, "f3, set {n}");
            assert_eq!(out.take(64, ik.len()), *ik, "f4, set {n}");
            assert_eq!(out.array(96), get::<6>(set, "f5"), "f5, set {n}");
            assert_eq!(tuak.f5_star(&rand), get::<6>(set, "f5*"), "f5*, set {n}");
        }
    }

    /// The functions as the home network uses them, where a test set has
    /// the lengths of 3GPP: f1 and f1* of sets 1 and 5, f2 to f5 of sets 1,
    /// 2 and 4.
    #[test]
    fn functions_with_3gpp_lengths() {
        for (n, set) in test_sets().iter().enumerate() {
            let parameters = Parameters {
                res_bits: set["f2"].len() as u16 * 8,
                iterations: set["iterations"][0],
            };
            let (rand, sqn, amf) = (get(set, "RAND"), get(set, "SQN"), get(set, "AMF"));
            if set["f1"].len() == 8 {
                let tuak = Tuak::new(&set["K"], &get(set, "TOPc"), Parameters::default()).unwrap();
                assert_eq!(tuak.f1(&rand, &sqn, &amf), get::<8>(set, "f1"));
                assert_eq!(tuak.f1_star(&rand, &sqn, &amf), get::<8>(set, "f1*"));
            }
            let usable = parameters.valid() && set["f3"].len() == 16 && set["f4"].len() == 16;
            assert_eq!(usable, [0, 1, 3].contains(&n));
            if usable {
                let tuak = Tuak::new(&set["K"], &get(set, "TOPc"), parameters).unwrap();
                let out = tuak.f2345(&rand);
                assert_eq!(out.res, set["f2"]);
                assert_eq!(out.ck, get::<16>(set, "f3"));
                assert_eq!(out.ik, get::<16>(set, "f4"));
                assert_eq!(out.ak, get::<6>(set, "f5"));
            }
        }
    }

    #[test]
    fn refuses_other_lengths() {
        let with = |k: &[u8], res_bits, iterations| Tuak::new(k, &[0; 32], Parameters { res_bits, iterations });
        assert!(with(&[0; 32], 128, 2).is_ok());
        assert!(with(&[0; 24], 64, 1).is_err());
        assert!(with(&[0; 16], 256, 1).is_err());
        assert!(with(&[0; 16], 64, 0).is_err());
    }
}
