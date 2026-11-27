//! MILENAGE against all 20 test sets of TS 35.208 §4.3.

use std::collections::HashMap;

use corus_crypto::milenage::Milenage;

const DATA: &str = include_str!("data/ts35208-test-sets.txt");

fn test_sets() -> Vec<HashMap<String, Vec<u8>>> {
    let mut sets = Vec::new();
    for line in DATA.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
        if line.starts_with("set ") {
            sets.push(HashMap::new());
            continue;
        }
        let (name, value) = line.split_once(' ').unwrap();
        sets.last_mut()
            .unwrap()
            .insert(name.to_string(), hex::decode(value).unwrap());
    }
    sets
}

fn get<const N: usize>(set: &HashMap<String, Vec<u8>>, name: &str) -> [u8; N] {
    set[name].clone().try_into().unwrap()
}

#[test]
fn ts_35_208_test_sets() {
    let sets = test_sets();
    assert_eq!(sets.len(), 20);
    for (n, set) in sets.iter().enumerate() {
        let n = n + 1;
        let k = get(set, "K");
        let rand = get(set, "RAND");

        let m = Milenage::from_op(&k, &get(set, "OP"));
        assert_eq!(m.opc(), get::<16>(set, "OPC"), "OPc, set {n}");
        // Constructing from OPc gives the same results.
        let m2 = Milenage::new(&k, &get(set, "OPC"));

        for m in [&m, &m2] {
            let (mac_a, mac_s) = m.f1(&rand, &get(set, "SQN"), &get(set, "AMF"));
            assert_eq!(mac_a, get::<8>(set, "f1"), "f1, set {n}");
            assert_eq!(mac_s, get::<8>(set, "f1*"), "f1*, set {n}");

            let out = m.f2345(&rand);
            assert_eq!(out.res, get::<8>(set, "f2"), "f2, set {n}");
            assert_eq!(out.ck, get::<16>(set, "f3"), "f3, set {n}");
            assert_eq!(out.ik, get::<16>(set, "f4"), "f4, set {n}");
            assert_eq!(out.ak, get::<6>(set, "f5"), "f5, set {n}");
            assert_eq!(m.f5_star(&rand), get::<6>(set, "f5*"), "f5*, set {n}");
        }
    }
}
