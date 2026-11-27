//! MILENAGE (TS 35.205, TS 35.206): the 3GPP authentication and key
//! generation functions f1, f1*, f2, f3, f4, f5 and f5*, built on AES-128.

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit};

/// A subscriber's long-term key K with its operator variant OPc.
#[derive(Clone)]
pub struct Milenage {
    cipher: Aes128,
    opc: [u8; 16],
}

impl std::fmt::Debug for Milenage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Milenage { .. }")
    }
}

/// The outputs of f2, f3, f4 and f5 for one RAND.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct F2345 {
    /// f2: the response RES (64 bits).
    pub res: [u8; 8],
    /// f3: the cipher key CK.
    pub ck: [u8; 16],
    /// f4: the integrity key IK.
    pub ik: [u8; 16],
    /// f5: the anonymity key AK.
    pub ak: [u8; 6],
}

// Rotations r1..r5 (in bytes) and constants c1..c5 (TS 35.206 §4.1).
const R: [usize; 5] = [8, 0, 4, 8, 12];
const C: [u8; 5] = [0, 1, 2, 4, 8];

impl Milenage {
    /// From K and the precomputed OPc.
    pub fn new(k: &[u8; 16], opc: &[u8; 16]) -> Self {
        Milenage {
            cipher: Aes128::new(k.into()),
            opc: *opc,
        }
    }

    /// From K and the operator variant OP, computing OPc = E_K(OP) ⊕ OP.
    pub fn from_op(k: &[u8; 16], op: &[u8; 16]) -> Self {
        let cipher = Aes128::new(k.into());
        let opc = xor(&encrypt(&cipher, op), op);
        Milenage { cipher, opc }
    }

    pub fn opc(&self) -> [u8; 16] {
        self.opc
    }

    /// f1 and f1*: the network authentication code MAC-A and the
    /// resynchronisation authentication code MAC-S.
    pub fn f1(&self, rand: &[u8; 16], sqn: &[u8; 6], amf: &[u8; 2]) -> ([u8; 8], [u8; 8]) {
        let temp = self.temp(rand);
        let mut in1 = [0u8; 16];
        in1[0..6].copy_from_slice(sqn);
        in1[6..8].copy_from_slice(amf);
        in1[8..14].copy_from_slice(sqn);
        in1[14..16].copy_from_slice(amf);
        let out1 = self.out(&temp, &xor(&in1, &self.opc), 0);
        (out1[0..8].try_into().unwrap(), out1[8..16].try_into().unwrap())
    }

    /// f2, f3, f4 and f5.
    pub fn f2345(&self, rand: &[u8; 16]) -> F2345 {
        let temp = self.temp(rand);
        let base = xor(&temp, &self.opc);
        let out2 = self.out(&temp, &base, 1);
        let out3 = self.out(&temp, &base, 2);
        let out4 = self.out(&temp, &base, 3);
        F2345 {
            res: out2[8..16].try_into().unwrap(),
            ck: out3,
            ik: out4,
            ak: out2[0..6].try_into().unwrap(),
        }
    }

    /// f5*: the anonymity key used in resynchronisation.
    pub fn f5_star(&self, rand: &[u8; 16]) -> [u8; 6] {
        let temp = self.temp(rand);
        let out5 = self.out(&temp, &xor(&temp, &self.opc), 4);
        out5[0..6].try_into().unwrap()
    }

    /// TEMP = E_K(RAND ⊕ OPc).
    fn temp(&self, rand: &[u8; 16]) -> [u8; 16] {
        encrypt(&self.cipher, &xor(rand, &self.opc))
    }

    /// OUTi = E_K(rot(x, ri) ⊕ ci ⊕ [TEMP for f1]) ⊕ OPc, where `x` is
    /// `IN1 ⊕ OPc` for f1 (i = 0) and `TEMP ⊕ OPc` otherwise.
    fn out(&self, temp: &[u8; 16], x: &[u8; 16], i: usize) -> [u8; 16] {
        let mut block = [0u8; 16];
        for (j, b) in block.iter_mut().enumerate() {
            *b = x[(j + R[i]) % 16];
        }
        block[15] ^= C[i];
        if i == 0 {
            block = xor(&block, temp);
        }
        xor(&encrypt(&self.cipher, &block), &self.opc)
    }
}

fn encrypt(cipher: &Aes128, input: &[u8; 16]) -> [u8; 16] {
    let mut block = (*input).into();
    cipher.encrypt_block(&mut block);
    block.into()
}

fn xor<const N: usize>(a: &[u8; N], b: &[u8; N]) -> [u8; N] {
    std::array::from_fn(|i| a[i] ^ b[i])
}
