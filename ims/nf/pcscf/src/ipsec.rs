//! IPsec ESP between the UE and the P-CSCF (TS 33.203 §7): the
//! algorithms the security agreement may pick (Annex H), their keys
//! (Annex I), the security associations of one agreement, and the kernel
//! that holds them.
//!
//! An agreement has two pairs of SAs (§7.1), in transport mode, for UDP
//! and TCP alike:
//!
//! | from | to | SPI (the receiver's) |
//! |------|----|-----|
//! | UE `port_uc` | P-CSCF `port_ps` | `spi_ps` |
//! | UE `port_us` | P-CSCF `port_pc` | `spi_pc` |
//! | P-CSCF `port_pc` | UE `port_us` | `spi_us` |
//! | P-CSCF `port_ps` | UE `port_uc` | `spi_uc` |
//!
//! Over UDP only the first and the third carry traffic; TCP uses all four.
//!
//! The kernel is Linux's XFRM, driven with `ip xfrm` (iproute2), which
//! needs `CAP_NET_ADMIN`; [`NoKernel`] holds nothing, for systems without
//! it and for tests.

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::process::Command;
use std::sync::Mutex;

use corus_crypto::kdf::kdf;

/// The integrity algorithm (Annex H `alg`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Integrity {
    HmacSha256_128,
    HmacSha1_96,
    /// Only with AES-GCM, which integrity-protects itself.
    Null,
}

/// The encryption algorithm (Annex H `ealg`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encryption {
    /// AES-GCM, a salt for each SA ("unique salt").
    AesGcmUs,
    AesGcm,
    AesCbc,
    Null,
}

impl Integrity {
    pub fn name(self) -> &'static str {
        match self {
            Integrity::HmacSha256_128 => "hmac-sha2-256-128",
            Integrity::HmacSha1_96 => "hmac-sha-1-96",
            Integrity::Null => "null",
        }
    }
}

impl Encryption {
    pub fn name(self) -> &'static str {
        match self {
            Encryption::AesGcmUs => "aes-gcm-us",
            Encryption::AesGcm => "aes-gcm",
            Encryption::AesCbc => "aes-cbc",
            Encryption::Null => "null",
        }
    }
}

/// An integrity and encryption algorithm combination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Algorithms {
    pub integrity: Integrity,
    pub encryption: Encryption,
}

impl Algorithms {
    const fn new(integrity: Integrity, encryption: Encryption) -> Algorithms {
        Algorithms { integrity, encryption }
    }

    /// Whether `alg` and `ealg` (as the UE offers them) name this one.
    pub fn is(&self, alg: &str, ealg: &str) -> bool {
        self.integrity.name().eq_ignore_ascii_case(alg) && self.encryption.name().eq_ignore_ascii_case(ealg)
    }
}

/// The combinations this P-CSCF supports, by priority (§7.2: it picks the
/// first the UE supports too). Those the spec does not recommend come
/// last.
pub const PREFERENCE: [Algorithms; 6] = [
    Algorithms::new(Integrity::Null, Encryption::AesGcmUs),
    Algorithms::new(Integrity::HmacSha256_128, Encryption::Null),
    Algorithms::new(Integrity::Null, Encryption::AesGcm),
    Algorithms::new(Integrity::HmacSha256_128, Encryption::AesCbc),
    Algorithms::new(Integrity::HmacSha1_96, Encryption::AesCbc),
    Algorithms::new(Integrity::HmacSha1_96, Encryption::Null),
];

/// The combinations offered: all, or with `confidentiality` off those
/// without encryption only (§7.2: a P-CSCF that never applies
/// confidentiality offers no encryption algorithm).
pub fn supported(confidentiality: bool) -> Vec<Algorithms> {
    PREFERENCE
        .into_iter()
        .filter(|a| confidentiality || a.encryption == Encryption::Null)
        .collect()
}

/// Which way an SA carries traffic, and which end sends from its server
/// port: the bits of the AES-GCM "unique salt" (Annex I).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flow {
    /// From the P-CSCF to the UE.
    pub downlink: bool,
    /// From the sender's protected server port.
    pub from_server: bool,
}

/// What the kernel applies to one SA's packets.
#[derive(Clone, PartialEq, Eq)]
pub enum Transform {
    /// An integrity algorithm, its key and ICV length in bits, and an
    /// encryption algorithm (`ecb(cipher_null)` for none) and its key.
    AuthEnc {
        auth: &'static str,
        auth_key: Vec<u8>,
        icv_bits: u32,
        enc: &'static str,
        enc_key: Vec<u8>,
    },
    /// An AEAD algorithm, its key with the salt, and ICV length in bits.
    Aead {
        name: &'static str,
        key: Vec<u8>,
        icv_bits: u32,
    },
}

impl fmt::Debug for Transform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Transform::AuthEnc { auth, enc, .. } => write!(f, "{auth} + {enc}"),
            Transform::Aead { name, .. } => write!(f, "{name}"),
        }
    }
}

/// The ESP transform of an SA from CK and IK (Annex I).
pub fn transform(algorithms: Algorithms, ck: &[u8; 16], ik: &[u8; 16], flow: Flow) -> Transform {
    let ck_ik = [&ck[..], &ik[..]].concat();
    match algorithms.encryption {
        Encryption::AesGcm | Encryption::AesGcmUs => {
            let out = kdf(&ck_ik, 0x59, &[b"AES_GCM_SALT"]);
            let mut salt = u32::from_be_bytes([out[28], out[29], out[30], out[31]]);
            if algorithms.encryption == Encryption::AesGcmUs {
                salt ^= u32::from(flow.downlink) | (u32::from(flow.from_server) << 1);
            }
            Transform::Aead {
                name: "rfc4106(gcm(aes))",
                key: [&ck[..], &salt.to_be_bytes()[..]].concat(),
                icv_bits: 128,
            }
        }
        Encryption::AesCbc | Encryption::Null => {
            let (auth, auth_key, icv_bits) = match algorithms.integrity {
                Integrity::HmacSha256_128 => ("hmac(sha256)", kdf(&ck_ik, 0x5A, &[b"HMAC-SHA2-256-128"]).to_vec(), 128),
                // IK with 32 zero bits appended.
                Integrity::HmacSha1_96 | Integrity::Null => ("hmac(sha1)", [&ik[..], &[0; 4]].concat(), 96),
            };
            let (enc, enc_key) = match algorithms.encryption {
                Encryption::AesCbc => ("cbc(aes)", ck.to_vec()),
                _ => ("ecb(cipher_null)", Vec::new()),
            };
            Transform::AuthEnc {
                auth,
                auth_key,
                icv_bits,
                enc,
                enc_key,
            }
        }
    }
}

/// One unidirectional SA, with the policy that sends (or admits) its
/// traffic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sa {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub spi: u32,
    pub transform: Transform,
}

/// Which way a policy applies, seen from the host holding it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    In,
    Out,
}

impl Dir {
    fn as_str(self) -> &'static str {
        match self {
            Dir::In => "in",
            Dir::Out => "out",
        }
    }
}

/// The kernel's security association and policy databases.
pub trait Kernel: Send + Sync + fmt::Debug {
    fn add_state(&self, sa: &Sa) -> io::Result<()>;
    fn delete_state(&self, sa: &Sa) -> io::Result<()>;
    /// The policies (UDP and TCP) that put `sa`'s traffic through it:
    /// sent (`Out`) or required to have come through it (`In`).
    fn add_policy(&self, sa: &Sa, dir: Dir) -> io::Result<()>;
    fn delete_policy(&self, sa: &Sa, dir: Dir) -> io::Result<()>;
}

/// Linux XFRM through `ip xfrm`.
#[derive(Debug, Default)]
pub struct IpXfrm;

fn prefix(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(_) => format!("{ip}/32"),
        IpAddr::V6(_) => format!("{ip}/128"),
    }
}

impl IpXfrm {
    fn ip(args: &[String]) -> io::Result<()> {
        let out = Command::new("ip").args(args).output()?;
        if out.status.success() {
            Ok(())
        } else {
            let verb = args.get(2).map(String::as_str).unwrap_or_default();
            Err(io::Error::other(format!(
                "ip xfrm {} {verb}: {}",
                args.get(1).map(String::as_str).unwrap_or_default(),
                String::from_utf8_lossy(&out.stderr).trim()
            )))
        }
    }

    fn state_id(sa: &Sa) -> Vec<String> {
        vec![
            "src".into(),
            sa.src.ip().to_string(),
            "dst".into(),
            sa.dst.ip().to_string(),
            "proto".into(),
            "esp".into(),
            "spi".into(),
            format!("{:#010x}", sa.spi),
        ]
    }

    fn selector(sa: &Sa, proto: &str, dir: Dir) -> Vec<String> {
        vec![
            "src".into(),
            prefix(sa.src.ip()),
            "dst".into(),
            prefix(sa.dst.ip()),
            "proto".into(),
            proto.into(),
            "sport".into(),
            sa.src.port().to_string(),
            "dport".into(),
            sa.dst.port().to_string(),
            "dir".into(),
            dir.as_str().into(),
        ]
    }
}

fn args(parts: &[&str], rest: Vec<String>) -> Vec<String> {
    parts.iter().map(|s| (*s).to_owned()).chain(rest).collect()
}

impl Kernel for IpXfrm {
    fn add_state(&self, sa: &Sa) -> io::Result<()> {
        let mut a = args(&["xfrm", "state", "add"], Self::state_id(sa));
        a.extend(["mode".into(), "transport".into()]);
        match &sa.transform {
            Transform::AuthEnc {
                auth,
                auth_key,
                icv_bits,
                enc,
                enc_key,
            } => {
                a.extend([
                    "auth-trunc".into(),
                    (*auth).into(),
                    format!("0x{}", hex::encode(auth_key)),
                    icv_bits.to_string(),
                    "enc".into(),
                    (*enc).into(),
                ]);
                a.push(if enc_key.is_empty() {
                    String::new()
                } else {
                    format!("0x{}", hex::encode(enc_key))
                });
            }
            Transform::Aead { name, key, icv_bits } => a.extend([
                "aead".into(),
                (*name).into(),
                format!("0x{}", hex::encode(key)),
                icv_bits.to_string(),
            ]),
        }
        Self::ip(&a)
    }

    fn delete_state(&self, sa: &Sa) -> io::Result<()> {
        Self::ip(&args(&["xfrm", "state", "delete"], Self::state_id(sa)))
    }

    fn add_policy(&self, sa: &Sa, dir: Dir) -> io::Result<()> {
        for proto in ["udp", "tcp"] {
            let mut a = args(&["xfrm", "policy", "add"], Self::selector(sa, proto, dir));
            a.extend(["tmpl".into()]);
            a.extend(Self::state_id(sa));
            a.extend(["mode".into(), "transport".into()]);
            Self::ip(&a)?;
        }
        Ok(())
    }

    fn delete_policy(&self, sa: &Sa, dir: Dir) -> io::Result<()> {
        let mut result = Ok(());
        for proto in ["udp", "tcp"] {
            if let Err(e) = Self::ip(&args(&["xfrm", "policy", "delete"], Self::selector(sa, proto, dir))) {
                result = Err(e);
            }
        }
        result
    }
}

/// Holds nothing: the agreement runs, the packets go unprotected. For
/// systems without XFRM and for tests; it records what it was asked.
#[derive(Debug, Default)]
pub struct NoKernel {
    log: Mutex<Vec<String>>,
}

impl NoKernel {
    /// What it was asked, in order: `add-state <spi>`, `add-policy in
    /// <spi>`, …
    pub fn log(&self) -> Vec<String> {
        self.log.lock().expect("log").clone()
    }

    fn note(&self, entry: String) {
        tracing::debug!(entry, "IPsec not applied");
        self.log.lock().expect("log").push(entry);
    }
}

impl Kernel for NoKernel {
    fn add_state(&self, sa: &Sa) -> io::Result<()> {
        self.note(format!("add-state {}", sa.spi));
        Ok(())
    }

    fn delete_state(&self, sa: &Sa) -> io::Result<()> {
        self.note(format!("delete-state {}", sa.spi));
        Ok(())
    }

    fn add_policy(&self, sa: &Sa, dir: Dir) -> io::Result<()> {
        self.note(format!("add-policy {} {}", dir.as_str(), sa.spi));
        Ok(())
    }

    fn delete_policy(&self, sa: &Sa, dir: Dir) -> io::Result<()> {
        self.note(format!("delete-policy {} {}", dir.as_str(), sa.spi));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CK: [u8; 16] = [1; 16];
    const IK: [u8; 16] = [2; 16];
    const UP: Flow = Flow {
        downlink: false,
        from_server: false,
    };

    #[test]
    fn keys() {
        let t = transform(PREFERENCE[5], &CK, &IK, UP);
        let Transform::AuthEnc {
            auth,
            auth_key,
            icv_bits,
            enc,
            enc_key,
        } = t
        else {
            panic!("auth + enc")
        };
        assert_eq!((auth, icv_bits, enc), ("hmac(sha1)", 96, "ecb(cipher_null)"));
        assert_eq!(auth_key, [&IK[..], &[0, 0, 0, 0]].concat(), "IK with 32 zero bits");
        assert!(enc_key.is_empty());

        let Transform::AuthEnc { auth_key, enc_key, .. } = transform(PREFERENCE[3], &CK, &IK, UP) else {
            panic!("auth + enc")
        };
        let ck_ik = [&CK[..], &IK[..]].concat();
        assert_eq!(auth_key, kdf(&ck_ik, 0x5A, &[b"HMAC-SHA2-256-128"]).to_vec());
        assert_eq!(enc_key, CK.to_vec());
    }

    #[test]
    fn unique_salts() {
        let salt =
            |algorithms, downlink, from_server| match transform(algorithms, &CK, &IK, Flow { downlink, from_server }) {
                Transform::Aead { key, icv_bits: 128, .. } => {
                    assert_eq!(&key[..16], &CK);
                    u32::from_be_bytes([key[16], key[17], key[18], key[19]])
                }
                other => panic!("AEAD, not {other:?}"),
            };
        let gcm = PREFERENCE[2];
        let us = PREFERENCE[0];
        let base = salt(gcm, false, false);
        assert_eq!(salt(gcm, true, true), base, "one salt for all four");
        assert_eq!(salt(us, false, false), base);
        assert_eq!(salt(us, true, false), base ^ 1, "direction: the least significant bit");
        assert_eq!(salt(us, false, true), base ^ 2, "role: the next");
        assert_eq!(salt(us, true, true), base ^ 3);
    }

    #[test]
    fn confidentiality_off() {
        let s = supported(false);
        assert!(s.iter().all(|a| a.encryption == Encryption::Null));
        assert_eq!(s[0], PREFERENCE[1]);
    }
}
