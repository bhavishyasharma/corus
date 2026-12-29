//! Typed values of the IEs the core works with (TS 24.501 §9.11). Each
//! decodes from, and encodes to, the IE's value octets (without IEI and
//! length).

use crate::Error;
use crate::buf::Reader;

/// A PLMN identity: MCC and MNC as digit strings (TS 24.008 §10.5.1.13
/// layout, used by TS 24.501).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PlmnId {
    pub mcc: String,
    pub mnc: String,
}

impl PlmnId {
    pub fn new(mcc: &str, mnc: &str) -> Self {
        PlmnId {
            mcc: mcc.into(),
            mnc: mnc.into(),
        }
    }

    pub fn decode(v: &[u8; 3]) -> Result<Self, Error> {
        let d = |n: u8| -> Result<char, Error> {
            char::from_digit(u32::from(n), 10).ok_or(Error::Invalid("PLMN identity digit"))
        };
        let mcc: String = [d(v[0] & 0x0f)?, d(v[0] >> 4)?, d(v[1] & 0x0f)?].iter().collect();
        let mut mnc: String = [d(v[2] & 0x0f)?, d(v[2] >> 4)?].iter().collect();
        match v[1] >> 4 {
            0x0f => {}
            n => mnc.push(d(n)?),
        }
        Ok(PlmnId { mcc, mnc })
    }

    pub fn encode(&self) -> Result<[u8; 3], Error> {
        let digits = |s: &str| -> Option<Vec<u8>> { s.chars().map(|c| c.to_digit(10).map(|d| d as u8)).collect() };
        let (Some(mcc), Some(mnc)) = (digits(&self.mcc), digits(&self.mnc)) else {
            return Err(Error::Invalid("PLMN identity digits"));
        };
        if mcc.len() != 3 || !(2..=3).contains(&mnc.len()) {
            return Err(Error::Invalid("PLMN identity length"));
        }
        let mnc3 = mnc.get(2).copied().unwrap_or(0x0f);
        Ok([mcc[1] << 4 | mcc[0], mnc3 << 4 | mcc[2], mnc[1] << 4 | mnc[0]])
    }
}

/// NAS key set identifier (TS 24.501 §9.11.3.32), a half-octet value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ngksi {
    /// Type of security context: false for native, true for mapped.
    pub mapped: bool,
    /// The key set identifier; 7 means no key is available.
    pub ksi: u8,
}

impl Ngksi {
    pub const NO_KEY: Ngksi = Ngksi { mapped: false, ksi: 7 };

    pub fn from_nibble(n: u8) -> Self {
        Ngksi {
            mapped: n & 0x08 != 0,
            ksi: n & 0x07,
        }
    }

    pub fn nibble(self) -> u8 {
        (u8::from(self.mapped) << 3) | (self.ksi & 0x07)
    }
}

/// A SUCI with an IMSI-based SUPI (TS 24.501 §9.11.3.4, TS 23.003 §2.2B).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suci {
    pub plmn: PlmnId,
    /// One to four digits.
    pub routing_indicator: String,
    /// 0 is the null scheme, 1 profile A, 2 profile B.
    pub protection_scheme: u8,
    pub home_network_public_key_id: u8,
    /// For the null scheme, the MSIN as BCD; otherwise the scheme output.
    pub scheme_output: Vec<u8>,
}

impl Suci {
    /// The `suci-…` string of TS 29.503 §6.3.3.2.2, which the AMF sends to
    /// the AUSF: the scheme output is the MSIN digits for the null scheme,
    /// hexadecimal otherwise.
    pub fn to_suci_string(&self) -> String {
        let output = if self.protection_scheme == 0 {
            bcd_digits(&self.scheme_output)
        } else {
            self.scheme_output.iter().map(|b| format!("{b:02x}")).collect()
        };
        format!(
            "suci-0-{}-{}-{}-{}-{}-{}",
            self.plmn.mcc,
            self.plmn.mnc,
            self.routing_indicator,
            self.protection_scheme,
            self.home_network_public_key_id,
            output
        )
    }
}

/// A SUCI whose SUPI is a network specific identifier (TS 24.501 §9.11.3.4,
/// SUPI format 1), which the UE sends as an NAI (TS 23.003 §28.7.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NaiSuci {
    /// `type1.rid<routing indicator>.schid<scheme>.…@<realm>`.
    nai: String,
    /// Its `suci-…` string.
    suci: String,
}

impl NaiSuci {
    /// From the NAI, if it is one of TS 23.003 §28.7.3 with only
    /// characters that the SBIs can carry in a URI.
    pub fn parse(nai: &str) -> Option<Self> {
        let characters = |s: &str| {
            s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:".contains(&b))
        };
        let number = |s: &str, digits| (1..=digits).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
        let (username, realm) = nai.split_once('@')?;
        if nai.len() > 253 || realm.is_empty() || !characters(username) || !characters(realm) {
            return None;
        }
        let rest = username.strip_prefix("type1.rid")?;
        let (routing_indicator, rest) = rest.split_once(".schid")?;
        let (scheme, rest) = rest.split_once('.')?;
        if !number(routing_indicator, 4) || scheme.len() != 1 || !scheme.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let (key, output) = if scheme == "0" {
            ("0", rest.strip_prefix("userid")?.to_string())
        } else {
            let (key, rest) = rest.strip_prefix("hnkey")?.split_once('.')?;
            let output = match rest.strip_prefix("out") {
                Some(output) => output.to_string(),
                None => {
                    let (public_key, rest) = rest.strip_prefix("ecckey")?.split_once(".cip")?;
                    let (ciphertext, mac) = rest.split_once(".mac")?;
                    [public_key, ciphertext, mac].concat()
                }
            };
            if !number(key, 3) || output.is_empty() || !output.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            (key, output)
        };
        Some(NaiSuci {
            suci: format!("suci-1-{realm}-{routing_indicator}-{scheme}-{key}-{output}"),
            nai: nai.to_string(),
        })
    }

    /// The `suci-…` string that the AMF sends to the AUSF (TS 29.503 Annex
    /// C).
    pub fn to_suci_string(&self) -> String {
        self.suci.clone()
    }
}

/// A 5G-GUTI (TS 24.501 §9.11.3.4, TS 23.003 §2.10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guti {
    pub plmn: PlmnId,
    pub amf_region_id: u8,
    /// 10 bits.
    pub amf_set_id: u16,
    /// 6 bits.
    pub amf_pointer: u8,
    pub tmsi: u32,
}

/// A 5G-S-TMSI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct STmsi {
    pub amf_set_id: u16,
    pub amf_pointer: u8,
    pub tmsi: u32,
}

/// 5GS mobile identity (TS 24.501 §9.11.3.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MobileIdentity {
    NoIdentity,
    Suci(Suci),
    NaiSuci(NaiSuci),
    Guti(Guti),
    Imei(String),
    STmsi(STmsi),
    Imeisv(String),
    /// Any other identity (such as a SUCI of a GCI or GLI, or a MAC
    /// address), as its octets.
    Other(Vec<u8>),
}

impl MobileIdentity {
    /// The `suci-…` string of a SUCI.
    pub fn suci_string(&self) -> Option<String> {
        match self {
            MobileIdentity::Suci(suci) => Some(suci.to_suci_string()),
            MobileIdentity::NaiSuci(suci) => Some(suci.to_suci_string()),
            _ => None,
        }
    }

    pub fn decode(v: &[u8]) -> Result<Self, Error> {
        let first = *v.first().ok_or(Error::Invalid("empty mobile identity"))?;
        let mut r = Reader::new(&v[1..]);
        Ok(match first & 0x07 {
            0 => MobileIdentity::NoIdentity,
            1 if (first >> 4) & 0x07 == 0 => MobileIdentity::Suci(Suci {
                plmn: PlmnId::decode(&r.array()?)?,
                routing_indicator: bcd_digits(r.take(2)?),
                protection_scheme: r.u8()? & 0x0f,
                home_network_public_key_id: r.u8()?,
                scheme_output: r.rest().to_vec(),
            }),
            1 if (first >> 4) & 0x07 == 1 => std::str::from_utf8(&v[1..])
                .ok()
                .and_then(NaiSuci::parse)
                .map_or_else(|| MobileIdentity::Other(v.to_vec()), MobileIdentity::NaiSuci),
            2 => {
                let plmn = PlmnId::decode(&r.array()?)?;
                let amf_region_id = r.u8()?;
                let set_pointer = u16::from_be_bytes(r.array()?);
                MobileIdentity::Guti(Guti {
                    plmn,
                    amf_region_id,
                    amf_set_id: set_pointer >> 6,
                    amf_pointer: (set_pointer & 0x3f) as u8,
                    tmsi: u32::from_be_bytes(r.array()?),
                })
            }
            4 => {
                let set_pointer = u16::from_be_bytes(r.array()?);
                MobileIdentity::STmsi(STmsi {
                    amf_set_id: set_pointer >> 6,
                    amf_pointer: (set_pointer & 0x3f) as u8,
                    tmsi: u32::from_be_bytes(r.array()?),
                })
            }
            kind @ (3 | 5) => {
                let mut digits = char::from_digit(u32::from(first >> 4), 10)
                    .ok_or(Error::Invalid("IMEI digit"))?
                    .to_string();
                digits.push_str(&bcd_digits(&v[1..]));
                if kind == 3 {
                    MobileIdentity::Imei(digits)
                } else {
                    MobileIdentity::Imeisv(digits)
                }
            }
            _ => MobileIdentity::Other(v.to_vec()),
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        match self {
            MobileIdentity::NoIdentity => out.push(0x00),
            MobileIdentity::Suci(s) => {
                out.push(0x01);
                out.extend_from_slice(&s.plmn.encode()?);
                out.extend_from_slice(&bcd_encode(&s.routing_indicator, 2)?);
                out.push(s.protection_scheme & 0x0f);
                out.push(s.home_network_public_key_id);
                out.extend_from_slice(&s.scheme_output);
            }
            MobileIdentity::NaiSuci(s) => {
                out.push(0x11);
                out.extend_from_slice(s.nai.as_bytes());
            }
            MobileIdentity::Guti(g) => {
                out.push(0xf2);
                out.extend_from_slice(&g.plmn.encode()?);
                out.push(g.amf_region_id);
                out.extend_from_slice(&((g.amf_set_id << 6) | u16::from(g.amf_pointer & 0x3f)).to_be_bytes());
                out.extend_from_slice(&g.tmsi.to_be_bytes());
            }
            MobileIdentity::STmsi(s) => {
                out.push(0xf4);
                out.extend_from_slice(&((s.amf_set_id << 6) | u16::from(s.amf_pointer & 0x3f)).to_be_bytes());
                out.extend_from_slice(&s.tmsi.to_be_bytes());
            }
            MobileIdentity::Imei(d) | MobileIdentity::Imeisv(d) => {
                let kind = if matches!(self, MobileIdentity::Imei(_)) { 3 } else { 5 };
                let mut digits = d.chars().map(|c| c.to_digit(10).map(|d| d as u8));
                let first = digits.next().flatten().ok_or(Error::Invalid("IMEI digits"))?;
                let odd = d.len() % 2 == 1;
                out.push(first << 4 | u8::from(odd) << 3 | kind);
                out.extend_from_slice(&bcd_encode(&d[1..], (d.len() - 1).div_ceil(2))?);
            }
            MobileIdentity::Other(raw) => out.extend_from_slice(raw),
        }
        Ok(out)
    }
}

/// BCD digits, low nibble first, stopping at an 0xF filler.
fn bcd_digits(octets: &[u8]) -> String {
    let mut out = String::new();
    for b in octets {
        for n in [b & 0x0f, b >> 4] {
            match char::from_digit(u32::from(n), 10) {
                Some(c) => out.push(c),
                None => return out,
            }
        }
    }
    out
}

/// Digits as BCD in `len` octets, low nibble first, padded with 0xF.
fn bcd_encode(digits: &str, len: usize) -> Result<Vec<u8>, Error> {
    let mut nibbles: Vec<u8> = digits
        .chars()
        .map(|c| c.to_digit(10).map(|d| d as u8).ok_or(Error::Invalid("BCD digit")))
        .collect::<Result<_, _>>()?;
    if nibbles.len() > len * 2 {
        return Err(Error::Invalid("too many BCD digits"));
    }
    nibbles.resize(len * 2, 0x0f);
    Ok(nibbles.chunks(2).map(|p| p[1] << 4 | p[0]).collect())
}

/// An S-NSSAI (TS 24.501 §9.11.2.8), with the mapped HPLMN S-NSSAI if any.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct SNssai {
    pub sst: u8,
    pub sd: Option<[u8; 3]>,
    pub mapped_sst: Option<u8>,
    pub mapped_sd: Option<[u8; 3]>,
}

impl SNssai {
    pub fn new(sst: u8, sd: Option<[u8; 3]>) -> Self {
        SNssai {
            sst,
            sd,
            mapped_sst: None,
            mapped_sd: None,
        }
    }

    /// From the value octets of an S-NSSAI IE.
    pub fn decode(v: &[u8]) -> Result<Self, Error> {
        let sd = |o: usize| -> [u8; 3] { [v[o], v[o + 1], v[o + 2]] };
        Ok(match v.len() {
            1 => SNssai::new(v[0], None),
            2 => SNssai {
                mapped_sst: Some(v[1]),
                ..SNssai::new(v[0], None)
            },
            4 => SNssai::new(v[0], Some(sd(1))),
            5 => SNssai {
                mapped_sst: Some(v[4]),
                ..SNssai::new(v[0], Some(sd(1)))
            },
            8 => SNssai {
                mapped_sst: Some(v[4]),
                mapped_sd: Some(sd(5)),
                ..SNssai::new(v[0], Some(sd(1)))
            },
            _ => return Err(Error::Invalid("S-NSSAI length")),
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.sst];
        if let Some(sd) = self.sd {
            out.extend_from_slice(&sd);
        }
        if let Some(sst) = self.mapped_sst {
            out.push(sst);
        }
        if let Some(sd) = self.mapped_sd {
            out.extend_from_slice(&sd);
        }
        out
    }
}

/// NSSAI (TS 24.501 §9.11.3.37): S-NSSAIs, each with its length.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Nssai(pub Vec<SNssai>);

impl Nssai {
    pub fn decode(v: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(v);
        let mut out = Vec::new();
        while !r.is_empty() {
            out.push(SNssai::decode(r.lv()?)?);
        }
        Ok(Nssai(out))
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for s in &self.0 {
            let v = s.encode();
            out.push(v.len() as u8);
            out.extend_from_slice(&v);
        }
        out
    }
}

/// UE security capability (TS 24.501 §9.11.3.54): the 5G (and optionally
/// EPS) algorithms the UE supports, as bitmaps with bit 8 for algorithm 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UeSecurityCapability {
    pub nea: u8,
    pub nia: u8,
    pub eea: Option<u8>,
    pub eia: Option<u8>,
    /// Octets beyond these, kept as they came.
    pub rest: Vec<u8>,
}

impl UeSecurityCapability {
    pub fn decode(v: &[u8]) -> Result<Self, Error> {
        if v.len() < 2 {
            return Err(Error::Invalid("UE security capability length"));
        }
        Ok(UeSecurityCapability {
            nea: v[0],
            nia: v[1],
            eea: v.get(2).copied(),
            eia: v.get(3).copied(),
            rest: v.get(4..).map(<[u8]>::to_vec).unwrap_or_default(),
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.nea, self.nia];
        if let Some(eea) = self.eea {
            out.push(eea);
            out.push(self.eia.unwrap_or(0));
        }
        out.extend_from_slice(&self.rest);
        out
    }

    /// Whether the UE supports 5G ciphering algorithm `n` (0 to 7).
    pub fn supports_nea(&self, n: u8) -> bool {
        n < 8 && self.nea & (0x80 >> n) != 0
    }

    /// Whether the UE supports 5G integrity algorithm `n` (0 to 7).
    pub fn supports_nia(&self, n: u8) -> bool {
        n < 8 && self.nia & (0x80 >> n) != 0
    }
}

/// NAS security algorithms (TS 24.501 §9.11.3.34): the ciphering
/// algorithm in bits 5–7 and the integrity algorithm in bits 1–3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NasSecurityAlgorithms {
    pub ciphering: u8,
    pub integrity: u8,
}

impl NasSecurityAlgorithms {
    pub fn from_octet(o: u8) -> Self {
        NasSecurityAlgorithms {
            ciphering: (o >> 4) & 0x0f,
            integrity: o & 0x0f,
        }
    }

    pub fn octet(self) -> u8 {
        (self.ciphering << 4) | (self.integrity & 0x0f)
    }
}

/// GPRS timer 3 (TS 24.008 §10.5.7.4a), used for T3512 and others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GprsTimer3 {
    /// Bits 6–8: 0 = 10 min, 1 = 1 h, 2 = 10 h, 3 = 2 s, 4 = 30 s, 5 = 1 min,
    /// 6 = 320 h, 7 = deactivated.
    pub unit: u8,
    /// Bits 1–5.
    pub value: u8,
}

impl GprsTimer3 {
    pub fn from_octet(o: u8) -> Self {
        GprsTimer3 {
            unit: o >> 5,
            value: o & 0x1f,
        }
    }

    pub fn octet(self) -> u8 {
        (self.unit << 5) | (self.value & 0x1f)
    }

    /// The timer in seconds, or `None` if deactivated.
    pub fn seconds(self) -> Option<u64> {
        let unit = match self.unit {
            0 => 600,
            1 => 3600,
            2 => 36_000,
            3 => 2,
            4 => 30,
            5 => 60,
            6 => 1_152_000,
            _ => return None,
        };
        Some(unit * u64::from(self.value))
    }

    /// The closest encoding of `seconds` that is not shorter.
    pub fn from_seconds(seconds: u64) -> Self {
        for (unit, step) in [
            (3u8, 2u64),
            (4, 30),
            (5, 60),
            (0, 600),
            (1, 3600),
            (2, 36_000),
            (6, 1_152_000),
        ] {
            let value = seconds.div_ceil(step);
            if value <= 31 {
                return GprsTimer3 {
                    unit,
                    value: value as u8,
                };
            }
        }
        GprsTimer3 { unit: 6, value: 31 }
    }
}

/// GPRS timer (TS 24.008 §10.5.7.3), used for T3502 (as GPRS timer 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GprsTimer {
    /// Bits 6–8: 0 = 2 s, 1 = 1 min, 2 = decihours, 7 = deactivated.
    pub unit: u8,
    /// Bits 1–5.
    pub value: u8,
}

impl GprsTimer {
    pub fn from_octet(o: u8) -> Self {
        GprsTimer {
            unit: o >> 5,
            value: o & 0x1f,
        }
    }

    pub fn octet(self) -> u8 {
        (self.unit << 5) | (self.value & 0x1f)
    }

    /// The timer in seconds, or `None` if deactivated.
    pub fn seconds(self) -> Option<u64> {
        let unit = match self.unit {
            0 => 2,
            1 => 60,
            2 => 360,
            _ => return None,
        };
        Some(unit * u64::from(self.value))
    }

    /// The closest encoding of `seconds` that is not shorter, at most 31
    /// decihours.
    pub fn from_seconds(seconds: u64) -> Self {
        for (unit, step) in [(0u8, 2u64), (1, 60), (2, 360)] {
            let value = seconds.div_ceil(step);
            if value <= 31 {
                return GprsTimer {
                    unit,
                    value: value as u8,
                };
            }
        }
        GprsTimer { unit: 2, value: 31 }
    }
}

/// A tracking area identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tai {
    pub plmn: PlmnId,
    pub tac: [u8; 3],
}

/// One partial tracking area identity list (TS 24.501 §9.11.3.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartialTaiList {
    /// Type 00: TACs of one PLMN.
    Tacs { plmn: PlmnId, tacs: Vec<[u8; 3]> },
    /// Type 01: `count` consecutive TACs of one PLMN, from `first`.
    Consecutive { plmn: PlmnId, first: [u8; 3], count: u8 },
    /// Type 10: TAIs of different PLMNs.
    Tais(Vec<Tai>),
}

/// 5GS tracking area identity list (TS 24.501 §9.11.3.9).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TaiList(pub Vec<PartialTaiList>);

impl TaiList {
    pub fn decode(v: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(v);
        let mut out = Vec::new();
        while !r.is_empty() {
            let head = r.u8()?;
            let n = usize::from(head & 0x1f) + 1;
            out.push(match (head >> 5) & 0x03 {
                0 => {
                    let plmn = PlmnId::decode(&r.array()?)?;
                    let tacs = (0..n).map(|_| r.array()).collect::<Result<_, _>>()?;
                    PartialTaiList::Tacs { plmn, tacs }
                }
                1 => PartialTaiList::Consecutive {
                    plmn: PlmnId::decode(&r.array()?)?,
                    first: r.array()?,
                    count: n as u8,
                },
                2 => PartialTaiList::Tais(
                    (0..n)
                        .map(|_| {
                            Ok(Tai {
                                plmn: PlmnId::decode(&r.array()?)?,
                                tac: r.array()?,
                            })
                        })
                        .collect::<Result<_, Error>>()?,
                ),
                _ => return Err(Error::Invalid("TAI list type")),
            });
        }
        Ok(TaiList(out))
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        let head = |kind: u8, n: usize| -> Result<u8, Error> {
            if !(1..=16).contains(&n) {
                return Err(Error::Invalid("TAI list element count"));
            }
            Ok((kind << 5) | (n as u8 - 1))
        };
        for list in &self.0 {
            match list {
                PartialTaiList::Tacs { plmn, tacs } => {
                    out.push(head(0, tacs.len())?);
                    out.extend_from_slice(&plmn.encode()?);
                    tacs.iter().for_each(|t| out.extend_from_slice(t));
                }
                PartialTaiList::Consecutive { plmn, first, count } => {
                    out.push(head(1, usize::from(*count))?);
                    out.extend_from_slice(&plmn.encode()?);
                    out.extend_from_slice(first);
                }
                PartialTaiList::Tais(tais) => {
                    out.push(head(2, tais.len())?);
                    for t in tais {
                        out.extend_from_slice(&t.plmn.encode()?);
                        out.extend_from_slice(&t.tac);
                    }
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gprs_timer() {
        // 12 minutes, the default T3502.
        let t = GprsTimer::from_seconds(720);
        assert_eq!((t.unit, t.value, t.octet()), (1, 12, 0x2c));
        assert_eq!(t.seconds(), Some(720));
        assert_eq!(GprsTimer::from_seconds(30).octet(), 0x0f);
        assert_eq!(GprsTimer::from_seconds(3600).seconds(), Some(3600));
        assert_eq!(GprsTimer::from_octet(0xe0).seconds(), None);
    }

    #[test]
    fn plmn_ids() {
        let two = PlmnId::new("208", "93");
        assert_eq!(two.encode().unwrap(), [0x02, 0xf8, 0x39]);
        assert_eq!(PlmnId::decode(&[0x02, 0xf8, 0x39]).unwrap(), two);
        let three = PlmnId::new("310", "410");
        assert_eq!(PlmnId::decode(&three.encode().unwrap()).unwrap(), three);
    }

    #[test]
    fn suci_null_scheme() {
        // 208-93, routing indicator 0, null scheme, MSIN 0000000001.
        let v = [
            0x01, 0x02, 0xf8, 0x39, 0xf0, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        ];
        let MobileIdentity::Suci(suci) = MobileIdentity::decode(&v).unwrap() else {
            panic!("not a SUCI")
        };
        assert_eq!(suci.to_suci_string(), "suci-0-208-93-0-0-0-0000000001");
        assert_eq!(MobileIdentity::Suci(suci).encode().unwrap(), v);
    }

    /// The examples of TS 29.503 Annex C, as the UE sends them and as the
    /// SBIs carry them.
    #[test]
    fn suci_of_a_network_specific_identifier() {
        let read = |nai: &str| {
            let v = [&[0x11], nai.as_bytes()].concat();
            let identity = MobileIdentity::decode(&v).unwrap();
            assert_eq!(identity.encode().unwrap(), v);
            identity.suci_string()
        };
        for (nai, suci) in [
            (
                "type1.rid84.schid2.hnkey250.ecckey02ab.cip023b.macb45d@example.com",
                "suci-1-example.com-84-2-250-02ab023bb45d",
            ),
            (
                "type1.rid3456.schid0.useridanonymous@operator.com",
                "suci-1-operator.com-3456-0-0-anonymous",
            ),
            (
                "type1.rid3456.schid0.userid@operator.com",
                "suci-1-operator.com-3456-0-0-",
            ),
            (
                "type1.rid0.schid0.useridfirst.last@my-plant.example",
                "suci-1-my-plant.example-0-0-0-first.last",
            ),
            (
                "type1.rid0.schidC.hnkey1.outab12@example.com",
                "suci-1-example.com-0-C-1-ab12",
            ),
        ] {
            assert_eq!(read(nai).as_deref(), Some(suci));
        }
        for bad in [
            "alice@example.com",
            "type1.rid0.schid0.useridalice",
            "type1.rid0.schid0.useridalice@",
            "type1.rid0.schid0.userida/../b@example.com",
            "type1.rid0.schid0.userida%2fb@example.com",
            "type1.rid0.schid1.hnkey1.ecckeyzz.cip00.mac00@example.com",
            "type3.rid0.schid0.userid00-00-5E-00-53-00@example.com",
        ] {
            assert_eq!(read(bad), None, "{bad}");
        }
    }

    #[test]
    fn guti_and_s_tmsi() {
        let guti = MobileIdentity::Guti(Guti {
            plmn: PlmnId::new("001", "01"),
            amf_region_id: 0xca,
            amf_set_id: 0x3fe,
            amf_pointer: 0x3f,
            tmsi: 0x1234_5678,
        });
        assert_eq!(MobileIdentity::decode(&guti.encode().unwrap()).unwrap(), guti);
        let s_tmsi = MobileIdentity::STmsi(STmsi {
            amf_set_id: 1,
            amf_pointer: 2,
            tmsi: 3,
        });
        assert_eq!(s_tmsi.encode().unwrap(), [0xf4, 0x00, 0x42, 0, 0, 0, 3]);
    }

    #[test]
    fn imeisv() {
        let id = MobileIdentity::Imeisv("4370816125816151".into());
        assert_eq!(MobileIdentity::decode(&id.encode().unwrap()).unwrap(), id);
    }

    #[test]
    fn nssai_and_tai_list() {
        let nssai = Nssai(vec![SNssai::new(1, None), SNssai::new(1, Some([0, 0, 1]))]);
        assert_eq!(nssai.encode(), [1, 1, 4, 1, 0, 0, 1]);
        assert_eq!(Nssai::decode(&nssai.encode()).unwrap(), nssai);
        let tais = TaiList(vec![PartialTaiList::Tacs {
            plmn: PlmnId::new("001", "01"),
            tacs: vec![[0, 0, 1]],
        }]);
        assert_eq!(tais.encode().unwrap(), [0x00, 0x00, 0xf1, 0x10, 0, 0, 1]);
        assert_eq!(TaiList::decode(&tais.encode().unwrap()).unwrap(), tais);
    }

    #[test]
    fn gprs_timer_3() {
        let t = GprsTimer3::from_seconds(3240);
        assert_eq!(t.seconds(), Some(3600), "rounds up to a representable value");
        assert_eq!(GprsTimer3::from_seconds(54 * 60).seconds(), Some(3600));
        assert_eq!(GprsTimer3::from_octet(0xe0).seconds(), None);
    }
}
