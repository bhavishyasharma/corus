//! Short messages over NAS: what the payload container of type SMS carries
//! in UL and DL NAS TRANSPORT.
//!
//! - CP (TS 24.011 §7.2): CP-DATA, CP-ACK, CP-ERROR, with the transaction
//!   identifier and the SMS protocol discriminator in the first octet.
//! - RP (TS 24.011 §7.3), inside CP-DATA: RP-DATA, RP-ACK, RP-ERROR,
//!   RP-SMMA.
//! - TPDUs (TS 23.040 §9.2.2), inside RP-DATA: SMS-SUBMIT (from the UE) and
//!   SMS-DELIVER (to it); and the GSM 7-bit default alphabet (TS 23.038
//!   §6.2.1) for text, ASCII letters, digits and common punctuation.

use crate::Error;

/// The SMS protocol discriminator (TS 24.007 §11.2.3.1.1).
pub const PD_SMS: u8 = 0x09;

/// A CP message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cp {
    /// TI flag: false for the side that started the transaction, true for
    /// the other.
    pub ti_flag: bool,
    /// TI value, 0 to 6.
    pub ti: u8,
    pub body: CpBody,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CpBody {
    /// CP-DATA carrying an RPDU.
    Data(Vec<u8>),
    Ack,
    /// CP-ERROR with its cause (TS 24.011 §8.1.4.2).
    Error(u8),
}

impl Cp {
    pub fn data(ti_flag: bool, ti: u8, rpdu: Vec<u8>) -> Self {
        Cp {
            ti_flag,
            ti,
            body: CpBody::Data(rpdu),
        }
    }

    pub fn ack(ti_flag: bool, ti: u8) -> Self {
        Cp {
            ti_flag,
            ti,
            body: CpBody::Ack,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = vec![u8::from(self.ti_flag) << 7 | (self.ti & 0x07) << 4 | PD_SMS];
        match &self.body {
            CpBody::Data(rpdu) => {
                out.push(0x01);
                out.push(u8::try_from(rpdu.len()).map_err(|_| Error::TooLong(rpdu.len()))?);
                out.extend_from_slice(rpdu);
            }
            CpBody::Ack => out.push(0x04),
            CpBody::Error(cause) => out.extend_from_slice(&[0x10, *cause]),
        }
        Ok(out)
    }

    pub fn decode(v: &[u8]) -> Result<Self, Error> {
        let short = |at: usize, needed: usize| Error::Truncated { at, needed };
        let (&first, rest) = v.split_first().ok_or(short(0, 2))?;
        if first & 0x0f != PD_SMS {
            return Err(Error::Invalid("not an SMS message (protocol discriminator)"));
        }
        let (ti_flag, ti) = (first & 0x80 != 0, (first >> 4) & 0x07);
        let (&kind, rest) = rest.split_first().ok_or(short(1, 1))?;
        let body = match kind {
            0x01 => {
                let (&len, rest) = rest.split_first().ok_or(short(2, 1))?;
                let rpdu = rest.get(..usize::from(len)).ok_or(short(3, usize::from(len)))?;
                CpBody::Data(rpdu.to_vec())
            }
            0x04 => CpBody::Ack,
            0x10 => CpBody::Error(*rest.first().ok_or(short(2, 1))?),
            _ => return Err(Error::Invalid("CP message type")),
        };
        Ok(Cp { ti_flag, ti, body })
    }
}

/// An address: a type of number and numbering plan (`0x91`, international
/// ISDN), and its digits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub ton_npi: u8,
    pub digits: String,
}

impl Address {
    /// An international number.
    pub fn international(digits: &str) -> Self {
        Address {
            ton_npi: 0x91,
            digits: digits.into(),
        }
    }
}

fn bcd(digits: &str) -> Result<Vec<u8>, Error> {
    let d: Vec<u8> = digits
        .bytes()
        .map(|b| match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'*' => Ok(0x0a),
            b'#' => Ok(0x0b),
            _ => Err(Error::Invalid("address digit")),
        })
        .collect::<Result<_, _>>()?;
    Ok(d.chunks(2)
        .map(|p| p[0] | p.get(1).copied().unwrap_or(0x0f) << 4)
        .collect())
}

fn from_bcd(v: &[u8], count: Option<usize>) -> String {
    let mut out = String::new();
    for b in v {
        for n in [b & 0x0f, b >> 4] {
            match n {
                0..=9 => out.push(char::from(b'0' + n)),
                0x0a => out.push('*'),
                0x0b => out.push('#'),
                _ => {}
            }
        }
    }
    if let Some(c) = count {
        out.truncate(c);
    }
    out
}

/// An RP address (TS 24.011 §8.2.5.1): its length in octets, then the
/// type and the digits; an absent one is just a zero length.
fn put_rp_address(out: &mut Vec<u8>, a: Option<&Address>) -> Result<(), Error> {
    match a {
        None => out.push(0),
        Some(a) => {
            let digits = bcd(&a.digits)?;
            out.push(1 + digits.len() as u8);
            out.push(a.ton_npi);
            out.extend(digits);
        }
    }
    Ok(())
}

/// A TP address (TS 23.040 §9.1.2.5): its length in digits, the type, the
/// digits.
fn put_tp_address(out: &mut Vec<u8>, a: &Address) -> Result<(), Error> {
    out.push(a.digits.len() as u8);
    out.push(a.ton_npi);
    out.extend(bcd(&a.digits)?);
    Ok(())
}

struct Reader<'a> {
    v: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let s = self.v.get(self.at..self.at + n).ok_or(Error::Truncated {
            at: self.at,
            needed: (self.at + n).saturating_sub(self.v.len()),
        })?;
        self.at += n;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    fn rp_address(&mut self) -> Result<Option<Address>, Error> {
        let len = usize::from(self.u8()?);
        if len == 0 {
            return Ok(None);
        }
        let v = self.take(len)?;
        Ok(Some(Address {
            ton_npi: v[0],
            digits: from_bcd(&v[1..], None),
        }))
    }

    fn tp_address(&mut self) -> Result<Address, Error> {
        let digits = usize::from(self.u8()?);
        let ton_npi = self.u8()?;
        let v = self.take(digits.div_ceil(2))?;
        Ok(Address {
            ton_npi,
            digits: from_bcd(v, Some(digits)),
        })
    }

    fn rest(&mut self) -> &'a [u8] {
        let s = &self.v[self.at.min(self.v.len())..];
        self.at = self.v.len();
        s
    }
}

/// An RP message (TS 24.011 §7.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rp {
    /// RP-DATA from the UE: to the service centre `destination`.
    DataFromUe {
        mr: u8,
        destination: Address,
        tpdu: Vec<u8>,
    },
    /// RP-DATA to the UE: from the service centre `originator`.
    DataToUe {
        mr: u8,
        originator: Address,
        tpdu: Vec<u8>,
    },
    AckFromUe {
        mr: u8,
    },
    AckToUe {
        mr: u8,
    },
    /// RP-ERROR, with its cause (TS 24.011 §8.2.5.4).
    ErrorFromUe {
        mr: u8,
        cause: u8,
    },
    ErrorToUe {
        mr: u8,
        cause: u8,
    },
    /// RP-SMMA: the UE has memory for messages again.
    Smma {
        mr: u8,
    },
}

/// RP causes (TS 24.011 Table 8.4).
pub mod rp_cause {
    pub const UNASSIGNED_NUMBER: u8 = 1;
    pub const CALL_BARRED: u8 = 10;
    pub const NETWORK_OUT_OF_ORDER: u8 = 38;
    pub const INVALID_MANDATORY_INFORMATION: u8 = 96;
}

impl Rp {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        let lv = |out: &mut Vec<u8>, v: &[u8]| -> Result<(), Error> {
            out.push(u8::try_from(v.len()).map_err(|_| Error::TooLong(v.len()))?);
            out.extend_from_slice(v);
            Ok(())
        };
        match self {
            Rp::DataFromUe { mr, destination, tpdu } => {
                out.extend_from_slice(&[0x00, *mr]);
                put_rp_address(&mut out, None)?;
                put_rp_address(&mut out, Some(destination))?;
                lv(&mut out, tpdu)?;
            }
            Rp::DataToUe { mr, originator, tpdu } => {
                out.extend_from_slice(&[0x01, *mr]);
                put_rp_address(&mut out, Some(originator))?;
                put_rp_address(&mut out, None)?;
                lv(&mut out, tpdu)?;
            }
            Rp::AckFromUe { mr } => out.extend_from_slice(&[0x02, *mr]),
            Rp::AckToUe { mr } => out.extend_from_slice(&[0x03, *mr]),
            Rp::ErrorFromUe { mr, cause } => out.extend_from_slice(&[0x04, *mr, 1, *cause]),
            Rp::ErrorToUe { mr, cause } => out.extend_from_slice(&[0x05, *mr, 1, *cause]),
            Rp::Smma { mr } => out.extend_from_slice(&[0x06, *mr]),
        }
        Ok(out)
    }

    pub fn decode(v: &[u8]) -> Result<Self, Error> {
        let mut r = Reader { v, at: 0 };
        let kind = r.u8()? & 0x07;
        let mr = r.u8()?;
        let lv = |r: &mut Reader<'_>| -> Result<Vec<u8>, Error> {
            let n = usize::from(r.u8()?);
            Ok(r.take(n)?.to_vec())
        };
        Ok(match kind {
            0x00 => {
                r.rp_address()?;
                let destination = r.rp_address()?.ok_or(Error::Invalid("RP-DATA without RP-DA"))?;
                Rp::DataFromUe {
                    mr,
                    destination,
                    tpdu: lv(&mut r)?,
                }
            }
            0x01 => {
                let originator = r.rp_address()?.ok_or(Error::Invalid("RP-DATA without RP-OA"))?;
                r.rp_address()?;
                Rp::DataToUe {
                    mr,
                    originator,
                    tpdu: lv(&mut r)?,
                }
            }
            0x02 => Rp::AckFromUe { mr },
            0x03 => Rp::AckToUe { mr },
            0x04 | 0x05 => {
                let cause = lv(&mut r)?.first().copied().ok_or(Error::Invalid("RP cause"))? & 0x7f;
                if kind == 0x04 {
                    Rp::ErrorFromUe { mr, cause }
                } else {
                    Rp::ErrorToUe { mr, cause }
                }
            }
            0x06 => Rp::Smma { mr },
            _ => return Err(Error::Invalid("RP message type")),
        })
    }
}

/// SMS-SUBMIT (TS 23.040 §9.2.2.2), from the UE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Submit {
    /// The first octet's flags other than the message type: TP-RD, TP-VPF,
    /// TP-SRR, TP-UDHI, TP-RP.
    pub flags: u8,
    pub mr: u8,
    pub destination: Address,
    pub pid: u8,
    pub dcs: u8,
    /// The validity period as sent (none, 1 or 7 octets, by TP-VPF).
    pub validity: Vec<u8>,
    /// TP-UDL (septets for 7-bit text, octets otherwise) and TP-UD.
    pub udl: u8,
    pub ud: Vec<u8>,
}

impl Submit {
    pub fn decode(v: &[u8]) -> Result<Self, Error> {
        let mut r = Reader { v, at: 0 };
        let first = r.u8()?;
        if first & 0x03 != 0x01 {
            return Err(Error::Invalid("not an SMS-SUBMIT"));
        }
        let mr = r.u8()?;
        let destination = r.tp_address()?;
        let (pid, dcs) = (r.u8()?, r.u8()?);
        let validity = match (first >> 3) & 0x03 {
            0b00 => Vec::new(),
            0b10 => r.take(1)?.to_vec(),
            _ => r.take(7)?.to_vec(),
        };
        let udl = r.u8()?;
        Ok(Submit {
            flags: first & 0xfc,
            mr,
            destination,
            pid,
            dcs,
            validity,
            udl,
            ud: r.rest().to_vec(),
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = vec![self.flags & 0xfc | 0x01, self.mr];
        put_tp_address(&mut out, &self.destination)?;
        out.extend_from_slice(&[self.pid, self.dcs]);
        out.extend_from_slice(&self.validity);
        out.push(self.udl);
        out.extend_from_slice(&self.ud);
        Ok(out)
    }
}

/// SMS-DELIVER (TS 23.040 §9.2.2.1), to the UE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deliver {
    /// The first octet's flags other than the message type: TP-MMS,
    /// TP-SRI, TP-UDHI, TP-RP.
    pub flags: u8,
    pub originator: Address,
    pub pid: u8,
    pub dcs: u8,
    /// TP-SCTS: when the service centre took the message (TS 23.040
    /// §9.2.3.11), seven semi-octet pairs.
    pub scts: [u8; 7],
    pub udl: u8,
    pub ud: Vec<u8>,
}

/// TP-MMS: no more messages are waiting (set means none).
pub const TP_MMS: u8 = 0x04;
/// TP-UDHI: the user data starts with a header.
pub const TP_UDHI: u8 = 0x40;

impl Deliver {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = vec![self.flags & 0xfc];
        put_tp_address(&mut out, &self.originator)?;
        out.extend_from_slice(&[self.pid, self.dcs]);
        out.extend_from_slice(&self.scts);
        out.push(self.udl);
        out.extend_from_slice(&self.ud);
        Ok(out)
    }

    pub fn decode(v: &[u8]) -> Result<Self, Error> {
        let mut r = Reader { v, at: 0 };
        let first = r.u8()?;
        if first & 0x03 != 0x00 {
            return Err(Error::Invalid("not an SMS-DELIVER"));
        }
        let originator = r.tp_address()?;
        let (pid, dcs) = (r.u8()?, r.u8()?);
        let scts: [u8; 7] = r.take(7)?.try_into().expect("7 octets");
        let udl = r.u8()?;
        Ok(Deliver {
            flags: first & 0xfc,
            originator,
            pid,
            dcs,
            scts,
            udl,
            ud: r.rest().to_vec(),
        })
    }
}

/// A TP-SCTS for a UTC time (time zone 0): year, month, day, hour,
/// minute, second, as semi-octets swapped.
pub fn scts(year: u32, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> [u8; 7] {
    let swap = |n: u32| {
        let n = (n % 100) as u8;
        ((n % 10) << 4) | (n / 10)
    };
    [
        swap(year),
        swap(month),
        swap(day),
        swap(hour),
        swap(minute),
        swap(second),
        0,
    ]
}

/// The GSM 7-bit default alphabet (TS 23.038 §6.2.1) positions of the
/// characters that differ from ASCII; other ASCII printable characters
/// keep their code, except those the alphabet lacks.
fn to_gsm7(c: char) -> Option<u8> {
    match c {
        '@' => Some(0x00),
        '$' => Some(0x02),
        '_' => Some(0x11),
        '\n' => Some(0x0a),
        '\r' => Some(0x0d),
        ' '..='#' | '%'..='?' | 'A'..='Z' | 'a'..='z' => Some(c as u8),
        _ => None,
    }
}

fn from_gsm7(b: u8) -> char {
    match b {
        0x00 => '@',
        0x02 => '$',
        0x11 => '_',
        0x0a => '\n',
        0x0d => '\r',
        0x20..=0x23 | 0x25..=0x3f | 0x41..=0x5a | 0x61..=0x7a => b as char,
        _ => '?',
    }
}

/// Pack text into the 7-bit default alphabet: TP-UDL (septets) and the
/// octets. Characters the alphabet lacks become `?`.
pub fn pack_gsm7(text: &str) -> (u8, Vec<u8>) {
    let septets: Vec<u8> = text.chars().map(|c| to_gsm7(c).unwrap_or(b'?')).collect();
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u16, 0);
    for s in &septets {
        acc |= u16::from(*s) << bits;
        bits += 7;
        while bits >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            bits -= 8;
        }
    }
    if bits > 0 {
        out.push(acc as u8);
    }
    (septets.len().min(255) as u8, out)
}

/// The text of `udl` septets of 7-bit packed user data.
pub fn unpack_gsm7(udl: u8, ud: &[u8]) -> String {
    let (mut out, mut acc, mut bits) = (String::new(), 0u16, 0);
    let mut octets = ud.iter();
    while out.chars().count() < usize::from(udl) {
        if bits < 7 {
            let Some(o) = octets.next() else { break };
            acc |= u16::from(*o) << bits;
            bits += 8;
        }
        out.push(from_gsm7((acc & 0x7f) as u8));
        acc >>= 7;
        bits -= 7;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gsm7() {
        let (udl, ud) = pack_gsm7("hellohello");
        assert_eq!(udl, 10);
        // TS 23.038 §6.1.2.1.1's example.
        assert_eq!(ud, [0xe8, 0x32, 0x9b, 0xfd, 0x46, 0x97, 0xd9, 0xec, 0x37]);
        assert_eq!(unpack_gsm7(udl, &ud), "hellohello");
        let (udl, ud) = pack_gsm7("Hi @ corus_$!");
        assert_eq!(unpack_gsm7(udl, &ud), "Hi @ corus_$!");
    }

    #[test]
    fn submit_in_rp_in_cp() {
        let (udl, ud) = pack_gsm7("hi");
        let submit = Submit {
            flags: 0x10, // TP-VPF relative
            mr: 3,
            destination: Address::international("15551230002"),
            pid: 0,
            dcs: 0,
            validity: vec![0xa7],
            udl,
            ud,
        };
        let tpdu = submit.encode().unwrap();
        assert_eq!(&tpdu[..10], &[0x11, 3, 11, 0x91, 0x51, 0x55, 0x21, 0x03, 0x00, 0xf2]);
        assert_eq!(Submit::decode(&tpdu).unwrap(), submit);
        let rp = Rp::DataFromUe {
            mr: 1,
            destination: Address::international("15550000000"),
            tpdu,
        };
        let cp = Cp::data(false, 2, rp.encode().unwrap());
        let octets = cp.encode().unwrap();
        assert_eq!(&octets[..2], &[0x29, 0x01], "TI 2, SMS, CP-DATA");
        let back = Cp::decode(&octets).unwrap();
        assert_eq!(back, cp);
        let CpBody::Data(rpdu) = back.body else { panic!() };
        assert_eq!(Rp::decode(&rpdu).unwrap(), rp);
        assert_eq!(
            Cp::decode(&Cp::ack(true, 2).encode().unwrap()).unwrap(),
            Cp::ack(true, 2)
        );
    }

    #[test]
    fn deliver_and_rp_replies() {
        let deliver = Deliver {
            flags: TP_MMS,
            originator: Address::international("15551230001"),
            pid: 0,
            dcs: 0,
            scts: scts(2026, 11, 29, 9, 5, 7),
            udl: 2,
            ud: pack_gsm7("hi").1,
        };
        let octets = deliver.encode().unwrap();
        assert_eq!(octets[0], 0x04);
        assert_eq!(&deliver.scts, &[0x62, 0x11, 0x92, 0x90, 0x50, 0x70, 0]);
        assert_eq!(Deliver::decode(&octets).unwrap(), deliver);
        for rp in [
            Rp::AckFromUe { mr: 7 },
            Rp::AckToUe { mr: 7 },
            Rp::ErrorToUe {
                mr: 7,
                cause: rp_cause::UNASSIGNED_NUMBER,
            },
            Rp::ErrorFromUe { mr: 7, cause: 22 },
            Rp::Smma { mr: 7 },
        ] {
            assert_eq!(Rp::decode(&rp.encode().unwrap()).unwrap(), rp);
        }
        assert!(Cp::decode(&[0x0a, 0x01]).is_err(), "not SMS");
    }
}
