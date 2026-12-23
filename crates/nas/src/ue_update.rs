//! The containers the home network sends the UE through the AMF, which the
//! AUSF protects (TS 33.501 §6.14, §6.15): the SOR transparent container
//! (TS 24.501 §9.11.3.51) and the UE parameters update transparent
//! container (§9.11.3.53A). Each is coded here from its SOR or UPU header
//! onwards (octet 4): the IE's contents, and the payload container
//! contents of DL and UL NAS TRANSPORT.
//!
//! The AUSF computes its MAC over the header and the data beyond octet 22
//! (TS 33.501 Annex A.17, A.19); the AMF sends the same octets, so both
//! code them here.

use crate::Error;
use crate::types::{Nssai, PlmnId};

type Result<T> = std::result::Result<T, Error>;

/// The most PLMNs a steering list may have (TS 24.501 §9.11.3.51).
pub const MAX_PLMNS: usize = 16;

/// Octets of a MAC (SOR-MAC-IAUSF, SOR-MAC-IUE, UPU-MAC-IAUSF, UPU-MAC-IUE).
pub const MAC_LEN: usize = 16;

/// Steering of roaming information (SOR data type 0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sor {
    /// Whether the UE is to acknowledge it.
    pub ack: bool,
    pub list: Steering,
}

/// What the steering of roaming information carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Steering {
    /// 'No change of the "Operator Controlled PLMN Selector with Access
    /// Technology" list stored in the UE is needed'.
    NoChange,
    /// A PLMN ID and access technology list, highest priority first.
    Plmns(Vec<(PlmnId, [u8; 2])>),
    /// A secured packet (TS 31.115).
    SecuredPacket(Vec<u8>),
}

impl Sor {
    /// The SOR header (figure 9.11.3.51.5): SOR data type 0, list
    /// indication, list type and ACK.
    pub fn header(&self) -> u8 {
        let list = match self.list {
            Steering::NoChange => 0,
            Steering::SecuredPacket(_) => 0x02,
            Steering::Plmns(_) => 0x06,
        };
        list | if self.ack { 0x08 } else { 0 }
    }

    /// The octets beyond octet 22: the list or the secured packet, if any.
    pub fn data(&self) -> Result<Option<Vec<u8>>> {
        Ok(match &self.list {
            Steering::NoChange => None,
            Steering::SecuredPacket(packet) => Some(packet.clone()),
            Steering::Plmns(plmns) => {
                if plmns.is_empty() || plmns.len() > MAX_PLMNS {
                    return Err(Error::Invalid("a steering list has 1 to 16 PLMNs"));
                }
                let mut out = Vec::with_capacity(5 * plmns.len());
                for (plmn, access) in plmns {
                    out.extend_from_slice(&plmn.encode()?);
                    out.extend_from_slice(access);
                }
                Some(out)
            }
        })
    }

    /// The container from octet 4, with the AUSF's MAC and counter.
    pub fn encode(&self, mac_iausf: &[u8; MAC_LEN], counter: u16) -> Result<Vec<u8>> {
        let mut out = vec![self.header()];
        out.extend_from_slice(mac_iausf);
        out.extend_from_slice(&counter.to_be_bytes());
        out.extend(self.data()?.unwrap_or_default());
        Ok(out)
    }
}

/// An access technology's bits in the access technology identifier (TS
/// 31.102 §4.2.5), by its TS 29.503 `AccessTech` name: the byte and its
/// bits. Modes of E-UTRAN (bits 7–5) and GSM (bits 8, 4, 3) combine as
/// tables 4.2.5.1 and 4.2.5.2 code them.
pub fn access_technology(name: &str) -> Option<(usize, u8)> {
    Some(match name {
        "UTRAN" => (0, 0x80),
        "EUTRAN_IN_WBS1_MODE_AND_NBS1_MODE" => (0, 0x40),
        "EUTRAN_IN_NBS1_MODE_ONLY" => (0, 0x50),
        "EUTRAN_IN_WBS1_MODE_ONLY" => (0, 0x60),
        "NR" => (0, 0x08),
        "SATELLITE_NG_RAN" => (0, 0x04),
        "GSM_AND_ECGSM_IoT" => (1, 0x80),
        "GSM_WITHOUT_ECGSM_IoT" => (1, 0x84),
        "ECGSM_IoT_ONLY" => (1, 0x88),
        "GSM_COMPACT" => (1, 0x40),
        "CDMA_HRPD" => (1, 0x20),
        "CDMA_1xRTT" => (1, 0x10),
        _ => return None,
    })
}

/// The access technology identifier of a set of access technologies.
pub fn access_technologies<'a>(names: impl IntoIterator<Item = &'a str>) -> Option<[u8; 2]> {
    let mut out = [0u8; 2];
    for name in names {
        let (byte, bits) = access_technology(name)?;
        out[byte] |= bits;
    }
    Some(out)
}

/// One data set of a UE parameters update list (TS 24.501 figure
/// 9.11.3.53A.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpuData {
    /// Type 1: a secured packet (TS 31.115), such as one with a new routing
    /// indicator.
    SecuredPacket(Vec<u8>),
    /// Type 2: the default configured NSSAI.
    DefaultConfiguredNssai(Nssai),
    /// Type 3: the disaster roaming enabled indication and the
    /// applicability of the lists of PLMNs for disaster conditions.
    DisasterRoaming { drei: bool, aol: bool },
    /// Type 4: a routing indicator, as four BCD digits ([`routing_indicator`]).
    RoutingIndicator([u8; 2]),
}

impl UpuData {
    fn push(&self, out: &mut Vec<u8>) -> Result<()> {
        let (kind, contents) = match self {
            UpuData::SecuredPacket(packet) => (0x01, packet.clone()),
            UpuData::DefaultConfiguredNssai(nssai) => (0x02, nssai.encode()),
            UpuData::DisasterRoaming { drei, aol } => (0x03, vec![u8::from(*drei) | u8::from(*aol) << 1]),
            UpuData::RoutingIndicator(ri) => (0x04, ri.to_vec()),
        };
        let len = u16::try_from(contents.len()).map_err(|_| Error::TooLong(contents.len()))?;
        out.push(kind);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend(contents);
        Ok(())
    }
}

/// A UE parameters update (UE parameters update data type 0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upu {
    /// Whether the UE is to acknowledge it.
    pub ack: bool,
    /// Whether the UE is to register again afterwards.
    pub reregister: bool,
    pub list: Vec<UpuData>,
}

impl Upu {
    /// The UPU header (figure 9.11.3.53A.3): data type 0, ACK and REG.
    pub fn header(&self) -> u8 {
        (if self.ack { 0x02 } else { 0 }) | if self.reregister { 0x04 } else { 0 }
    }

    /// The UE parameters update list: the octets from octet 23.
    pub fn data(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for set in &self.list {
            set.push(&mut out)?;
        }
        Ok(out)
    }

    /// The container from octet 4, with the AUSF's MAC and counter.
    pub fn encode(&self, mac_iausf: &[u8; MAC_LEN], counter: u16) -> Result<Vec<u8>> {
        let mut out = vec![self.header()];
        out.extend_from_slice(mac_iausf);
        out.extend_from_slice(&counter.to_be_bytes());
        out.extend(self.data()?);
        Ok(out)
    }
}

/// A routing indicator as in the 5GS mobile identity (TS 24.501
/// §9.11.3.4): four BCD digits, unused ones 0xF. `None` unless it is 1 to
/// 4 digits.
pub fn routing_indicator(digits: &str) -> Option<[u8; 2]> {
    if !(1..=4).contains(&digits.len()) {
        return None;
    }
    let digits: Vec<u8> = digits
        .chars()
        .map(|c| c.to_digit(10).map(|d| d as u8))
        .collect::<Option<_>>()?;
    let d = |i: usize| digits.get(i).copied().unwrap_or(0x0f);
    Some([d(1) << 4 | d(0), d(3) << 4 | d(2)])
}

/// The UE's acknowledgement (SOR or UPU data type 1, from octet 4): its
/// MAC-IUE, if the contents are one.
pub fn acknowledgement(contents: &[u8]) -> Option<[u8; MAC_LEN]> {
    match contents {
        [header, mac @ ..] if header & 0x01 == 1 && mac.len() >= MAC_LEN => mac[..MAC_LEN].try_into().ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::SNssai;

    #[test]
    fn sor() {
        let no_change = Sor {
            ack: false,
            list: Steering::NoChange,
        };
        assert_eq!(no_change.header(), 0x00);
        assert_eq!(no_change.data().unwrap(), None);
        let encoded = no_change.encode(&[0xaa; 16], 1).unwrap();
        assert_eq!(encoded.len(), 19);
        assert_eq!(&encoded[17..], &[0x00, 0x01]);

        let access = access_technologies(["NR", "EUTRAN_IN_WBS1_MODE_AND_NBS1_MODE"]).unwrap();
        assert_eq!(access, [0x48, 0x00]);
        let list = Sor {
            ack: true,
            list: Steering::Plmns(vec![(PlmnId::new("001", "02"), access)]),
        };
        assert_eq!(list.header(), 0x0e);
        assert_eq!(list.data().unwrap().unwrap(), vec![0x00, 0xf1, 0x20, 0x48, 0x00]);

        let packet = Sor {
            ack: false,
            list: Steering::SecuredPacket(vec![1, 2, 3]),
        };
        assert_eq!(packet.header(), 0x02);
        assert!(
            Sor {
                ack: false,
                list: Steering::Plmns(vec![])
            }
            .data()
            .is_err()
        );
        assert_eq!(access_technology("WLAN"), None);
    }

    #[test]
    fn upu() {
        let upu = Upu {
            ack: true,
            reregister: false,
            list: vec![
                UpuData::RoutingIndicator(routing_indicator("12").unwrap()),
                UpuData::DefaultConfiguredNssai(Nssai(vec![SNssai::new(1, None)])),
            ],
        };
        assert_eq!(upu.header(), 0x02);
        assert_eq!(
            upu.data().unwrap(),
            vec![0x04, 0x00, 0x02, 0x21, 0xff, 0x02, 0x00, 0x02, 0x01, 0x01]
        );
        assert_eq!(routing_indicator("12345"), None);
        assert_eq!(routing_indicator("0"), Some([0xf0, 0xff]));
    }

    #[test]
    fn acknowledgements() {
        let mut ack = vec![0x01];
        ack.extend_from_slice(&[0x5a; 16]);
        assert_eq!(acknowledgement(&ack), Some([0x5a; 16]));
        assert_eq!(acknowledgement(&ack[..10]), None);
        ack[0] = 0x00;
        assert_eq!(acknowledgement(&ack), None);
    }
}
