//! The Performance Measurement Function protocol (PMFP, TS 24.193 §6.2)
//! between an MA PDU session's UE and the UPF (ADR 0014): its messages,
//! and the UDP packets they travel in, to and from the PMF's address and
//! the port of the access they use.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Message types (Table 6.2.2.1-1).
pub mod message_type {
    pub const ECHO_REQUEST: u8 = 1;
    pub const ECHO_RESPONSE: u8 = 2;
    pub const ACCESS_REPORT: u8 = 3;
    pub const ACKNOWLEDGEMENT: u8 = 4;
    pub const PLR_COUNT_REQUEST: u8 = 5;
    pub const PLR_COUNT_RESPONSE: u8 = 6;
    pub const PLR_REPORT_REQUEST: u8 = 7;
    pub const PLR_REPORT_RESPONSE: u8 = 8;
    pub const UAD_PROVISIONING: u8 = 9;
    pub const UAT_COMMAND: u8 = 10;
    pub const UAT_COMPLETE: u8 = 11;
    pub const UAD_PROVISIONING_COMPLETE: u8 = 12;
}

/// The Padding IEI (§6.2.2.6), a type 6 (TLV-E) IE.
const PADDING: u8 = 0x70;
/// The Additional measurement indication IEI (§6.2.2.9), a type 1 IE in
/// the high half of its octet; RC is bit 1.
const ADDITIONAL_MEASUREMENT: u8 = 0xa0;

/// The first EPTI of UPF-initiated procedures (§5.4.2.2); UE ones are
/// below it.
pub const UPF_EPTI: u16 = 0x8000;

/// A PMFP message. `epti` is its Extended procedure transaction identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// `ri`: the request identity; `length`: the whole message's length,
    /// padding included.
    EchoRequest {
        epti: u16,
        ri: u8,
        length: usize,
    },
    EchoResponse {
        epti: u16,
        ri: u8,
        length: usize,
    },
    /// A3A and AN3A: whether each access is available.
    AccessReport {
        epti: u16,
        three_gpp: bool,
        non_three_gpp: bool,
    },
    Acknowledgement {
        epti: u16,
    },
    PlrCountRequest {
        epti: u16,
    },
    PlrCountResponse {
        epti: u16,
    },
    /// `restart`: RC, count anew from now.
    PlrReportRequest {
        epti: u16,
        restart: bool,
    },
    PlrReportResponse {
        epti: u16,
        count: u32,
        restart: bool,
    },
    /// The UE's DL split: the share over 3GPP access, in percent.
    UadProvisioning {
        epti: u16,
        three_gpp: u8,
    },
    UadProvisioningComplete {
        epti: u16,
    },
    UatCommand {
        epti: u16,
    },
    UatComplete {
        epti: u16,
    },
}

impl Message {
    pub fn epti(&self) -> u16 {
        match *self {
            Message::EchoRequest { epti, .. }
            | Message::EchoResponse { epti, .. }
            | Message::AccessReport { epti, .. }
            | Message::Acknowledgement { epti }
            | Message::PlrCountRequest { epti }
            | Message::PlrCountResponse { epti }
            | Message::PlrReportRequest { epti, .. }
            | Message::PlrReportResponse { epti, .. }
            | Message::UadProvisioning { epti, .. }
            | Message::UadProvisioningComplete { epti }
            | Message::UatCommand { epti }
            | Message::UatComplete { epti } => epti,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        use message_type as mt;
        let header = |ty: u8, epti: u16| {
            let mut o = vec![ty];
            o.extend_from_slice(&epti.to_be_bytes());
            o
        };
        let echo = |ty: u8, epti: u16, ri: u8, length: usize| {
            let mut o = header(ty, epti);
            o.push(ri);
            // Padding to `length`: at least its 3-octet header.
            if length >= o.len() + 3 {
                let n = length - o.len() - 3;
                o.push(PADDING);
                o.extend_from_slice(&(n as u16).to_be_bytes());
                o.resize(length, 0);
            }
            o
        };
        let with_rc = |mut o: Vec<u8>, restart: bool| {
            if restart {
                o.push(ADDITIONAL_MEASUREMENT | 0x01);
            }
            o
        };
        match *self {
            Message::EchoRequest { epti, ri, length } => echo(mt::ECHO_REQUEST, epti, ri, length),
            Message::EchoResponse { epti, ri, length } => echo(mt::ECHO_RESPONSE, epti, ri, length),
            Message::AccessReport {
                epti,
                three_gpp,
                non_three_gpp,
            } => {
                let mut o = header(mt::ACCESS_REPORT, epti);
                o.push(u8::from(three_gpp) | u8::from(non_three_gpp) << 1);
                o
            }
            Message::Acknowledgement { epti } => header(mt::ACKNOWLEDGEMENT, epti),
            Message::PlrCountRequest { epti } => header(mt::PLR_COUNT_REQUEST, epti),
            Message::PlrCountResponse { epti } => header(mt::PLR_COUNT_RESPONSE, epti),
            Message::PlrReportRequest { epti, restart } => with_rc(header(mt::PLR_REPORT_REQUEST, epti), restart),
            Message::PlrReportResponse { epti, count, restart } => {
                let mut o = header(mt::PLR_REPORT_RESPONSE, epti);
                o.extend_from_slice(&count.to_be_bytes());
                with_rc(o, restart)
            }
            Message::UadProvisioning { epti, three_gpp } => {
                let mut o = header(mt::UAD_PROVISIONING, epti);
                o.push(distribution_value(three_gpp));
                o
            }
            Message::UadProvisioningComplete { epti } => header(mt::UAD_PROVISIONING_COMPLETE, epti),
            Message::UatCommand { epti } => header(mt::UAT_COMMAND, epti),
            Message::UatComplete { epti } => header(mt::UAT_COMPLETE, epti),
        }
    }

    /// A message, or `None` if it is too short, of an unknown type, or of
    /// one this UPF does not take part in (TDS, TDR: Redundant mode).
    pub fn decode(o: &[u8]) -> Option<Message> {
        use message_type as mt;
        let ty = *o.first()?;
        let epti = u16::from_be_bytes([*o.get(1)?, *o.get(2)?]);
        let rest = &o[3..];
        // Optional IEs after the mandatory ones: RC of an Additional
        // measurement indication.
        let restart = |rest: &[u8]| rest.iter().any(|b| b & 0xf0 == ADDITIONAL_MEASUREMENT && b & 0x01 != 0);
        Some(match ty {
            mt::ECHO_REQUEST => Message::EchoRequest {
                epti,
                ri: *rest.first()?,
                length: o.len(),
            },
            mt::ECHO_RESPONSE => Message::EchoResponse {
                epti,
                ri: *rest.first()?,
                length: o.len(),
            },
            mt::ACCESS_REPORT => {
                let state = *rest.first()?;
                Message::AccessReport {
                    epti,
                    three_gpp: state & 0x01 != 0,
                    non_three_gpp: state & 0x02 != 0,
                }
            }
            mt::ACKNOWLEDGEMENT => Message::Acknowledgement { epti },
            mt::PLR_COUNT_REQUEST => Message::PlrCountRequest { epti },
            mt::PLR_COUNT_RESPONSE => Message::PlrCountResponse { epti },
            mt::PLR_REPORT_REQUEST => Message::PlrReportRequest {
                epti,
                restart: restart(rest),
            },
            mt::PLR_REPORT_RESPONSE => Message::PlrReportResponse {
                epti,
                count: u32::from_be_bytes(rest.get(..4)?.try_into().ok()?),
                restart: restart(&rest[4..]),
            },
            mt::UAD_PROVISIONING => Message::UadProvisioning {
                epti,
                three_gpp: from_distribution_value(*rest.first()?)?,
            },
            mt::UAD_PROVISIONING_COMPLETE => Message::UadProvisioningComplete { epti },
            mt::UAT_COMMAND => Message::UatCommand { epti },
            mt::UAT_COMPLETE => Message::UatComplete { epti },
            _ => return None,
        })
    }
}

/// A DL distribution value (Table 6.2.2.8-1): 1 is 100% over 3GPP access,
/// each step 10% less, 11 is none.
fn distribution_value(three_gpp: u8) -> u8 {
    11 - three_gpp.min(100) / 10
}

fn from_distribution_value(v: u8) -> Option<u8> {
    (1..=11).contains(&v).then(|| (11 - v) * 10)
}

/// A UDP datagram inside the session's user plane: its addresses and
/// ports, and payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
    pub payload: Vec<u8>,
}

impl Datagram {
    /// The UDP datagram in IPv4 (without options) or IPv6 (UDP right
    /// after the fixed header) packet `ip`, if it is one.
    pub fn parse(ip: &[u8]) -> Option<Datagram> {
        let (source, destination, at) = match ip.first()? >> 4 {
            4 if ip[0] & 0x0f == 5 && *ip.get(9)? == 17 => (
                IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(ip.get(12..16)?).ok()?)),
                IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(ip.get(16..20)?).ok()?)),
                20,
            ),
            6 if *ip.get(6)? == 17 => (
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(ip.get(8..24)?).ok()?)),
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(ip.get(24..40)?).ok()?)),
                40,
            ),
            _ => return None,
        };
        let udp = ip.get(at..at + 8)?;
        let length = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
        Some(Datagram {
            source,
            destination,
            source_port: u16::from_be_bytes([udp[0], udp[1]]),
            destination_port: u16::from_be_bytes([udp[2], udp[3]]),
            payload: ip.get(at + 8..at + length.max(8))?.to_vec(),
        })
    }

    /// The IP packet, with its checksums; `None` if the addresses are of
    /// different families.
    pub fn to_ip(&self) -> Option<Vec<u8>> {
        let udp_len = 8 + self.payload.len();
        let mut udp = Vec::with_capacity(udp_len);
        udp.extend_from_slice(&self.source_port.to_be_bytes());
        udp.extend_from_slice(&self.destination_port.to_be_bytes());
        udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(&self.payload);
        match (self.source, self.destination) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                let mut pseudo = Vec::new();
                pseudo.extend_from_slice(&s.octets());
                pseudo.extend_from_slice(&d.octets());
                pseudo.extend_from_slice(&[0, 17]);
                pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
                let sum = udp_checksum(&pseudo, &udp);
                udp[6..8].copy_from_slice(&sum.to_be_bytes());
                let mut ip = vec![0x45, 0];
                ip.extend_from_slice(&((20 + udp_len) as u16).to_be_bytes());
                ip.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]);
                ip.extend_from_slice(&s.octets());
                ip.extend_from_slice(&d.octets());
                let sum = !fold(sum_words(&ip, 0));
                ip[10..12].copy_from_slice(&sum.to_be_bytes());
                ip.extend(udp);
                Some(ip)
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                let mut pseudo = Vec::new();
                pseudo.extend_from_slice(&s.octets());
                pseudo.extend_from_slice(&d.octets());
                pseudo.extend_from_slice(&(udp_len as u32).to_be_bytes());
                pseudo.extend_from_slice(&[0, 0, 0, 17]);
                let sum = udp_checksum(&pseudo, &udp);
                udp[6..8].copy_from_slice(&sum.to_be_bytes());
                let mut ip = vec![0x60, 0, 0, 0];
                ip.extend_from_slice(&(udp_len as u16).to_be_bytes());
                ip.extend_from_slice(&[17, 64]);
                ip.extend_from_slice(&s.octets());
                ip.extend_from_slice(&d.octets());
                ip.extend(udp);
                Some(ip)
            }
            _ => None,
        }
    }
}

fn sum_words(b: &[u8], mut sum: u32) -> u32 {
    for c in b.chunks(2) {
        sum += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
    }
    sum
}

fn fold(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// The UDP checksum over the pseudo-header and the datagram; 0 is sent as
/// all ones.
fn udp_checksum(pseudo: &[u8], udp: &[u8]) -> u16 {
    match !fold(sum_words(udp, sum_words(pseudo, 0))) {
        0 => 0xffff,
        s => s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_round_trip() {
        for m in [
            Message::EchoRequest {
                epti: 1,
                ri: 2,
                length: 4,
            },
            Message::EchoResponse {
                epti: 0x8001,
                ri: 3,
                length: 40,
            },
            Message::AccessReport {
                epti: 5,
                three_gpp: false,
                non_three_gpp: true,
            },
            Message::Acknowledgement { epti: 5 },
            Message::PlrCountRequest { epti: 6 },
            Message::PlrCountResponse { epti: 6 },
            Message::PlrReportRequest { epti: 7, restart: true },
            Message::PlrReportResponse {
                epti: 7,
                count: 1234,
                restart: false,
            },
            Message::UadProvisioning { epti: 8, three_gpp: 30 },
            Message::UadProvisioningComplete { epti: 8 },
            Message::UatCommand { epti: 9 },
            Message::UatComplete { epti: 9 },
        ] {
            let encoded = m.encode();
            assert_eq!(Message::decode(&encoded), Some(m.clone()), "{encoded:?}");
        }
        // Padded to 40 octets: the 3-octet Padding header and 33 more.
        let padded = Message::EchoResponse {
            epti: 1,
            ri: 1,
            length: 40,
        }
        .encode();
        assert_eq!(padded.len(), 40);
        assert_eq!(&padded[4..7], &[0x70, 0, 33]);
        assert_eq!(Message::decode(&[4, 0]), None);
        assert_eq!(Message::decode(&[13, 0, 1]), None);
        // The DL distribution values: 1 all over 3GPP access, 11 none.
        assert_eq!(
            Message::UadProvisioning {
                epti: 1,
                three_gpp: 100
            }
            .encode()[3],
            1
        );
        assert_eq!(Message::UadProvisioning { epti: 1, three_gpp: 0 }.encode()[3], 11);
    }

    #[test]
    fn datagrams_round_trip_with_checksums() {
        let d = Datagram {
            source: "10.255.0.1".parse().unwrap(),
            destination: "10.45.0.7".parse().unwrap(),
            source_port: 30000,
            destination_port: 40000,
            payload: vec![4, 0, 1],
        };
        let ip = d.to_ip().unwrap();
        assert_eq!(Datagram::parse(&ip), Some(d));
        // A valid IPv4 header sums to all ones.
        assert_eq!(fold(sum_words(&ip[..20], 0)), 0xffff);
        let d6 = Datagram {
            source: "fd00::1".parse().unwrap(),
            destination: "fd00:45::7".parse().unwrap(),
            source_port: 30001,
            destination_port: 40001,
            payload: vec![2, 0x80, 1, 9],
        };
        assert_eq!(Datagram::parse(&d6.to_ip().unwrap()), Some(d6));
    }
}
