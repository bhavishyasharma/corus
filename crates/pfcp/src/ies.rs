//! Values of the IEs the SMF and UPF use (TS 29.244 §8.2). Each type
//! converts to and from an [`Ie`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::types::ie as t;
use crate::{Error, Ie};

/// Cause values (TS 29.244 §8.2.1).
pub mod cause {
    pub const REQUEST_ACCEPTED: u8 = 1;
    pub const MORE_USAGE_REPORT_TO_SEND: u8 = 2;
    pub const REQUEST_PARTIALLY_ACCEPTED: u8 = 3;
    pub const REQUEST_REJECTED: u8 = 64;
    pub const SESSION_CONTEXT_NOT_FOUND: u8 = 65;
    pub const MANDATORY_IE_MISSING: u8 = 66;
    pub const CONDITIONAL_IE_MISSING: u8 = 67;
    pub const INVALID_LENGTH: u8 = 68;
    pub const MANDATORY_IE_INCORRECT: u8 = 69;
    pub const INVALID_FORWARDING_POLICY: u8 = 70;
    pub const INVALID_F_TEID_ALLOCATION_OPTION: u8 = 71;
    pub const NO_ESTABLISHED_PFCP_ASSOCIATION: u8 = 72;
    pub const RULE_CREATION_MODIFICATION_FAILURE: u8 = 73;
    pub const PFCP_ENTITY_IN_CONGESTION: u8 = 74;
    pub const NO_RESOURCES_AVAILABLE: u8 = 75;
    pub const SERVICE_NOT_SUPPORTED: u8 = 76;
    pub const SYSTEM_FAILURE: u8 = 77;
}

/// Source and Destination Interface values (TS 29.244 §8.2.2, §8.2.24).
pub mod interface {
    pub const ACCESS: u8 = 0;
    pub const CORE: u8 = 1;
    pub const N6_LAN: u8 = 2;
    pub const CP_FUNCTION: u8 = 3;
    pub const VN_INTERNAL: u8 = 4;
}

/// Outer Header Removal descriptions (TS 29.244 §8.2.64).
pub mod outer_header_removal {
    pub const GTPU_UDP_IPV4: u8 = 0;
    pub const GTPU_UDP_IPV6: u8 = 1;
    pub const UDP_IPV4: u8 = 2;
    pub const UDP_IPV6: u8 = 3;
    pub const IPV4: u8 = 4;
    pub const IPV6: u8 = 5;
    pub const GTPU_UDP_IP: u8 = 6;
}

/// Apply Action flags (TS 29.244 §8.2.26): octet 5 in the low byte, octet 6
/// in the high byte.
pub mod apply_action {
    pub const DROP: u16 = 0x0001;
    pub const FORW: u16 = 0x0002;
    pub const BUFF: u16 = 0x0004;
    pub const NOCP: u16 = 0x0008;
    pub const DUPL: u16 = 0x0010;
    /// Duplicate for redundant transmission (octet 5 bit 8, §5.24.2).
    pub const DFRT: u16 = 0x0080;
    /// Eliminate duplicate packets for redundant transmission (octet 6
    /// bit 1).
    pub const EDRT: u16 = 0x0100;
}

/// An IE holding one unsigned integer of `N` octets, big-endian.
pub fn uint(ty: u16, value: u64, octets: usize) -> Ie {
    Ie::new(ty, value.to_be_bytes()[8 - octets..].to_vec())
}

/// Read an unsigned integer IE of any length up to 8 octets.
pub fn read_uint(ie: &Ie) -> Result<u64, Error> {
    let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
    if o.is_empty() || o.len() > 8 {
        return Err(Error::Invalid("integer IE length"));
    }
    Ok(o.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b)))
}

/// Offending IE (TS 29.244 §8.2.22): the type of the IE missing or wrong.
pub fn offending_ie(ty: u16) -> Ie {
    Ie::new(t::OFFENDING_IE, ty.to_be_bytes().to_vec())
}

pub fn cause(value: u8) -> Ie {
    Ie::new(t::CAUSE, vec![value])
}

pub fn pdr_id(id: u16) -> Ie {
    uint(t::PDR_ID, id.into(), 2)
}

pub fn far_id(id: u32) -> Ie {
    uint(t::FAR_ID, id.into(), 4)
}

pub fn qer_id(id: u32) -> Ie {
    uint(t::QER_ID, id.into(), 4)
}

pub fn precedence(p: u32) -> Ie {
    uint(t::PRECEDENCE, p.into(), 4)
}

pub fn source_interface(i: u8) -> Ie {
    Ie::new(t::SOURCE_INTERFACE, vec![i & 0x0f])
}

/// 3GPP Interface Type (TS 29.244 §8.2.118): which 3GPP interface a PDI's
/// source or a FAR's destination is. Optional, yet some UPFs (Open5GS's)
/// only send uplink to N6 when the uplink FAR says so.
pub fn interface_type(kind: u8) -> Ie {
    Ie::new(t::_3GPP_INTERFACE_TYPE, vec![kind & 0x3f])
}

/// 3GPP Interface Type values (TS 29.244 Table 8.2.118-1).
pub mod interface_type {
    pub const N3_3GPP_ACCESS: u8 = 11;
    pub const N3_TRUSTED_NON_3GPP_ACCESS: u8 = 12;
    pub const N3_UNTRUSTED_NON_3GPP_ACCESS: u8 = 13;
    pub const N3_DATA_FORWARDING: u8 = 14;
    pub const N9: u8 = 15;
    pub const N6: u8 = 17;
}

pub fn destination_interface(i: u8) -> Ie {
    Ie::new(t::DESTINATION_INTERFACE, vec![i & 0x0f])
}

pub fn outer_header_removal(description: u8) -> Ie {
    Ie::new(t::OUTER_HEADER_REMOVAL, vec![description])
}

pub fn apply_action(flags: u16) -> Ie {
    Ie::new(t::APPLY_ACTION, vec![flags as u8, (flags >> 8) as u8])
}

pub fn read_apply_action(ie: &Ie) -> Result<u16, Error> {
    let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
    match o {
        [a] => Ok(u16::from(*a)),
        [a, b, ..] => Ok(u16::from(*a) | u16::from(*b) << 8),
        [] => Err(Error::Invalid("empty Apply Action")),
    }
}

pub fn qfi(q: u8) -> Ie {
    Ie::new(t::QFI, vec![q & 0x3f])
}

/// Network Instance (TS 29.244 §8.2.4): here the DNN, encoded as TS 23.003
/// §9.1 encodes an APN: each dot-separated label after its length.
pub fn network_instance(name: &str) -> Ie {
    let mut v = Vec::with_capacity(name.len() + 1);
    for label in name.split('.').filter(|l| !l.is_empty()) {
        v.push(label.len().min(63) as u8);
        v.extend_from_slice(&label.as_bytes()[..label.len().min(63)]);
    }
    Ie::new(t::NETWORK_INSTANCE, v)
}

/// The flow descriptions of a PFD Contents (TS 29.244 §8.2.39): its FD
/// and its additional ones (AFD). URLs, domain names and custom contents
/// are skipped.
pub fn read_pfd_flow_descriptions(ie: &Ie) -> Result<Vec<String>, Error> {
    let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
    let flags = *o.first().ok_or(Error::Truncated)?;
    let mut at = 2;
    let field = |o: &[u8], at: &mut usize| -> Result<Vec<u8>, Error> {
        let len = usize::from(u16::from_be_bytes([
            *o.get(*at).ok_or(Error::Truncated)?,
            *o.get(*at + 1).ok_or(Error::Truncated)?,
        ]));
        let value = o.get(*at + 2..*at + 2 + len).ok_or(Error::Truncated)?.to_vec();
        *at += 2 + len;
        Ok(value)
    };
    let text = |v: Vec<u8>| String::from_utf8(v).map_err(|_| Error::Invalid("flow description is not text"));
    let mut out = Vec::new();
    // FD, URL, DN, CP, DNP in that order; then AFD, AURL, ADNP.
    for bit in [0x01u8, 0x02, 0x04, 0x08, 0x10] {
        if flags & bit != 0 {
            let value = field(o, &mut at)?;
            if bit == 0x01 {
                out.push(text(value)?);
            }
        }
    }
    if flags & 0x20 != 0 {
        let list = field(o, &mut at)?;
        let mut i = 0;
        while i < list.len() {
            out.push(text(field(&list, &mut i)?)?);
        }
    }
    Ok(out)
}

/// The name in a Network Instance: DNS labels as [`network_instance`]
/// writes them, read back as a dotted name, or the octets as text if they
/// are not labels.
pub fn read_network_instance(ie: &Ie) -> Result<String, Error> {
    let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
    let mut labels = Vec::new();
    let mut at = 0;
    while at < o.len() {
        let len = usize::from(o[at]);
        match o.get(at + 1..at + 1 + len) {
            Some(label) if len > 0 => labels.push(String::from_utf8_lossy(label).into_owned()),
            _ => return Ok(String::from_utf8_lossy(o).into_owned()),
        }
        at += 1 + len;
    }
    Ok(labels.join("."))
}

/// PDN Type (TS 29.244 §8.2.79): the type of the PDU session.
pub fn pdn_type(kind: u8) -> Ie {
    Ie::new(t::PDN_TYPE, vec![kind & 0x07])
}

/// PDN Type values (TS 29.244 §8.2.79).
pub mod pdn_type {
    pub const IPV4: u8 = 1;
    pub const IPV6: u8 = 2;
    pub const IPV4V6: u8 = 3;
    pub const NON_IP: u8 = 4;
    pub const ETHERNET: u8 = 5;
}

/// Ethernet PDU Session Information (TS 29.244 §8.2.102) with its ETHI
/// flag: the PDR matches every Ethernet frame of the session (§5.13.1).
pub fn ethernet_pdu_session_information() -> Ie {
    Ie::new(t::ETHERNET_PDU_SESSION_INFORMATION, vec![0x01])
}

/// Whether an Ethernet PDU Session Information IE has its ETHI flag.
pub fn ethi(ie: &Ie) -> bool {
    ie.octets().and_then(|o| o.first()).is_some_and(|f| f & 0x01 != 0)
}

/// Proxying (TS 29.244 §8.2.97) flags: answer ARP requests (ARP) and
/// IPv6 Neighbour Solicitations (INS) for the UE's addresses.
pub mod proxying {
    pub const ARP: u8 = 0x01;
    pub const INS: u8 = 0x02;
}

/// Proxying (TS 29.244 §8.2.97) with `flags` ([`proxying`]).
pub fn proxying(flags: u8) -> Ie {
    Ie::new(t::PROXYING, vec![flags & 0x03])
}

/// The flags of a Proxying IE.
pub fn read_proxying(ie: &Ie) -> u8 {
    ie.octets().and_then(|o| o.first()).map_or(0, |f| f & 0x03)
}

/// A list of MAC addresses with their VLAN tag, the content of MAC
/// Addresses Detected (TS 29.244 §8.2.103) and MAC Addresses Removed
/// (§8.2.104): a VLAN ID (12 bits), if any, as a C-TAG or an S-TAG.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacAddresses {
    pub macs: Vec<[u8; 6]>,
    pub c_vid: Option<u16>,
    pub s_vid: Option<u16>,
}

impl MacAddresses {
    /// As an IE of type `ty` (MAC Addresses Detected or Removed); up to
    /// 255 addresses.
    pub fn to_ie(&self, ty: u16) -> Ie {
        let macs = &self.macs[..self.macs.len().min(255)];
        let mut v = vec![macs.len() as u8];
        for m in macs {
            v.extend_from_slice(m);
        }
        // A C-TAG or S-TAG (§8.2.94, §8.2.95) without its type and length:
        // the VID flag, then the VID in the low 4 bits of the second octet's
        // high half and the third.
        let tag = |v: &mut Vec<u8>, vid: Option<u16>| match vid {
            Some(vid) => v.extend_from_slice(&[3, 0x04, ((vid >> 8) as u8 & 0x0f) << 4, vid as u8]),
            None => v.push(0),
        };
        tag(&mut v, self.c_vid);
        tag(&mut v, self.s_vid);
        Ie::new(ty, v)
    }

    /// From a MAC Addresses Detected or Removed IE; the tags are optional.
    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
        let k = usize::from(*o.first().ok_or(Error::Invalid("empty MAC address list"))?);
        let end = 1 + 6 * k;
        let list = o.get(1..end).ok_or(Error::Invalid("short MAC address list"))?;
        let macs = list.chunks(6).map(|c| [c[0], c[1], c[2], c[3], c[4], c[5]]).collect();
        let mut rest = &o[end..];
        let mut tag = || -> Result<Option<u16>, Error> {
            let Some((&len, after)) = rest.split_first() else {
                return Ok(None);
            };
            let field = after.get(..usize::from(len)).ok_or(Error::Invalid("short VLAN tag"))?;
            rest = &after[usize::from(len)..];
            Ok(match field {
                [flags, hi, lo, ..] if flags & 0x04 != 0 => Some(u16::from(hi >> 4) << 8 | u16::from(*lo)),
                _ => None,
            })
        };
        let c_vid = tag()?;
        let s_vid = tag()?;
        Ok(MacAddresses { macs, c_vid, s_vid })
    }
}

/// An Ethernet Packet Filter (TS 29.244 Table 7.5.2.2-3) in a PDI:
/// frames matching all of its fields. MAC addresses are as for downlink
/// flows (§5.13.3A): `source` is the peer's, `destination` the UE side's.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EthernetPacketFilter {
    /// Ethernet Filter ID, and Ethernet Filter Properties' BIDE flag
    /// (§5.13.4).
    pub id: Option<u32>,
    pub bidirectional: bool,
    /// Its MAC address IEs (§8.2.93), up to 16.
    pub macs: Vec<MacAddress>,
    pub ethertype: Option<u16>,
    /// The VLAN IDs of its C-TAG and S-TAG (§8.2.94, §8.2.95), if they
    /// have one.
    pub c_vid: Option<u16>,
    pub s_vid: Option<u16>,
    /// Its SDF Filters' flow descriptions, for an IP payload.
    pub sdf: Vec<String>,
}

/// A MAC address IE (TS 29.244 §8.2.93): a source and/or destination
/// address, each possibly the lower end of a range up to `*_upper`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MacAddress {
    pub source: Option<[u8; 6]>,
    pub destination: Option<[u8; 6]>,
    pub source_upper: Option<[u8; 6]>,
    pub destination_upper: Option<[u8; 6]>,
}

impl MacAddress {
    pub fn to_ie(&self) -> Ie {
        let fields = [self.source, self.destination, self.source_upper, self.destination_upper];
        let mut v = vec![0u8];
        for (bit, field) in fields.iter().enumerate() {
            if let Some(m) = field {
                v[0] |= 1 << bit;
                v.extend_from_slice(m);
            }
        }
        Ie::new(t::MAC_ADDRESS, v)
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
        let flags = *o.first().ok_or(Error::Invalid("empty MAC address"))?;
        let mut rest = &o[1..];
        let mut field = |bit: u8| -> Result<Option<[u8; 6]>, Error> {
            if flags & (1 << bit) == 0 {
                return Ok(None);
            }
            let m = rest.get(..6).ok_or(Error::Invalid("short MAC address"))?;
            rest = &rest[6..];
            Ok(Some([m[0], m[1], m[2], m[3], m[4], m[5]]))
        };
        Ok(MacAddress {
            source: field(0)?,
            destination: field(1)?,
            source_upper: field(2)?,
            destination_upper: field(3)?,
        })
    }
}

/// A C-TAG or S-TAG IE (TS 29.244 §8.2.94, §8.2.95) with only a VLAN ID.
pub fn vlan_tag(ty: u16, vid: u16) -> Ie {
    Ie::new(ty, vec![0x04, ((vid >> 8) as u8 & 0x0f) << 4, vid as u8])
}

/// The VLAN ID of a C-TAG or S-TAG IE, if its VID flag is set.
pub fn read_vlan_tag(ie: &Ie) -> Result<Option<u16>, Error> {
    match ie.octets().ok_or(Error::Invalid("grouped IE"))? {
        [flags, hi, lo, ..] => Ok((flags & 0x04 != 0).then_some(u16::from(hi >> 4) << 8 | u16::from(*lo))),
        _ => Err(Error::Invalid("short VLAN tag")),
    }
}

impl EthernetPacketFilter {
    pub fn to_ie(&self) -> Ie {
        let mut ies = Vec::new();
        if let Some(id) = self.id {
            ies.push(uint(t::ETHERNET_FILTER_ID, id.into(), 4));
        }
        if self.bidirectional {
            ies.push(Ie::new(t::ETHERNET_FILTER_PROPERTIES, vec![0x01]));
        }
        ies.extend(self.macs.iter().map(MacAddress::to_ie));
        if let Some(e) = self.ethertype {
            ies.push(uint(t::ETHERTYPE, e.into(), 2));
        }
        ies.extend(self.c_vid.map(|v| vlan_tag(t::C_TAG, v)));
        ies.extend(self.s_vid.map(|v| vlan_tag(t::S_TAG, v)));
        ies.extend(self.sdf.iter().map(|f| sdf_filter(f)));
        Ie::grouped(t::ETHERNET_PACKET_FILTER, ies)
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let mut sdf = Vec::new();
        for f in ie.all(t::SDF_FILTER) {
            sdf.extend(read_sdf_filter(f)?);
        }
        Ok(EthernetPacketFilter {
            id: ie
                .child(t::ETHERNET_FILTER_ID)
                .map(read_uint)
                .transpose()?
                .map(|v| v as u32),
            bidirectional: ie
                .child(t::ETHERNET_FILTER_PROPERTIES)
                .and_then(|p| p.octets()?.first().copied())
                .is_some_and(|f| f & 0x01 != 0),
            macs: ie
                .all(t::MAC_ADDRESS)
                .map(MacAddress::from_ie)
                .collect::<Result<_, _>>()?,
            ethertype: ie.child(t::ETHERTYPE).map(read_uint).transpose()?.map(|v| v as u16),
            c_vid: ie.child(t::C_TAG).map(read_vlan_tag).transpose()?.flatten(),
            s_vid: ie.child(t::S_TAG).map(read_vlan_tag).transpose()?.flatten(),
            sdf,
        })
    }
}

/// Ethernet Inactivity Timer (TS 29.244 §8.2.105), seconds.
pub fn ethernet_inactivity_timer(seconds: u32) -> Ie {
    uint(t::ETHERNET_INACTIVITY_TIMER, seconds.into(), 4)
}

/// Recovery Time Stamp (TS 29.244 §8.2.65): seconds since 1900 (NTP).
pub fn recovery_time_stamp(ntp_seconds: u32) -> Ie {
    uint(t::RECOVERY_TIME_STAMP, ntp_seconds.into(), 4)
}

/// The current time as NTP seconds (since 1900-01-01).
pub fn ntp_now() -> u32 {
    const UNIX_TO_NTP: u64 = 2_208_988_800;
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    (unix + UNIX_TO_NTP) as u32
}

/// Node ID (TS 29.244 §8.2.38).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum NodeId {
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    /// Encoded as DNS labels.
    Fqdn(String),
}

impl NodeId {
    pub fn to_ie(&self) -> Ie {
        let mut v = Vec::new();
        match self {
            NodeId::Ipv4(a) => {
                v.push(0);
                v.extend_from_slice(&a.octets());
            }
            NodeId::Ipv6(a) => {
                v.push(1);
                v.extend_from_slice(&a.octets());
            }
            NodeId::Fqdn(name) => {
                v.push(2);
                for label in name.split('.').filter(|l| !l.is_empty()) {
                    v.push(label.len() as u8);
                    v.extend_from_slice(label.as_bytes());
                }
            }
        }
        Ie::new(t::NODE_ID, v)
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
        let (&kind, rest) = o.split_first().ok_or(Error::Invalid("empty Node ID"))?;
        Ok(match kind & 0x0f {
            0 => NodeId::Ipv4(
                <[u8; 4]>::try_from(rest.get(..4).ok_or(Error::Truncated)?)
                    .expect("4")
                    .into(),
            ),
            1 => NodeId::Ipv6(
                <[u8; 16]>::try_from(rest.get(..16).ok_or(Error::Truncated)?)
                    .expect("16")
                    .into(),
            ),
            2 => {
                let mut labels = Vec::new();
                let mut r = rest;
                while let Some((&n, tail)) = r.split_first() {
                    let label = tail.get(..usize::from(n)).ok_or(Error::Truncated)?;
                    labels.push(String::from_utf8_lossy(label).into_owned());
                    r = &tail[usize::from(n)..];
                }
                NodeId::Fqdn(labels.join("."))
            }
            _ => return Err(Error::Invalid("Node ID type")),
        })
    }
}

/// F-SEID (TS 29.244 §8.2.37).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FSeid {
    pub seid: u64,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

impl FSeid {
    pub fn to_ie(&self) -> Ie {
        let mut v = vec![u8::from(self.ipv6.is_some()) | u8::from(self.ipv4.is_some()) << 1];
        v.extend_from_slice(&self.seid.to_be_bytes());
        if let Some(a) = self.ipv4 {
            v.extend_from_slice(&a.octets());
        }
        if let Some(a) = self.ipv6 {
            v.extend_from_slice(&a.octets());
        }
        Ie::new(t::F_SEID, v)
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
        let flags = *o.first().ok_or(Error::Truncated)?;
        let seid = u64::from_be_bytes(o.get(1..9).ok_or(Error::Truncated)?.try_into().expect("8"));
        let mut at = 9;
        let mut take = |n: usize| -> Result<&[u8], Error> {
            let s = o.get(at..at + n).ok_or(Error::Truncated)?;
            at += n;
            Ok(s)
        };
        let ipv4 = if flags & 0x02 != 0 {
            Some(<[u8; 4]>::try_from(take(4)?).expect("4").into())
        } else {
            None
        };
        let ipv6 = if flags & 0x01 != 0 {
            Some(<[u8; 16]>::try_from(take(16)?).expect("16").into())
        } else {
            None
        };
        Ok(FSeid { seid, ipv4, ipv6 })
    }
}

/// F-TEID (TS 29.244 §8.2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FTeid {
    /// A TEID with its address(es).
    Assigned {
        teid: u32,
        ipv4: Option<Ipv4Addr>,
        ipv6: Option<Ipv6Addr>,
    },
    /// CH: the UP function assigns it, with an IPv4 and/or IPv6 address;
    /// with `choose_id`, the same one to all PDRs with that ID (CHID).
    Choose {
        ipv4: bool,
        ipv6: bool,
        choose_id: Option<u8>,
    },
}

impl FTeid {
    pub fn to_ie(&self) -> Ie {
        let mut v = Vec::new();
        match *self {
            FTeid::Assigned { teid, ipv4, ipv6 } => {
                v.push(u8::from(ipv4.is_some()) | u8::from(ipv6.is_some()) << 1);
                v.extend_from_slice(&teid.to_be_bytes());
                if let Some(a) = ipv4 {
                    v.extend_from_slice(&a.octets());
                }
                if let Some(a) = ipv6 {
                    v.extend_from_slice(&a.octets());
                }
            }
            FTeid::Choose { ipv4, ipv6, choose_id } => {
                v.push(u8::from(ipv4) | u8::from(ipv6) << 1 | 0x04 | u8::from(choose_id.is_some()) << 3);
                if let Some(id) = choose_id {
                    v.push(id);
                }
            }
        }
        Ie::new(t::F_TEID, v)
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
        let flags = *o.first().ok_or(Error::Truncated)?;
        let (v4, v6, ch, chid) = (flags & 1 != 0, flags & 2 != 0, flags & 4 != 0, flags & 8 != 0);
        if ch {
            return Ok(FTeid::Choose {
                ipv4: v4,
                ipv6: v6,
                choose_id: if chid {
                    Some(*o.get(1).ok_or(Error::Truncated)?)
                } else {
                    None
                },
            });
        }
        let teid = u32::from_be_bytes(o.get(1..5).ok_or(Error::Truncated)?.try_into().expect("4"));
        let mut at = 5;
        let ipv4 = if v4 {
            at += 4;
            Some(
                <[u8; 4]>::try_from(o.get(at - 4..at).ok_or(Error::Truncated)?)
                    .expect("4")
                    .into(),
            )
        } else {
            None
        };
        let ipv6 = if v6 {
            Some(
                <[u8; 16]>::try_from(o.get(at..at + 16).ok_or(Error::Truncated)?)
                    .expect("16")
                    .into(),
            )
        } else {
            None
        };
        Ok(FTeid::Assigned { teid, ipv4, ipv6 })
    }
}

/// UE IP Address (TS 29.244 §8.2.62) with an IPv4 address, an IPv6 one
/// (the first of the UE's /64 prefix), or both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UeIp {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    /// S/D: the addresses are destinations (downlink PDRs).
    pub destination: bool,
}

/// What a UE IP Address IE asks the UP function to choose (§8.2.62): an
/// IPv4 address (CHV4), an IPv6 prefix (CHV6), or both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChooseUe {
    pub v4: bool,
    pub v6: bool,
    /// S/D: for a destination (downlink PDRs).
    pub destination: bool,
}

impl ChooseUe {
    /// `None` if the IE asks for no choice.
    pub fn from_ie(ie: &Ie) -> Result<Option<Self>, Error> {
        let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
        let flags = *o.first().ok_or(Error::Truncated)?;
        let (v4, v6) = (flags & 0x10 != 0, flags & 0x20 != 0);
        Ok((v4 || v6).then_some(ChooseUe {
            v4,
            v6,
            destination: flags & 0x04 != 0,
        }))
    }

    pub fn to_ie(&self) -> Ie {
        Ie::new(
            t::UE_IP_ADDRESS,
            vec![u8::from(self.v4) << 4 | u8::from(self.v6) << 5 | u8::from(self.destination) << 2],
        )
    }
}

impl UeIp {
    pub fn to_ie(&self) -> Ie {
        let mut v =
            vec![u8::from(self.ipv6.is_some()) | u8::from(self.ipv4.is_some()) << 1 | u8::from(self.destination) << 2];
        if let Some(a) = self.ipv4 {
            v.extend_from_slice(&a.octets());
        }
        if let Some(a) = self.ipv6 {
            v.extend_from_slice(&a.octets());
        }
        Ie::new(t::UE_IP_ADDRESS, v)
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
        let flags = *o.first().ok_or(Error::Truncated)?;
        let mut at = 1;
        let ipv4 = if flags & 0x02 != 0 {
            let a: [u8; 4] = o.get(at..at + 4).ok_or(Error::Truncated)?.try_into().expect("4");
            at += 4;
            Some(Ipv4Addr::from(a))
        } else {
            None
        };
        let ipv6 = if flags & 0x01 != 0 {
            let a: [u8; 16] = o.get(at..at + 16).ok_or(Error::Truncated)?.try_into().expect("16");
            Some(Ipv6Addr::from(a))
        } else {
            None
        };
        Ok(UeIp {
            ipv4,
            ipv6,
            destination: flags & 0x04 != 0,
        })
    }
}

/// UE IP Address (TS 29.244 §8.2.62) with an IPv4 address ([`UeIp`] for
/// IPv6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UeIpAddress {
    pub ipv4: Ipv4Addr,
    /// S/D: the address is a destination (downlink PDRs) rather than a source.
    pub destination: bool,
}

impl UeIpAddress {
    pub fn to_ie(&self) -> Ie {
        let mut v = vec![0x02 | u8::from(self.destination) << 2];
        v.extend_from_slice(&self.ipv4.octets());
        Ie::new(t::UE_IP_ADDRESS, v)
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
        let flags = *o.first().ok_or(Error::Truncated)?;
        if flags & 0x02 == 0 {
            return Err(Error::Invalid("UE IP Address without IPv4"));
        }
        // V6 (bit 1) would put the IPv6 address after the IPv4 one.
        Ok(UeIpAddress {
            ipv4: <[u8; 4]>::try_from(o.get(1..5).ok_or(Error::Truncated)?)
                .expect("4")
                .into(),
            destination: flags & 0x04 != 0,
        })
    }
}

/// Outer Header Creation (TS 29.244 §8.2.56): GTP-U/UDP/IPv4,
/// GTP-U/UDP/IPv6, or both (the peer is dual-stack; the UP function picks
/// one).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OuterHeaderCreation {
    pub teid: u32,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

impl OuterHeaderCreation {
    /// Description octet 5 bits 1 and 2: GTP-U/UDP/IPv4, GTP-U/UDP/IPv6.
    const GTPU_UDP_IPV4: u8 = 0x01;
    const GTPU_UDP_IPV6: u8 = 0x02;

    /// A GTP-U tunnel to `ipv4`.
    pub fn v4(teid: u32, ipv4: Ipv4Addr) -> Self {
        OuterHeaderCreation {
            teid,
            ipv4: Some(ipv4),
            ipv6: None,
        }
    }

    /// A GTP-U tunnel to `ipv6`.
    pub fn v6(teid: u32, ipv6: Ipv6Addr) -> Self {
        OuterHeaderCreation {
            teid,
            ipv4: None,
            ipv6: Some(ipv6),
        }
    }

    /// A GTP-U tunnel to `address`.
    pub fn to(teid: u32, address: std::net::IpAddr) -> Self {
        match address {
            std::net::IpAddr::V4(a) => Self::v4(teid, a),
            std::net::IpAddr::V6(a) => Self::v6(teid, a),
        }
    }

    /// The address to send to: IPv4 if there is one and `ipv4_ok`, else
    /// IPv6 if `ipv6_ok`.
    pub fn address(&self, ipv4_ok: bool, ipv6_ok: bool) -> Option<std::net::IpAddr> {
        match (self.ipv4, self.ipv6) {
            (Some(a), _) if ipv4_ok => Some(a.into()),
            (_, Some(a)) if ipv6_ok => Some(a.into()),
            _ => None,
        }
    }

    pub fn to_ie(&self) -> Ie {
        let flags = if self.ipv4.is_some() { Self::GTPU_UDP_IPV4 } else { 0 }
            | if self.ipv6.is_some() { Self::GTPU_UDP_IPV6 } else { 0 };
        let mut v = vec![flags, 0];
        v.extend_from_slice(&self.teid.to_be_bytes());
        if let Some(a) = self.ipv4 {
            v.extend_from_slice(&a.octets());
        }
        if let Some(a) = self.ipv6 {
            v.extend_from_slice(&a.octets());
        }
        Ie::new(t::OUTER_HEADER_CREATION, v)
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
        let flags = *o.first().ok_or(Error::Truncated)?;
        if flags & (Self::GTPU_UDP_IPV4 | Self::GTPU_UDP_IPV6) == 0 {
            return Err(Error::Invalid("only GTP-U/UDP/IP outer headers are supported"));
        }
        let teid: [u8; 4] = o.get(2..6).ok_or(Error::Truncated)?.try_into().expect("4");
        let mut at = 6;
        let ipv4 = if flags & Self::GTPU_UDP_IPV4 != 0 {
            let a: [u8; 4] = o.get(at..at + 4).ok_or(Error::Truncated)?.try_into().expect("4");
            at += 4;
            Some(Ipv4Addr::from(a))
        } else {
            None
        };
        let ipv6 = if flags & Self::GTPU_UDP_IPV6 != 0 {
            let a: [u8; 16] = o.get(at..at + 16).ok_or(Error::Truncated)?.try_into().expect("16");
            Some(Ipv6Addr::from(a))
        } else {
            None
        };
        Ok(OuterHeaderCreation {
            teid: u32::from_be_bytes(teid),
            ipv4,
            ipv6,
        })
    }
}

/// An Outer Header Creation for N6 tunnelling (TS 29.244 §8.2.56 NOTE 5,
/// TS 23.501 §5.6.7): an IPv4 header (IP-in-IP) to the tunnel's endpoint
/// in the data network, or UDP/IPv4 or UDP/IPv6 to its `port`. An IPv6
/// endpoint always has a port: IP-in-IPv6 is not supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct N6Tunnel {
    pub address: IpAddr,
    pub port: Option<u16>,
}

impl N6Tunnel {
    /// Description octet 5 bits 3 to 6: UDP/IPv4, UDP/IPv6, IPv4, IPv6.
    const UDP_IPV4: u8 = 0x04;
    const UDP_IPV6: u8 = 0x08;
    const IPV4: u8 = 0x10;
    const IPV6: u8 = 0x20;

    pub fn to_ie(&self) -> Ie {
        let flags = match (self.address, self.port) {
            (IpAddr::V4(_), Some(_)) => Self::UDP_IPV4,
            (IpAddr::V4(_), None) => Self::IPV4,
            (IpAddr::V6(_), Some(_)) => Self::UDP_IPV6,
            (IpAddr::V6(_), None) => Self::IPV6,
        };
        let mut v = vec![flags, 0];
        match self.address {
            IpAddr::V4(a) => v.extend_from_slice(&a.octets()),
            IpAddr::V6(a) => v.extend_from_slice(&a.octets()),
        }
        if let Some(p) = self.port {
            v.extend_from_slice(&p.to_be_bytes());
        }
        Ie::new(t::OUTER_HEADER_CREATION, v)
    }

    /// The N6 tunnel an Outer Header Creation asks for; `None` if it asks
    /// for GTP-U ([`OuterHeaderCreation`]). IP-in-IPv6 is not supported.
    pub fn from_ie(ie: &Ie) -> Result<Option<Self>, Error> {
        let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
        let flags = *o.first().ok_or(Error::Truncated)?;
        if flags & (OuterHeaderCreation::GTPU_UDP_IPV4 | OuterHeaderCreation::GTPU_UDP_IPV6) != 0 {
            return Ok(None);
        }
        if flags & Self::IPV6 != 0 {
            return Err(Error::Invalid("IP-in-IPv6 N6 tunnels are not supported"));
        }
        let (address, at) = if flags & (Self::UDP_IPV4 | Self::IPV4) != 0 {
            let a: [u8; 4] = o.get(2..6).ok_or(Error::Truncated)?.try_into().expect("4");
            (IpAddr::V4(Ipv4Addr::from(a)), 6)
        } else if flags & Self::UDP_IPV6 != 0 {
            let a: [u8; 16] = o.get(2..18).ok_or(Error::Truncated)?.try_into().expect("16");
            (IpAddr::V6(Ipv6Addr::from(a)), 18)
        } else {
            return Err(Error::Invalid("an outer header this UP function cannot create"));
        };
        let port = if flags & (Self::UDP_IPV4 | Self::UDP_IPV6) != 0 {
            let p: [u8; 2] = o.get(at..at + 2).ok_or(Error::Truncated)?.try_into().expect("2");
            Some(u16::from_be_bytes(p))
        } else {
            None
        };
        Ok(Some(N6Tunnel { address, port }))
    }
}

/// MBR (TS 29.244 §8.2.8): uplink and downlink maximum bit rates, in
/// kbit/s, five octets each.
pub fn mbr(uplink_kbps: u64, downlink_kbps: u64) -> Ie {
    let mut v = Vec::with_capacity(10);
    v.extend_from_slice(&uplink_kbps.min(0xff_ffff_ffff).to_be_bytes()[3..]);
    v.extend_from_slice(&downlink_kbps.min(0xff_ffff_ffff).to_be_bytes()[3..]);
    Ie::new(t::MBR, v)
}

/// Read an MBR: (uplink, downlink) in kbit/s.
pub fn read_mbr(ie: &Ie) -> Result<(u64, u64), Error> {
    let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
    if o.len() < 10 {
        return Err(Error::Invalid("short MBR"));
    }
    let five = |b: &[u8]| b.iter().fold(0u64, |acc, x| acc << 8 | u64::from(*x));
    Ok((five(&o[0..5]), five(&o[5..10])))
}

/// GBR (TS 29.244 §8.2.9): uplink and downlink guaranteed bit rates, in
/// kbit/s, laid out as an MBR.
pub fn gbr(uplink_kbps: u64, downlink_kbps: u64) -> Ie {
    let mut ie = mbr(uplink_kbps, downlink_kbps);
    ie.ty = t::GBR;
    ie
}

/// SDF Filter (TS 29.244 §8.2.5) with a Flow Description (FD) only.
pub fn sdf_filter(flow_description: &str) -> Ie {
    let fd = flow_description.as_bytes();
    let mut v = vec![0x01, 0];
    v.extend_from_slice(&(fd.len().min(usize::from(u16::MAX)) as u16).to_be_bytes());
    v.extend_from_slice(fd);
    Ie::new(t::SDF_FILTER, v)
}

/// The Flow Description of an SDF Filter, if it has one.
pub fn read_sdf_filter(ie: &Ie) -> Result<Option<String>, Error> {
    let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
    if o.len() < 2 {
        return Err(Error::Invalid("short SDF Filter"));
    }
    if o[0] & 0x01 == 0 {
        return Ok(None);
    }
    let len = usize::from(u16::from_be_bytes([
        *o.get(2).ok_or(Error::Invalid("short SDF Filter"))?,
        *o.get(3).ok_or(Error::Invalid("short SDF Filter"))?,
    ]));
    let fd = o.get(4..4 + len).ok_or(Error::Invalid("short Flow Description"))?;
    String::from_utf8(fd.to_vec())
        .map(Some)
        .map_err(|_| Error::Invalid("Flow Description is not text"))
}

/// A framed route (TS 23.501 §5.6.14): a network behind the UE, routed
/// through the session. Its host bits are zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FramedRoute {
    pub network: IpAddr,
    pub len: u8,
}

impl FramedRoute {
    /// The route to `address/len`, its host bits cleared; `None` if `len`
    /// is too long for the family.
    pub fn new(address: IpAddr, len: u8) -> Option<Self> {
        let network = match address {
            IpAddr::V4(a) if len <= 32 => IpAddr::V4(Ipv4Addr::from(
                u32::from(a) & u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0),
            )),
            IpAddr::V6(a) if len <= 128 => IpAddr::V6(Ipv6Addr::from(
                u128::from(a) & u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0),
            )),
            _ => return None,
        };
        Some(FramedRoute { network, len })
    }

    /// `address/len` (TS 29.571 Ipv4AddrMask, Ipv6Prefix); an address
    /// alone is a host route.
    pub fn parse(s: &str) -> Option<Self> {
        let (a, len) = match s.split_once('/') {
            Some((a, l)) => (a.parse::<IpAddr>().ok()?, l.parse().ok()?),
            None => {
                let a: IpAddr = s.parse().ok()?;
                (a, if a.is_ipv4() { 32 } else { 128 })
            }
        };
        FramedRoute::new(a, len)
    }

    /// Whether `address` is in the route's network.
    pub fn contains(&self, address: IpAddr) -> bool {
        address.is_ipv4() == self.network.is_ipv4()
            && FramedRoute::new(address, self.len).is_some_and(|r| r.network == self.network)
    }

    /// Framed-Route (§8.2.109) or Framed-IPv6-Route (§8.2.111): RADIUS's
    /// text (RFC 2865 §5.22, RFC 3162 §2.5), the prefix, then the gateway
    /// (unspecified: the UE's own address) and a metric.
    pub fn to_ie(&self) -> Ie {
        let (ty, gateway) = match self.network {
            IpAddr::V4(_) => (t::FRAMED_ROUTE, "0.0.0.0"),
            IpAddr::V6(_) => (t::FRAMED_IPV6_ROUTE, "::"),
        };
        Ie::new(ty, format!("{self} {gateway} 1").into_bytes())
    }

    /// The route of a Framed-Route or Framed-IPv6-Route IE: its prefix,
    /// of the family the IE's type says. The gateway and metrics are not
    /// read: the route goes to the session whatever they are.
    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
        let text = std::str::from_utf8(o).map_err(|_| Error::Invalid("framed route is not text"))?;
        let route = text
            .split_ascii_whitespace()
            .next()
            .and_then(FramedRoute::parse)
            .ok_or(Error::Invalid("framed route prefix"))?;
        if route.network.is_ipv4() != (ie.ty == t::FRAMED_ROUTE) {
            return Err(Error::Invalid("framed route of the other IP version"));
        }
        Ok(route)
    }
}

impl std::fmt::Display for FramedRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.len)
    }
}

/// CP Function Features (§8.2.58), octet 5: LOAD (load control) and OVRL
/// (overload control).
pub mod cp_function_features {
    pub const LOAD: u8 = 0x01;
    pub const OVRL: u8 = 0x02;
}

/// Load Control Information (§7.5.3.3, Table 7.5.3.3-1): a sequence
/// number, newer for newer information, and the load metric, 0 to 100.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadControl {
    pub sequence: u32,
    pub metric: u8,
}

impl LoadControl {
    pub fn to_ie(&self) -> Ie {
        Ie::grouped(
            t::LOAD_CONTROL_INFORMATION,
            vec![
                Ie::new(t::SEQUENCE_NUMBER, self.sequence.to_be_bytes().to_vec()),
                Ie::new(t::METRIC, vec![self.metric.min(100)]),
            ],
        )
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        Ok(LoadControl {
            sequence: read_uint(
                ie.child(t::SEQUENCE_NUMBER)
                    .ok_or(Error::Invalid("no Sequence Number"))?,
            )? as u32,
            metric: (read_uint(ie.child(t::METRIC).ok_or(Error::Invalid("no Metric"))?)? as u8).min(100),
        })
    }
}

/// Overload Control Information (§7.5.3.4, Table 7.5.3.4-1): a sequence
/// number, the reduction metric (the percentage of traffic to shed, 0 to
/// 100), how long it holds (the Timer, §8.2.35; `None` for ever), and
/// OCI Flags' AOCI (§8.2.74: it is the sender node's overload).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverloadControl {
    pub sequence: u32,
    pub metric: u8,
    pub period: Option<u32>,
    pub aoci: bool,
}

impl OverloadControl {
    pub fn to_ie(&self) -> Ie {
        let mut ies = vec![
            Ie::new(t::SEQUENCE_NUMBER, self.sequence.to_be_bytes().to_vec()),
            Ie::new(t::METRIC, vec![self.metric.min(100)]),
            match self.period {
                Some(s) => timer(t::TIMER, s),
                None => Ie::new(t::TIMER, vec![0xe0]),
            },
        ];
        if self.aoci {
            ies.push(Ie::new(t::OCI_FLAGS, vec![0x01]));
        }
        Ie::grouped(t::OVERLOAD_CONTROL_INFORMATION, ies)
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let octet = |ty: u16, what: &'static str| -> Result<u8, Error> {
            ie.child(ty)
                .and_then(|c| c.octets())
                .and_then(|o| o.first().copied())
                .ok_or(Error::Invalid(what))
        };
        Ok(OverloadControl {
            sequence: read_uint(
                ie.child(t::SEQUENCE_NUMBER)
                    .ok_or(Error::Invalid("no Sequence Number"))?,
            )? as u32,
            metric: octet(t::METRIC, "no Metric")?.min(100),
            period: read_timer(ie.child(t::TIMER).ok_or(Error::Invalid("no Timer"))?)?,
            aoci: octet(t::OCI_FLAGS, "").is_ok_and(|f| f & 0x01 != 0),
        })
    }
}

/// The addresses of an IE with V6 (bit 1) and V4 (bit 2) flags, then the
/// IPv4 address and the IPv6 address: Alternative SMF IP Address
/// (§8.2.163), CP IP Address (§8.2.184) and the like.
pub fn read_addresses(ie: &Ie) -> Result<Vec<IpAddr>, Error> {
    let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
    let flags = *o.first().ok_or(Error::Truncated)?;
    let mut out = Vec::new();
    let mut at = 1;
    if flags & 0x02 != 0 {
        let a: [u8; 4] = o.get(at..at + 4).ok_or(Error::Truncated)?.try_into().expect("4");
        out.push(IpAddr::V4(Ipv4Addr::from(a)));
        at += 4;
    }
    if flags & 0x01 != 0 {
        let a: [u8; 16] = o.get(at..at + 16).ok_or(Error::Truncated)?.try_into().expect("16");
        out.push(IpAddr::V6(Ipv6Addr::from(a)));
    }
    if out.is_empty() {
        return Err(Error::Invalid("no address"));
    }
    Ok(out)
}

/// An IE of type `ty` with the V6 and V4 flags and `addresses` (at most
/// one of each family), as [`read_addresses`] reads it.
pub fn addresses(ty: u16, addresses: &[IpAddr]) -> Ie {
    let mut v = vec![0u8];
    if let Some(a) = addresses.iter().find_map(|a| match a {
        IpAddr::V4(a) => Some(a),
        IpAddr::V6(_) => None,
    }) {
        v[0] |= 0x02;
        v.extend_from_slice(&a.octets());
    }
    if let Some(a) = addresses.iter().find_map(|a| match a {
        IpAddr::V6(a) => Some(a),
        IpAddr::V4(_) => None,
    }) {
        v[0] |= 0x01;
        v.extend_from_slice(&a.octets());
    }
    Ie::new(ty, v)
}

/// Measurement Method (TS 29.244 §8.2.40): DURAT and VOLUM.
pub const MEASUREMENT_METHOD_DURAT: u8 = 0x01;
pub const MEASUREMENT_METHOD_VOLUM: u8 = 0x02;

/// Reporting Triggers (§8.2.19) and Usage Report Trigger (§8.2.41), as a
/// 24-bit set: octet 5 in the low byte, then octets 6 and 7.
pub mod report_trigger {
    pub const PERIO: u32 = 0x00_0001;
    pub const VOLTH: u32 = 0x00_0002;
    pub const TIMTH: u32 = 0x00_0004;
    /// Quota holding time.
    pub const QUHTI: u32 = 0x00_0008;
    /// Start and stop of traffic.
    pub const START: u32 = 0x00_0010;
    pub const STOPT: u32 = 0x00_0020;
    /// Linked usage reporting, in Reporting Triggers (octet 5, bit 8); in a
    /// Usage Report Trigger it is [`LIUSA`].
    pub const LIUSA_REPORTING: u32 = 0x00_0080;
    pub const TIMQU: u32 = 0x00_0200;
    /// Linked usage reporting, in a Usage Report Trigger (octet 6, bit 3).
    pub const LIUSA: u32 = 0x00_0400;
    /// Immediate report: an answer to a query (Usage Report Trigger octet
    /// 5, bit 8).
    pub const IMMER: u32 = 0x00_0080;
    /// Volume quota (Reporting Triggers and Usage Report Trigger, octet 6,
    /// bit 1).
    pub const VOLQU: u32 = 0x00_0100;
    /// Termination report (Usage Report Trigger octet 6, bit 4).
    pub const TERMR: u32 = 0x00_0800;
    /// MAC addresses reporting, in Reporting Triggers (octet 6, bit 4); in
    /// a Usage Report Trigger it is [`MACAR`].
    pub const MACAR_REPORTING: u32 = 0x00_0800;
    /// MAC addresses reporting, in a Usage Report Trigger (octet 6, bit 7).
    pub const MACAR: u32 = 0x00_4000;
}

/// A Volume Quota (TS 29.244 §8.2.50) or Volume Threshold (§8.2.13):
/// octets in total, uplink and downlink, each if given.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Volume {
    pub total: Option<u64>,
    pub uplink: Option<u64>,
    pub downlink: Option<u64>,
}

impl Volume {
    /// As an IE of type `ty` (Volume Quota or Volume Threshold).
    pub fn to_ie(&self, ty: u16) -> Ie {
        let mut v = vec![0u8];
        for (bit, value) in [(0x01, self.total), (0x02, self.uplink), (0x04, self.downlink)] {
            if let Some(x) = value {
                v[0] |= bit;
                v.extend_from_slice(&x.to_be_bytes());
            }
        }
        Ie::new(ty, v)
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
        let flags = *o.first().ok_or(Error::Invalid("empty volume"))?;
        let mut at = 1;
        let mut next = |bit: u8| -> Result<Option<u64>, Error> {
            if flags & bit == 0 {
                return Ok(None);
            }
            let x: [u8; 8] = o
                .get(at..at + 8)
                .and_then(|b| b.try_into().ok())
                .ok_or(Error::Invalid("short volume"))?;
            at += 8;
            Ok(Some(u64::from_be_bytes(x)))
        };
        Ok(Volume {
            total: next(0x01)?,
            uplink: next(0x02)?,
            downlink: next(0x04)?,
        })
    }

    /// Whether `uplink` and `downlink` octets reach any of its volumes.
    pub fn reached(&self, uplink: u64, downlink: u64) -> bool {
        self.total.is_some_and(|t| uplink + downlink >= t)
            || self.uplink.is_some_and(|u| uplink >= u)
            || self.downlink.is_some_and(|d| downlink >= d)
    }
}

/// Volume Quota (TS 29.244 §8.2.50) with a total volume (TOVOL), in octets.
pub fn volume_quota(total_octets: u64) -> Ie {
    let mut v = vec![0x01];
    v.extend_from_slice(&total_octets.to_be_bytes());
    Ie::new(t::VOLUME_QUOTA, v)
}

/// The total volume of a Volume Quota, if it has one.
pub fn read_volume_quota(ie: &Ie) -> Result<Option<u64>, Error> {
    let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
    let flags = *o.first().ok_or(Error::Invalid("empty Volume Quota"))?;
    if flags & 0x01 == 0 {
        return Ok(None);
    }
    let total: [u8; 8] = o
        .get(1..9)
        .and_then(|b| b.try_into().ok())
        .ok_or(Error::Invalid("short Volume Quota"))?;
    Ok(Some(u64::from_be_bytes(total)))
}

pub fn urr_id(id: u32) -> Ie {
    uint(t::URR_ID, id.into(), 4)
}

pub fn measurement_method(flags: u8) -> Ie {
    Ie::new(t::MEASUREMENT_METHOD, vec![flags])
}

pub fn reporting_triggers(triggers: u32) -> Ie {
    Ie::new(t::REPORTING_TRIGGERS, triggers.to_le_bytes()[..3].to_vec())
}

pub fn usage_report_trigger(triggers: u32) -> Ie {
    Ie::new(t::USAGE_REPORT_TRIGGER, triggers.to_le_bytes()[..3].to_vec())
}

/// Read a trigger set (Reporting Triggers or Usage Report Trigger), of 2 or
/// 3 octets.
pub fn read_triggers(ie: &Ie) -> Result<u32, Error> {
    let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
    if o.is_empty() {
        return Err(Error::Invalid("empty trigger set"));
    }
    Ok(o.iter()
        .take(3)
        .enumerate()
        .fold(0, |acc, (i, b)| acc | u32::from(*b) << (8 * i)))
}

/// Measurement Period (§8.2.42), seconds.
pub fn measurement_period(seconds: u32) -> Ie {
    uint(t::MEASUREMENT_PERIOD, seconds.into(), 4)
}

/// Start Time (§8.2.79) and End Time (§8.2.80): NTP seconds.
pub fn start_time(ntp_seconds: u32) -> Ie {
    uint(t::START_TIME, ntp_seconds.into(), 4)
}

pub fn end_time(ntp_seconds: u32) -> Ie {
    uint(t::END_TIME, ntp_seconds.into(), 4)
}

/// UR-SEQN (§8.2.77).
pub fn ur_seqn(n: u32) -> Ie {
    uint(t::UR_SEQN, n.into(), 4)
}

/// Volume Measurement (§8.2.44): octets and packets, total and per
/// direction. All six are sent; a reader takes what is present.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VolumeMeasurement {
    pub uplink_octets: u64,
    pub downlink_octets: u64,
    pub uplink_packets: u64,
    pub downlink_packets: u64,
}

impl VolumeMeasurement {
    const TOVOL: u8 = 0x01;
    const ULVOL: u8 = 0x02;
    const DLVOL: u8 = 0x04;
    const TONOP: u8 = 0x08;
    const ULNOP: u8 = 0x10;
    const DLNOP: u8 = 0x20;

    pub fn to_ie(&self) -> Ie {
        let mut v = vec![0x3f];
        for x in [
            self.uplink_octets + self.downlink_octets,
            self.uplink_octets,
            self.downlink_octets,
            self.uplink_packets + self.downlink_packets,
            self.uplink_packets,
            self.downlink_packets,
        ] {
            v.extend_from_slice(&x.to_be_bytes());
        }
        Ie::new(t::VOLUME_MEASUREMENT, v)
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
        let (&flags, mut rest) = o.split_first().ok_or(Error::Invalid("empty Volume Measurement"))?;
        let mut next = |present: bool| -> Result<Option<u64>, Error> {
            if !present {
                return Ok(None);
            }
            let (value, tail) = rest
                .split_at_checked(8)
                .ok_or(Error::Invalid("short Volume Measurement"))?;
            rest = tail;
            Ok(Some(u64::from_be_bytes(value.try_into().expect("8 octets"))))
        };
        let _total = next(flags & Self::TOVOL != 0)?;
        let uplink_octets = next(flags & Self::ULVOL != 0)?.unwrap_or(0);
        let downlink_octets = next(flags & Self::DLVOL != 0)?.unwrap_or(0);
        let _total_packets = next(flags & Self::TONOP != 0)?;
        let uplink_packets = next(flags & Self::ULNOP != 0)?.unwrap_or(0);
        let downlink_packets = next(flags & Self::DLNOP != 0)?.unwrap_or(0);
        Ok(VolumeMeasurement {
            uplink_octets,
            downlink_octets,
            uplink_packets,
            downlink_packets,
        })
    }
}

/// A time unit of a Packet Rate (TS 29.244 Table 8.2.63.1): minute, 6
/// minutes, hour, day or week; other values are read as minute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeUnit {
    Minute = 0,
    SixMinutes = 1,
    Hour = 2,
    Day = 3,
    Week = 4,
}

impl TimeUnit {
    fn from_bits(o: u8) -> TimeUnit {
        match o & 0x07 {
            1 => TimeUnit::SixMinutes,
            2 => TimeUnit::Hour,
            3 => TimeUnit::Day,
            4 => TimeUnit::Week,
            _ => TimeUnit::Minute,
        }
    }

    /// Its length in seconds.
    pub fn seconds(self) -> u64 {
        match self {
            TimeUnit::Minute => 60,
            TimeUnit::SixMinutes => 360,
            TimeUnit::Hour => 3600,
            TimeUnit::Day => 86_400,
            TimeUnit::Week => 604_800,
        }
    }
}

/// A packet rate limit: at most `max` packets per `unit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    pub unit: TimeUnit,
    pub max: u16,
}

/// Packet Rate (TS 29.244 §8.2.63): the uplink and downlink packet rates
/// to enforce, and the additional rates for exception reports (APRC).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PacketRate {
    pub uplink: Option<Rate>,
    pub downlink: Option<Rate>,
    pub additional_uplink: Option<Rate>,
    pub additional_downlink: Option<Rate>,
}

impl PacketRate {
    const ULPR: u8 = 0x01;
    const DLPR: u8 = 0x02;
    const APRC: u8 = 0x04;

    pub fn to_ie(&self) -> Ie {
        let additional = self.additional_uplink.is_some() || self.additional_downlink.is_some();
        let mut v = vec![
            if self.uplink.is_some() { Self::ULPR } else { 0 }
                | if self.downlink.is_some() { Self::DLPR } else { 0 }
                | if additional { Self::APRC } else { 0 },
        ];
        let mut push = |r: Option<Rate>| {
            if let Some(r) = r {
                v.push(r.unit as u8);
                v.extend_from_slice(&r.max.to_be_bytes());
            }
        };
        push(self.uplink);
        push(self.downlink);
        if additional {
            // Present as ULPR and DLPR say: none given is 0 packets more.
            let none = Rate {
                unit: TimeUnit::Minute,
                max: 0,
            };
            push(self.uplink.map(|_| self.additional_uplink.unwrap_or(none)));
            push(self.downlink.map(|_| self.additional_downlink.unwrap_or(none)));
        }
        Ie::new(t::PACKET_RATE, v)
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
        let flags = *o.first().ok_or(Error::Truncated)?;
        let mut at = 1;
        let mut rate = |present: bool| -> Result<Option<Rate>, Error> {
            if !present {
                return Ok(None);
            }
            let r = o.get(at..at + 3).ok_or(Error::Truncated)?;
            at += 3;
            Ok(Some(Rate {
                unit: TimeUnit::from_bits(r[0]),
                max: u16::from_be_bytes([r[1], r[2]]),
            }))
        };
        let (ul, dl, aprc) = (
            flags & Self::ULPR != 0,
            flags & Self::DLPR != 0,
            flags & Self::APRC != 0,
        );
        Ok(PacketRate {
            uplink: rate(ul)?,
            downlink: rate(dl)?,
            additional_uplink: rate(aprc && ul)?,
            additional_downlink: rate(aprc && dl)?,
        })
    }
}

/// Packet Rate Status (TS 29.244 §8.2.139): the packets still allowed,
/// and until when (an NTP timestamp, seconds and a fraction since 1900).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PacketRateStatus {
    pub uplink: Option<u16>,
    pub additional_uplink: Option<u16>,
    pub downlink: Option<u16>,
    pub additional_downlink: Option<u16>,
    pub validity_time: u64,
}

impl PacketRateStatus {
    const UL: u8 = 0x01;
    const DL: u8 = 0x02;
    const APR: u8 = 0x04;

    pub fn to_ie(&self) -> Ie {
        let additional = self.additional_uplink.is_some() || self.additional_downlink.is_some();
        let mut v = vec![
            if self.uplink.is_some() { Self::UL } else { 0 }
                | if self.downlink.is_some() { Self::DL } else { 0 }
                | if additional { Self::APR } else { 0 },
        ];
        let ul = self.uplink.is_some();
        let dl = self.downlink.is_some();
        for (n, present) in [
            (self.uplink, ul),
            (self.additional_uplink, ul && additional),
            (self.downlink, dl),
            (self.additional_downlink, dl && additional),
        ] {
            if present {
                v.extend_from_slice(&n.unwrap_or(0).to_be_bytes());
            }
        }
        if ul || dl {
            v.extend_from_slice(&self.validity_time.to_be_bytes());
        }
        Ie::new(t::PACKET_RATE_STATUS, v)
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
        let flags = *o.first().ok_or(Error::Truncated)?;
        let (ul, dl, apr) = (flags & Self::UL != 0, flags & Self::DL != 0, flags & Self::APR != 0);
        let mut at = 1;
        let mut take = |present: bool| -> Result<Option<u16>, Error> {
            if !present {
                return Ok(None);
            }
            let n = o.get(at..at + 2).ok_or(Error::Truncated)?;
            at += 2;
            Ok(Some(u16::from_be_bytes([n[0], n[1]])))
        };
        let uplink = take(ul)?;
        let additional_uplink = take(ul && apr)?;
        let downlink = take(dl)?;
        let additional_downlink = take(dl && apr)?;
        let validity_time = if ul || dl {
            let t: [u8; 8] = o.get(at..at + 8).ok_or(Error::Truncated)?.try_into().expect("8");
            u64::from_be_bytes(t)
        } else {
            0
        };
        Ok(PacketRateStatus {
            uplink,
            additional_uplink,
            downlink,
            additional_downlink,
            validity_time,
        })
    }
}

/// QER Control Indications (TS 29.244 §8.2.174): RCSR, report the rate
/// control status when the session is released.
pub fn qer_control_indications(rcsr: bool) -> Ie {
    Ie::new(t::QER_CONTROL_INDICATIONS, vec![u8::from(rcsr)])
}

/// Whether QER Control Indications have RCSR.
pub fn read_rcsr(ie: &Ie) -> bool {
    ie.octets().and_then(|o| o.first()).is_some_and(|o| o & 0x01 != 0)
}

/// SRR ID (TS 29.244 §8.2.151).
pub fn srr_id(id: u8) -> Ie {
    Ie::new(t::SRR_ID, vec![id])
}

/// Requested QoS Monitoring (§8.2.167): what to measure, octet 5 and the
/// available bitrate bits of octet 6 as the high byte.
pub mod requested_qos {
    pub const DLPD: u16 = 0x01;
    pub const ULPD: u16 = 0x02;
    pub const RPPD: u16 = 0x04;
    pub const GTPUPM: u16 = 0x08;
    pub const DLCI: u16 = 0x10;
    pub const ULCI: u16 = 0x20;
    pub const DLDR: u16 = 0x40;
    pub const ULDR: u16 = 0x80;
    pub const DLAB: u16 = 0x100;
    pub const ULAB: u16 = 0x200;
}

/// Five octets of kbit/s, as in an MBR or a data rate field.
fn rate40(kbps: u64) -> [u8; 5] {
    let b = kbps.min(0xff_ffff_ffff).to_be_bytes();
    [b[3], b[4], b[5], b[6], b[7]]
}

/// Reads `n` octets big-endian at `*at`, moving past them.
fn take(o: &[u8], at: &mut usize, n: usize) -> Result<u64, Error> {
    let v = o.get(*at..*at + n).ok_or(Error::Invalid("short IE"))?;
    *at += n;
    Ok(v.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b)))
}

/// QoS Monitoring per QoS flow Control Information (§7.5.2.9-3): the QoS
/// flows, what to measure, and when to report it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QosMonitoringControl {
    pub qfis: Vec<u8>,
    /// [`requested_qos`] flags.
    pub requested: u16,
    /// Reporting Frequency (§8.2.168): event triggered, periodic.
    pub event_triggered: bool,
    pub periodic: bool,
    /// Packet Delay Thresholds (§8.2.169), ms: DL, UL, round trip.
    pub delay_thresholds: (Option<u32>, Option<u32>, Option<u32>),
    /// Minimum Wait Time (§8.2.170), seconds.
    pub minimum_wait: Option<u32>,
    /// Measurement Period (§8.2.42), seconds.
    pub measurement_period: Option<u32>,
    /// Reporting Thresholds (§8.2.240) for data rate, kbit/s: DL, UL.
    pub rate_thresholds: (Option<u64>, Option<u64>),
    /// Reporting Thresholds for congestion, 0 to 10000: DL, UL.
    pub congestion_thresholds: (Option<u16>, Option<u16>),
}

impl QosMonitoringControl {
    pub fn to_ie(&self) -> Ie {
        let mut ies: Vec<Ie> = self.qfis.iter().map(|q| qfi(*q)).collect();
        let r = self.requested.to_le_bytes();
        ies.push(Ie::new(
            t::REQUESTED_QOS_MONITORING,
            if r[1] == 0 { vec![r[0]] } else { vec![r[0], r[1]] },
        ));
        ies.push(Ie::new(
            t::REPORTING_FREQUENCY,
            vec![u8::from(self.event_triggered) | (u8::from(self.periodic) << 1)],
        ));
        let (dl, ul, rp) = self.delay_thresholds;
        if dl.is_some() || ul.is_some() || rp.is_some() {
            let mut v = vec![u8::from(dl.is_some()) | (u8::from(ul.is_some()) << 1) | (u8::from(rp.is_some()) << 2)];
            for d in [dl, ul, rp].into_iter().flatten() {
                v.extend_from_slice(&d.to_be_bytes());
            }
            ies.push(Ie::new(t::PACKET_DELAY_THRESHOLDS, v));
        }
        if let Some(w) = self.minimum_wait {
            ies.push(uint(t::MINIMUM_WAIT_TIME, w.into(), 4));
        }
        if let Some(p) = self.measurement_period {
            ies.push(measurement_period(p));
        }
        let (dlci, ulci) = self.congestion_thresholds;
        let (dldr, uldr) = self.rate_thresholds;
        if dlci.is_some() || ulci.is_some() || dldr.is_some() || uldr.is_some() {
            let mut v = vec![
                u8::from(dlci.is_some())
                    | (u8::from(ulci.is_some()) << 1)
                    | (u8::from(dldr.is_some()) << 2)
                    | (u8::from(uldr.is_some()) << 3),
            ];
            for c in [dlci, ulci].into_iter().flatten() {
                v.extend_from_slice(&c.to_be_bytes());
            }
            for r in [dldr, uldr].into_iter().flatten() {
                v.extend_from_slice(&rate40(r));
            }
            ies.push(Ie::new(t::REPORTING_THRESHOLDS, v));
        }
        Ie::grouped(t::QOS_MONITORING_PER_QOS_FLOW_CONTROL_INFORMATION, ies)
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let octets = |ty: u16| ie.child(ty).and_then(Ie::octets);
        let mut c = QosMonitoringControl {
            qfis: ie
                .all(t::QFI)
                .map(|q| read_uint(q).map(|v| (v & 0x3f) as u8))
                .collect::<Result<_, _>>()?,
            ..Default::default()
        };
        let r = octets(t::REQUESTED_QOS_MONITORING).ok_or(Error::Invalid("no Requested QoS Monitoring"))?;
        c.requested = u16::from(*r.first().ok_or(Error::Invalid("short IE"))?)
            | (u16::from(r.get(1).copied().unwrap_or(0) & 0x03) << 8);
        let f = octets(t::REPORTING_FREQUENCY)
            .and_then(|o| o.first().copied())
            .unwrap_or(0);
        c.event_triggered = f & 0x01 != 0;
        c.periodic = f & 0x02 != 0;
        if let Some(o) = octets(t::PACKET_DELAY_THRESHOLDS) {
            let flags = *o.first().ok_or(Error::Invalid("short IE"))?;
            let mut at = 1;
            let mut next = |bit: u8| -> Result<Option<u32>, Error> {
                Ok(if flags & bit != 0 {
                    Some(take(o, &mut at, 4)? as u32)
                } else {
                    None
                })
            };
            c.delay_thresholds = (next(0x01)?, next(0x02)?, next(0x04)?);
        }
        if let Some(w) = ie.child(t::MINIMUM_WAIT_TIME) {
            c.minimum_wait = Some(read_uint(w)? as u32);
        }
        if let Some(p) = ie.child(t::MEASUREMENT_PERIOD) {
            c.measurement_period = Some(read_uint(p)? as u32);
        }
        if let Some(o) = octets(t::REPORTING_THRESHOLDS) {
            let flags = *o.first().ok_or(Error::Invalid("short IE"))?;
            let mut at = 1;
            let dlci = if flags & 0x01 != 0 {
                Some(take(o, &mut at, 2)? as u16)
            } else {
                None
            };
            let ulci = if flags & 0x02 != 0 {
                Some(take(o, &mut at, 2)? as u16)
            } else {
                None
            };
            let dldr = if flags & 0x04 != 0 {
                Some(take(o, &mut at, 5)?)
            } else {
                None
            };
            let uldr = if flags & 0x08 != 0 {
                Some(take(o, &mut at, 5)?)
            } else {
                None
            };
            c.congestion_thresholds = (dlci, ulci);
            c.rate_thresholds = (dldr, uldr);
        }
        Ok(c)
    }
}

/// QoS Monitoring Measurement (§8.2.171): packet delays in ms, a delay
/// measurement failure, congestion (0 to 10000) and average data rates in
/// kbit/s.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QosMeasurement {
    pub dl_delay: Option<u32>,
    pub ul_delay: Option<u32>,
    pub rt_delay: Option<u32>,
    pub delay_failure: bool,
    pub dl_congestion: Option<u16>,
    pub ul_congestion: Option<u16>,
    pub dl_rate: Option<u64>,
    pub ul_rate: Option<u64>,
}

impl QosMeasurement {
    pub fn to_ie(&self) -> Ie {
        let flags = u8::from(self.dl_delay.is_some())
            | (u8::from(self.ul_delay.is_some()) << 1)
            | (u8::from(self.rt_delay.is_some()) << 2)
            | (u8::from(self.delay_failure) << 3)
            | (u8::from(self.dl_congestion.is_some()) << 4)
            | (u8::from(self.ul_congestion.is_some()) << 5)
            | (u8::from(self.dl_rate.is_some()) << 6)
            | (u8::from(self.ul_rate.is_some()) << 7);
        let mut v = vec![flags];
        for d in [self.dl_delay, self.ul_delay, self.rt_delay].into_iter().flatten() {
            v.extend_from_slice(&d.to_be_bytes());
        }
        for c in [self.dl_congestion, self.ul_congestion].into_iter().flatten() {
            v.extend_from_slice(&c.to_be_bytes());
        }
        for r in [self.dl_rate, self.ul_rate].into_iter().flatten() {
            v.extend_from_slice(&rate40(r));
        }
        Ie::new(t::QOS_MONITORING_MEASUREMENT, v)
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
        let flags = *o.first().ok_or(Error::Invalid("short IE"))?;
        let mut at = 1;
        let mut m = QosMeasurement {
            delay_failure: flags & 0x08 != 0,
            ..Default::default()
        };
        let on = |bit: u8| flags & bit != 0;
        if on(0x01) {
            m.dl_delay = Some(take(o, &mut at, 4)? as u32);
        }
        if on(0x02) {
            m.ul_delay = Some(take(o, &mut at, 4)? as u32);
        }
        if on(0x04) {
            m.rt_delay = Some(take(o, &mut at, 4)? as u32);
        }
        if on(0x10) {
            m.dl_congestion = Some(take(o, &mut at, 2)? as u16);
        }
        if on(0x20) {
            m.ul_congestion = Some(take(o, &mut at, 2)? as u16);
        }
        if on(0x40) {
            m.dl_rate = Some(take(o, &mut at, 5)?);
        }
        if on(0x80) {
            m.ul_rate = Some(take(o, &mut at, 5)?);
        }
        Ok(m)
    }
}

/// A QoS Monitoring Report (§7.5.8.6-3): the flow, its measurement, when
/// the report was made and when its measurement started (NTP seconds).
pub fn qos_monitoring_report(qfi_value: u8, measurement: QosMeasurement, time: u32, start: Option<u32>) -> Ie {
    let mut ies = vec![qfi(qfi_value), measurement.to_ie(), uint(t::TIME_STAMP, time.into(), 4)];
    ies.extend(start.map(start_time));
    Ie::grouped(t::QOS_MONITORING_REPORT, ies)
}

/// Redirect Address Types (TS 29.244 §8.2.20).
pub mod redirect_address_type {
    pub const IPV4: u8 = 0;
    pub const IPV6: u8 = 1;
    pub const URL: u8 = 2;
    pub const SIP_URI: u8 = 3;
    pub const IPV4_AND_IPV6: u8 = 4;
    pub const PORT: u8 = 5;
    pub const IPV4_AND_PORT: u8 = 6;
    pub const IPV6_AND_PORT: u8 = 7;
    pub const IPV4_AND_IPV6_AND_PORT: u8 = 8;
}

/// Redirect Information (TS 29.244 §8.2.20): where traffic is redirected
/// (traffic redirection, §5.4.7). Addresses as UTF-8 strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectInformation {
    pub address_type: u8,
    pub address: String,
    /// The IPv6 address of "IPv4 and IPv6 addresses".
    pub other: Option<String>,
    pub port: Option<u16>,
}

impl RedirectInformation {
    pub fn to_ie(&self) -> Ie {
        let mut v = vec![self.address_type & 0x0f];
        let address = &self.address.as_bytes()[..self.address.len().min(0xffff)];
        v.extend_from_slice(&(address.len() as u16).to_be_bytes());
        v.extend_from_slice(address);
        if let Some(o) = &self.other {
            let o = &o.as_bytes()[..o.len().min(0xffff)];
            v.extend_from_slice(&(o.len() as u16).to_be_bytes());
            v.extend_from_slice(o);
        }
        if let Some(p) = self.port {
            v.extend_from_slice(&p.to_be_bytes());
        }
        Ie::new(t::REDIRECT_INFORMATION, v)
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        use redirect_address_type as ty;
        let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
        let address_type = *o.first().ok_or(Error::Truncated)? & 0x0f;
        let mut at = 1;
        let string = |at: &mut usize| -> Result<String, Error> {
            let len: [u8; 2] = o.get(*at..*at + 2).ok_or(Error::Truncated)?.try_into().expect("2");
            let len = usize::from(u16::from_be_bytes(len));
            let s = o.get(*at + 2..*at + 2 + len).ok_or(Error::Truncated)?;
            *at += 2 + len;
            String::from_utf8(s.to_vec()).map_err(|_| Error::Invalid("redirect address not UTF-8"))
        };
        let address = string(&mut at)?;
        let other = match address_type {
            ty::IPV4_AND_IPV6 | ty::IPV4_AND_IPV6_AND_PORT => Some(string(&mut at)?),
            _ => None,
        };
        let port = match address_type {
            ty::PORT | ty::IPV4_AND_PORT | ty::IPV6_AND_PORT | ty::IPV4_AND_IPV6_AND_PORT => {
                let p: [u8; 2] = o.get(at..at + 2).ok_or(Error::Truncated)?.try_into().expect("2");
                Some(u16::from_be_bytes(p))
            }
            _ => None,
        };
        Ok(RedirectInformation {
            address_type,
            address,
            other,
            port,
        })
    }
}

/// Forwarding Policy (§8.2.23): the identifier of a policy configured in
/// the UP function.
pub fn forwarding_policy(id: &str) -> Ie {
    let id = &id.as_bytes()[..id.len().min(255)];
    let mut v = vec![id.len() as u8];
    v.extend_from_slice(id);
    Ie::new(t::FORWARDING_POLICY, v)
}

/// The identifier of a Forwarding Policy.
pub fn read_forwarding_policy(ie: &Ie) -> Result<String, Error> {
    let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
    let len = usize::from(*o.first().ok_or(Error::Truncated)?);
    let id = o.get(1..1 + len).ok_or(Error::Truncated)?;
    String::from_utf8(id.to_vec()).map_err(|_| Error::Invalid("Forwarding Policy Identifier is not text"))
}

/// Timer (§8.2.35) of `seconds`, rounded up in the finest unit that
/// holds it in 5 bits; 0 stops the timer.
pub fn timer(ty: u16, seconds: u32) -> Ie {
    let units: [(u8, u32); 5] = [(0, 2), (1, 60), (2, 600), (3, 3600), (4, 36_000)];
    let octet = units
        .iter()
        .find(|(_, unit)| seconds.div_ceil(*unit) <= 31)
        .map_or(0xff, |(code, unit)| (code << 5) | seconds.div_ceil(*unit) as u8);
    Ie::new(ty, vec![octet])
}

/// A Timer's seconds; `None` if it is infinite.
pub fn read_timer(ie: &Ie) -> Result<Option<u32>, Error> {
    let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
    let octet = *o.first().ok_or(Error::Truncated)?;
    let value = u32::from(octet & 0x1f);
    Ok(match octet >> 5 {
        0 => Some(value * 2),
        2 => Some(value * 600),
        3 => Some(value * 3600),
        4 => Some(value * 36_000),
        7 => None,
        // 1, and the spare codes, are minutes.
        _ => Some(value * 60),
    })
}

/// QoS Report Trigger (§8.2.165): periodic, threshold, immediate.
pub mod qos_report_trigger {
    pub const PER: u8 = 0x01;
    pub const THR: u8 = 0x02;
    pub const IRE: u8 = 0x04;
}

/// GTP-U Path Interface Type (§8.2.166).
pub mod path_interface {
    pub const N9: u8 = 0x01;
    pub const N3: u8 = 0x02;
}

/// Node Report Type (§8.2.69) flags.
pub mod node_report_type {
    pub const UPFR: u8 = 0x01;
    pub const UPRR: u8 = 0x02;
    pub const CKDR: u8 = 0x04;
    pub const GPQR: u8 = 0x08;
}

/// Remote GTP-U Peer (§8.2.70): an address, and the network instance
/// towards it. A Destination Interface or Recovery Time Stamp in it is
/// skipped.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RemotePeer {
    pub address: std::net::IpAddr,
    pub network_instance: Option<String>,
}

impl RemotePeer {
    pub fn new(address: impl Into<std::net::IpAddr>) -> Self {
        RemotePeer {
            address: address.into(),
            network_instance: None,
        }
    }

    pub fn to_ie(&self) -> Ie {
        let mut v = vec![0u8];
        match self.address {
            std::net::IpAddr::V4(a) => {
                v[0] |= 0x02;
                v.extend_from_slice(&a.octets());
            }
            std::net::IpAddr::V6(a) => {
                v[0] |= 0x01;
                v.extend_from_slice(&a.octets());
            }
        }
        if let Some(ni) = &self.network_instance {
            v[0] |= 0x08;
            let ni = network_instance(ni);
            let o = ni.octets().unwrap_or_default();
            v.extend_from_slice(&(o.len() as u16).to_be_bytes());
            v.extend_from_slice(o);
        }
        Ie::new(t::REMOTE_GTP_U_PEER, v)
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
        let flags = *o.first().ok_or(Error::Truncated)?;
        let mut at = 1;
        let mut v4 = None;
        let mut v6 = None;
        if flags & 0x02 != 0 {
            let a: [u8; 4] = o.get(at..at + 4).ok_or(Error::Truncated)?.try_into().expect("4");
            v4 = Some(Ipv4Addr::from(a));
            at += 4;
        }
        if flags & 0x01 != 0 {
            let a: [u8; 16] = o.get(at..at + 16).ok_or(Error::Truncated)?.try_into().expect("16");
            v6 = Some(Ipv6Addr::from(a));
            at += 16;
        }
        let address = match (v4, v6) {
            (Some(a), _) => std::net::IpAddr::V4(a),
            (None, Some(a)) => std::net::IpAddr::V6(a),
            (None, None) => return Err(Error::Invalid("Remote GTP-U Peer without an address")),
        };
        let mut field = || -> Result<&[u8], Error> {
            let len = take(o, &mut at, 2)? as usize;
            let value = o.get(at..at + len).ok_or(Error::Truncated)?;
            at += len;
            Ok(value)
        };
        if flags & 0x04 != 0 {
            field()?;
        }
        let network_instance = if flags & 0x08 != 0 {
            Some(read_network_instance(&Ie::new(t::NETWORK_INSTANCE, field()?.to_vec()))?)
        } else {
            None
        };
        Ok(RemotePeer {
            address,
            network_instance,
        })
    }
}

/// Transport Level Marking (§8.2.12) of a DSCP: the ToS octet and its
/// mask.
pub fn transport_level_marking(dscp: u8) -> Ie {
    Ie::new(t::TRANSPORT_LEVEL_MARKING, vec![dscp << 2, 0xfc])
}

/// The DSCP of a Transport Level Marking.
pub fn read_transport_level_marking(ie: &Ie) -> Result<u8, Error> {
    let o = ie.octets().ok_or(Error::Invalid("grouped IE"))?;
    Ok(o.first().ok_or(Error::Truncated)? >> 2)
}

/// GTP-U Path QoS Control Information (§7.4.4.1.3): which GTP-U paths to
/// measure the packet delay of, with which DSCPs, and when to report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PathQosControl {
    pub peers: Vec<RemotePeer>,
    /// [`path_interface`] flags.
    pub interfaces: u8,
    /// [`qos_report_trigger`] flags.
    pub trigger: u8,
    pub dscps: Vec<u8>,
    /// Measurement Period, seconds: the period of periodic reports.
    pub period: Option<u32>,
    /// Thresholds in ms: average, minimum and maximum packet delay.
    pub thresholds: (Option<u32>, Option<u32>, Option<u32>),
    /// Minimum Waiting Time, seconds.
    pub minimum_wait: Option<u32>,
}

impl PathQosControl {
    pub fn to_ie(&self) -> Ie {
        let mut ies: Vec<Ie> = self.peers.iter().map(RemotePeer::to_ie).collect();
        if self.interfaces != 0 {
            ies.push(Ie::new(t::GTP_U_PATH_INTERFACE_TYPE, vec![self.interfaces]));
        }
        ies.push(Ie::new(t::QOS_REPORT_TRIGGER, vec![self.trigger]));
        ies.extend(self.dscps.iter().map(|d| transport_level_marking(*d)));
        ies.extend(self.period.map(measurement_period));
        let (avg, min, max) = self.thresholds;
        ies.extend(avg.map(|d| uint(t::AVERAGE_PACKET_DELAY, d.into(), 4)));
        ies.extend(min.map(|d| uint(t::MINIMUM_PACKET_DELAY, d.into(), 4)));
        ies.extend(max.map(|d| uint(t::MAXIMUM_PACKET_DELAY, d.into(), 4)));
        ies.extend(self.minimum_wait.map(|w| timer(t::TIMER, w)));
        Ie::grouped(t::GTP_U_PATH_QOS_CONTROL_INFORMATION, ies)
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let flags = |ty: u16| {
            ie.child(ty)
                .and_then(Ie::octets)
                .and_then(|o| o.first().copied())
                .unwrap_or(0)
        };
        let delay = |ty: u16| ie.child(ty).map(|d| read_uint(d).map(|v| v as u32)).transpose();
        let c = PathQosControl {
            peers: ie
                .all(t::REMOTE_GTP_U_PEER)
                .map(RemotePeer::from_ie)
                .collect::<Result<_, _>>()?,
            interfaces: flags(t::GTP_U_PATH_INTERFACE_TYPE) & 0x03,
            trigger: match ie.child(t::QOS_REPORT_TRIGGER) {
                Some(_) => flags(t::QOS_REPORT_TRIGGER) & 0x07,
                None => return Err(Error::Invalid("no QoS Report Trigger")),
            },
            dscps: ie
                .all(t::TRANSPORT_LEVEL_MARKING)
                .map(read_transport_level_marking)
                .collect::<Result<_, _>>()?,
            period: delay(t::MEASUREMENT_PERIOD)?,
            thresholds: (
                delay(t::AVERAGE_PACKET_DELAY)?,
                delay(t::MINIMUM_PACKET_DELAY)?,
                delay(t::MAXIMUM_PACKET_DELAY)?,
            ),
            minimum_wait: ie.child(t::TIMER).map(read_timer).transpose()?.flatten(),
        };
        if c.peers.is_empty() && c.interfaces == 0 {
            return Err(Error::Invalid("no Remote GTP-U Peer or GTP-U Path Interface Type"));
        }
        Ok(c)
    }
}

/// QoS Information in a GTP-U Path QoS Report (§7.4.5.1.6): packet delays
/// in ms, with the DSCP the echoes used.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PathQosInformation {
    pub average: u32,
    pub minimum: Option<u32>,
    pub maximum: Option<u32>,
    pub dscp: Option<u8>,
}

/// GTP-U Path QoS Report (§7.4.5.1.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathQosReport {
    pub peer: RemotePeer,
    /// [`path_interface`] flags, if known.
    pub interface: Option<u8>,
    /// [`qos_report_trigger`] flags.
    pub trigger: u8,
    /// When the report was made, and when its measurement started (NTP
    /// seconds).
    pub time: u32,
    pub start: Option<u32>,
    pub information: Vec<PathQosInformation>,
}

impl PathQosReport {
    pub fn to_ie(&self) -> Ie {
        let mut ies = vec![self.peer.to_ie()];
        ies.extend(self.interface.map(|i| Ie::new(t::GTP_U_PATH_INTERFACE_TYPE, vec![i])));
        ies.push(Ie::new(t::QOS_REPORT_TRIGGER, vec![self.trigger]));
        ies.push(uint(t::TIME_STAMP, self.time.into(), 4));
        ies.extend(self.start.map(start_time));
        for i in &self.information {
            let mut info = vec![uint(t::AVERAGE_PACKET_DELAY, i.average.into(), 4)];
            info.extend(i.minimum.map(|d| uint(t::MINIMUM_PACKET_DELAY, d.into(), 4)));
            info.extend(i.maximum.map(|d| uint(t::MAXIMUM_PACKET_DELAY, d.into(), 4)));
            info.extend(i.dscp.map(transport_level_marking));
            ies.push(Ie::grouped(t::QOS_INFORMATION_IN_GTP_U_PATH_QOS_REPORT, info));
        }
        Ie::grouped(t::GTP_U_PATH_QOS_REPORT, ies)
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let uint32 = |ie: &Ie, ty: u16| ie.child(ty).map(|d| read_uint(d).map(|v| v as u32)).transpose();
        let peer = RemotePeer::from_ie(
            ie.child(t::REMOTE_GTP_U_PEER)
                .ok_or(Error::Invalid("no Remote GTP-U Peer"))?,
        )?;
        let first = |ty: u16| ie.child(ty).and_then(Ie::octets).and_then(|o| o.first().copied());
        let mut information = Vec::new();
        for i in ie.all(t::QOS_INFORMATION_IN_GTP_U_PATH_QOS_REPORT) {
            information.push(PathQosInformation {
                average: uint32(i, t::AVERAGE_PACKET_DELAY)?.ok_or(Error::Invalid("no Average Packet Delay"))?,
                minimum: uint32(i, t::MINIMUM_PACKET_DELAY)?,
                maximum: uint32(i, t::MAXIMUM_PACKET_DELAY)?,
                dscp: i
                    .child(t::TRANSPORT_LEVEL_MARKING)
                    .map(read_transport_level_marking)
                    .transpose()?,
            });
        }
        Ok(PathQosReport {
            peer,
            interface: first(t::GTP_U_PATH_INTERFACE_TYPE),
            trigger: first(t::QOS_REPORT_TRIGGER).ok_or(Error::Invalid("no QoS Report Trigger"))?,
            time: uint32(ie, t::TIME_STAMP)?.ok_or(Error::Invalid("no Time Stamp"))?,
            start: uint32(ie, t::START_TIME)?,
            information,
        })
    }
}

/// Redundant Transmission Detection Parameters (TS 29.244 Table
/// 7.5.2.2-5): the second Local F-TEID of an uplink PDR, for the
/// redundant N3/N9 tunnel (§5.24.2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedundantDetection {
    pub fteid: FTeid,
    pub network_instance: Option<String>,
}

impl RedundantDetection {
    pub fn to_ie(&self) -> Ie {
        let mut ies = vec![self.fteid.to_ie()];
        ies.extend(self.network_instance.as_deref().map(network_instance));
        Ie::grouped(t::REDUNDANT_TRANSMISSION_PARAMETERS, ies)
    }

    /// `None` for a null-length IE, which removes the redundant tunnel.
    pub fn from_ie(ie: &Ie) -> Result<Option<Self>, Error> {
        if ie.children().is_empty() {
            return Ok(None);
        }
        let fteid = FTeid::from_ie(
            ie.child(t::F_TEID)
                .ok_or(Error::Invalid("no Local F-TEID for Redundant Transmission"))?,
        )?;
        let network_instance = ie.child(t::NETWORK_INSTANCE).map(read_network_instance).transpose()?;
        Ok(Some(RedundantDetection {
            fteid,
            network_instance,
        }))
    }
}

/// Redundant Transmission Forwarding Parameters (TS 29.244 Table
/// 7.5.2.3-4): the redundant tunnel a FAR with DFRT also sends to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedundantForwarding {
    pub outer_header: OuterHeaderCreation,
    pub network_instance: Option<String>,
}

impl RedundantForwarding {
    pub fn to_ie(&self) -> Ie {
        let mut ies = vec![self.outer_header.to_ie()];
        ies.extend(self.network_instance.as_deref().map(network_instance));
        Ie::grouped(t::REDUNDANT_TRANSMISSION_FORWARDING_PARAMETERS, ies)
    }

    /// `None` for a null-length IE, which removes the redundant tunnel.
    pub fn from_ie(ie: &Ie) -> Result<Option<Self>, Error> {
        if ie.children().is_empty() {
            return Ok(None);
        }
        let outer_header = OuterHeaderCreation::from_ie(
            ie.child(t::OUTER_HEADER_CREATION)
                .ok_or(Error::Invalid("no Outer Header Creation for redundant transmission"))?,
        )?;
        let network_instance = ie.child(t::NETWORK_INSTANCE).map(read_network_instance).transpose()?;
        Ok(Some(RedundantForwarding {
            outer_header,
            network_instance,
        }))
    }
}

#[cfg(test)]
mod path_qos_tests {
    use super::*;

    #[test]
    fn timers() {
        for (seconds, octet, back) in [
            (0, 0x00, 0),
            (2, 0x01, 2),
            (61, 0x1f, 62),
            (63, 0x22, 120),
            (7200, 0x4c, 7200),
        ] {
            let ie = timer(t::TIMER, seconds);
            assert_eq!(ie.octets().unwrap(), &[octet], "{seconds}");
            assert_eq!(read_timer(&ie).unwrap(), Some(back));
        }
        assert_eq!(read_timer(&Ie::new(t::TIMER, vec![0xe0])).unwrap(), None);
    }

    #[test]
    fn controls_and_reports() {
        let c = PathQosControl {
            peers: vec![
                RemotePeer::new(Ipv4Addr::new(10, 200, 0, 2)),
                RemotePeer {
                    address: "fd00:200::2".parse().unwrap(),
                    network_instance: Some("access".into()),
                },
            ],
            interfaces: path_interface::N3,
            trigger: qos_report_trigger::PER | qos_report_trigger::THR,
            dscps: vec![46, 0],
            period: Some(10),
            thresholds: (Some(5), None, Some(20)),
            minimum_wait: Some(60),
        };
        let ie = c.to_ie();
        assert_eq!(PathQosControl::from_ie(&ie).unwrap(), c);
        let marking = ie.child(t::TRANSPORT_LEVEL_MARKING).unwrap().octets().unwrap();
        assert_eq!(marking, &[0xb8, 0xfc]);
        // Neither peers nor interface types.
        let none = Ie::grouped(
            t::GTP_U_PATH_QOS_CONTROL_INFORMATION,
            vec![Ie::new(t::QOS_REPORT_TRIGGER, vec![1])],
        );
        assert!(PathQosControl::from_ie(&none).is_err());

        let r = PathQosReport {
            peer: RemotePeer::new(Ipv4Addr::new(10, 200, 0, 2)),
            interface: Some(path_interface::N3),
            trigger: qos_report_trigger::PER,
            time: 3_900_000_000,
            start: Some(3_899_999_990),
            information: vec![PathQosInformation {
                average: 3,
                minimum: Some(1),
                maximum: Some(9),
                dscp: Some(46),
            }],
        };
        assert_eq!(PathQosReport::from_ie(&r.to_ie()).unwrap(), r);
    }
}

#[cfg(test)]
mod qos_monitoring_tests {
    use super::*;

    #[test]
    fn controls_and_measurements() {
        let c = QosMonitoringControl {
            qfis: vec![1, 5],
            requested: requested_qos::DLDR | requested_qos::ULDR | requested_qos::ULAB,
            event_triggered: true,
            periodic: true,
            delay_thresholds: (Some(10), None, Some(30)),
            minimum_wait: Some(5),
            measurement_period: Some(10),
            rate_thresholds: (Some(1000), Some(0x12_3456_789a)),
            congestion_thresholds: (None, Some(9574)),
        };
        let ie = c.to_ie();
        assert_eq!(QosMonitoringControl::from_ie(&ie).unwrap(), c);
        let thresholds = ie.child(t::REPORTING_THRESHOLDS).unwrap().octets().unwrap();
        assert_eq!(thresholds[0], 0x0e);
        assert_eq!(&thresholds[1..3], &9574u16.to_be_bytes());
        assert_eq!(&thresholds[8..13], &[0x12, 0x34, 0x56, 0x78, 0x9a]);

        let m = QosMeasurement {
            dl_rate: Some(2048),
            ul_rate: Some(7),
            rt_delay: Some(12),
            ..Default::default()
        };
        let ie = m.to_ie();
        let o = ie.octets().unwrap();
        assert_eq!(o[0], 0xc4);
        assert_eq!(o.len(), 1 + 4 + 5 + 5);
        assert_eq!(QosMeasurement::from_ie(&ie).unwrap(), m);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn redundant_transmission() {
        use super::*;
        let detection = RedundantDetection {
            fteid: FTeid::Choose {
                ipv4: true,
                ipv6: false,
                choose_id: None,
            },
            network_instance: Some("backup".into()),
        };
        assert_eq!(
            RedundantDetection::from_ie(&detection.to_ie()).unwrap(),
            Some(detection)
        );
        let forwarding = RedundantForwarding {
            outer_header: OuterHeaderCreation::v4(0x1234, Ipv4Addr::new(10, 0, 0, 9)),
            network_instance: None,
        };
        assert_eq!(
            RedundantForwarding::from_ie(&forwarding.to_ie()).unwrap(),
            Some(forwarding)
        );
        // Null length: remove.
        let empty = Ie::grouped(t::REDUNDANT_TRANSMISSION_PARAMETERS, vec![]);
        assert_eq!(RedundantDetection::from_ie(&empty).unwrap(), None);
        let action = Ie::new(t::APPLY_ACTION, vec![0x82, 0x01]);
        assert_eq!(
            read_apply_action(&action).unwrap(),
            apply_action::FORW | apply_action::DFRT | apply_action::EDRT
        );
    }

    #[test]
    fn load_and_overload_control() {
        use super::*;
        let load = LoadControl {
            sequence: 7,
            metric: 42,
        };
        assert_eq!(LoadControl::from_ie(&load.to_ie()).unwrap(), load);
        let overload = OverloadControl {
            sequence: 8,
            metric: 25,
            period: Some(60),
            aoci: true,
        };
        let ie = overload.to_ie();
        assert_eq!(ie.child(t::TIMER).unwrap().octets().unwrap(), [0x1e], "30 times 2 s");
        assert_eq!(OverloadControl::from_ie(&ie).unwrap(), overload);
        let forever = OverloadControl {
            period: None,
            ..overload
        };
        assert_eq!(OverloadControl::from_ie(&forever.to_ie()).unwrap(), forever);
        let addresses = vec!["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()];
        assert_eq!(
            read_addresses(&super::addresses(t::CP_IP_ADDRESS, &addresses)).unwrap(),
            addresses
        );
    }

    #[test]
    fn framed_routes() {
        use super::*;
        let r = FramedRoute::parse("198.51.100.7/24").unwrap();
        assert_eq!(r.to_string(), "198.51.100.0/24");
        let ie = r.to_ie();
        assert_eq!(
            (ie.ty, ie.octets().unwrap()),
            (t::FRAMED_ROUTE, &b"198.51.100.0/24 0.0.0.0 1"[..])
        );
        assert_eq!(FramedRoute::from_ie(&ie).unwrap(), r);
        assert!(r.contains("198.51.100.200".parse().unwrap()) && !r.contains("198.51.101.1".parse().unwrap()));
        let r6 = FramedRoute::parse("2001:db8:abcd:12::/56").unwrap();
        assert_eq!(r6.to_string(), "2001:db8:abcd::/56");
        assert_eq!(r6.to_ie().octets().unwrap(), b"2001:db8:abcd::/56 :: 1");
        assert_eq!(FramedRoute::from_ie(&r6.to_ie()).unwrap(), r6);
        // RADIUS's text with a gateway and several metrics; a host route.
        let host = FramedRoute::from_ie(&Ie::new(t::FRAMED_ROUTE, b"192.0.2.9 10.45.0.2 1 2".to_vec())).unwrap();
        assert_eq!(host.to_string(), "192.0.2.9/32");
        assert!(FramedRoute::from_ie(&Ie::new(t::FRAMED_IPV6_ROUTE, b"192.0.2.0/24 :: 1".to_vec())).is_err());
        assert!(FramedRoute::parse("192.0.2.0/33").is_none());
        assert_eq!(FramedRoute::parse("0.0.0.0/0").unwrap().len, 0);
    }

    #[test]
    fn ethernet_packet_filters() {
        use super::{EthernetPacketFilter, MacAddress};
        let f = EthernetPacketFilter {
            id: Some(3),
            bidirectional: true,
            macs: vec![
                MacAddress {
                    source: Some([2, 0, 0, 0, 0, 1]),
                    ..Default::default()
                },
                MacAddress {
                    destination: Some([2, 0, 0, 0, 0, 2]),
                    destination_upper: Some([2, 0, 0, 0, 0, 9]),
                    ..Default::default()
                },
            ],
            ethertype: Some(0x88f7),
            c_vid: Some(100),
            s_vid: None,
            sdf: vec!["permit out 17 from any to assigned".into()],
        };
        let ie = f.to_ie();
        assert_eq!(
            ie.child(super::t::MAC_ADDRESS).unwrap().octets().unwrap(),
            &[1, 2, 0, 0, 0, 0, 1]
        );
        assert_eq!(EthernetPacketFilter::from_ie(&ie).unwrap(), f);
        assert_eq!(
            EthernetPacketFilter::from_ie(&super::Ie::grouped(super::t::ETHERNET_PACKET_FILTER, vec![])).unwrap(),
            EthernetPacketFilter::default()
        );
    }

    #[test]
    fn mac_addresses() {
        use super::{MacAddresses, t};
        let none = MacAddresses {
            macs: vec![[2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]],
            ..Default::default()
        };
        let ie = none.to_ie(t::MAC_ADDRESSES_DETECTED);
        assert_eq!(ie.octets().unwrap().len(), 1 + 12 + 2);
        assert_eq!(MacAddresses::from_ie(&ie).unwrap(), none);
        let tagged = MacAddresses {
            macs: vec![[2, 0, 0, 0, 0, 3]],
            c_vid: Some(0x123),
            s_vid: None,
        };
        let ie = tagged.to_ie(t::MAC_ADDRESSES_REMOVED);
        assert_eq!(&ie.octets().unwrap()[7..], &[3, 0x04, 0x10, 0x23, 0]);
        assert_eq!(MacAddresses::from_ie(&ie).unwrap(), tagged);
        // Without the (Rel-16) tag fields at all.
        let bare = super::Ie::new(t::MAC_ADDRESSES_DETECTED, vec![1, 2, 0, 0, 0, 0, 4]);
        assert_eq!(MacAddresses::from_ie(&bare).unwrap().macs, vec![[2, 0, 0, 0, 0, 4]]);
        assert!(MacAddresses::from_ie(&super::Ie::new(t::MAC_ADDRESSES_DETECTED, vec![2, 1])).is_err());
    }

    #[test]
    fn packet_rates() {
        let rate = PacketRate {
            uplink: Some(Rate {
                unit: TimeUnit::Minute,
                max: 10,
            }),
            downlink: Some(Rate {
                unit: TimeUnit::Day,
                max: 500,
            }),
            additional_uplink: Some(Rate {
                unit: TimeUnit::Minute,
                max: 2,
            }),
            additional_downlink: None,
        };
        let ie = rate.to_ie();
        // Flags, UL (unit, max), DL, additional UL; no additional DL.
        assert_eq!(
            ie.octets().unwrap(),
            &[0x07, 0, 0, 10, 3, 0x01, 0xf4, 0, 0, 2, 0, 0, 0][..]
        );
        let back = PacketRate::from_ie(&ie).unwrap();
        assert_eq!(back.uplink, rate.uplink);
        assert_eq!(back.additional_uplink, rate.additional_uplink);
        // A present additional DL of 0 packets, as APRC with DLPR requires.
        assert_eq!(back.additional_downlink.map(|r| r.max), Some(0));
        let dl_only = PacketRate {
            downlink: Some(Rate {
                unit: TimeUnit::SixMinutes,
                max: 10,
            }),
            ..Default::default()
        };
        assert_eq!(PacketRate::from_ie(&dl_only.to_ie()).unwrap(), dl_only);
        // Unknown time units are minutes.
        let odd = Ie::new(t::PACKET_RATE, vec![0x01, 7, 0, 1]);
        assert_eq!(
            PacketRate::from_ie(&odd).unwrap().uplink.unwrap().unit,
            TimeUnit::Minute
        );

        let status = PacketRateStatus {
            uplink: Some(3),
            additional_uplink: None,
            downlink: Some(40),
            additional_downlink: None,
            validity_time: 0xe000_0000_8000_0000,
        };
        assert_eq!(PacketRateStatus::from_ie(&status.to_ie()).unwrap(), status);
        assert!(read_rcsr(&qer_control_indications(true)));
    }
    #[test]
    fn choose_ue() {
        use super::ChooseUe;
        for c in [
            ChooseUe {
                v4: true,
                v6: false,
                destination: true,
            },
            ChooseUe {
                v4: false,
                v6: true,
                destination: false,
            },
            ChooseUe {
                v4: true,
                v6: true,
                destination: true,
            },
        ] {
            assert_eq!(ChooseUe::from_ie(&c.to_ie()).unwrap(), Some(c));
        }
        let fixed = super::UeIp {
            ipv4: Some(std::net::Ipv4Addr::LOCALHOST),
            ipv6: None,
            destination: false,
        };
        assert_eq!(ChooseUe::from_ie(&fixed.to_ie()).unwrap(), None);
    }

    #[test]
    fn volume_measurement_round_trip() {
        let v = VolumeMeasurement {
            uplink_octets: 1000,
            downlink_octets: 5000,
            uplink_packets: 10,
            downlink_packets: 40,
        };
        let ie = v.to_ie();
        assert_eq!(ie.octets().unwrap().len(), 1 + 6 * 8);
        assert_eq!(VolumeMeasurement::from_ie(&ie).unwrap(), v);
        // Only DLVOL present.
        let mut only = vec![0x04];
        only.extend_from_slice(&7u64.to_be_bytes());
        let read = VolumeMeasurement::from_ie(&Ie::new(t::VOLUME_MEASUREMENT, only)).unwrap();
        assert_eq!(read.downlink_octets, 7);
        assert_eq!(read.uplink_octets, 0);
    }

    #[test]
    fn mbr_round_trip() {
        let ie = mbr(100_000, 2_000_000);
        assert_eq!(ie.octets().unwrap().len(), 10);
        assert_eq!(read_mbr(&ie).unwrap(), (100_000, 2_000_000));
    }

    #[test]
    fn trigger_sets() {
        let ie = usage_report_trigger(report_trigger::TERMR | report_trigger::PERIO);
        assert_eq!(ie.octets().unwrap(), &[0x01, 0x08, 0x00]);
        assert_eq!(
            read_triggers(&ie).unwrap(),
            report_trigger::TERMR | report_trigger::PERIO
        );
    }
    use super::*;

    #[test]
    fn values_round_trip() {
        let node = NodeId::Fqdn("upf.corus.example".into());
        assert_eq!(NodeId::from_ie(&node.to_ie()).unwrap(), node);
        let node = NodeId::Ipv4(Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(node.to_ie().octets(), Some(&[0, 10, 0, 0, 1][..]));

        let fseid = FSeid {
            seid: 0x0102_0304_0506_0708,
            ipv4: Some(Ipv4Addr::LOCALHOST),
            ipv6: None,
        };
        assert_eq!(FSeid::from_ie(&fseid.to_ie()).unwrap(), fseid);

        let choose = FTeid::Choose {
            ipv4: true,
            ipv6: false,
            choose_id: Some(5),
        };
        assert_eq!(choose.to_ie().octets(), Some(&[0x0d, 5][..]));
        assert_eq!(FTeid::from_ie(&choose.to_ie()).unwrap(), choose);
        let teid = FTeid::Assigned {
            teid: 0xabcd,
            ipv4: Some(Ipv4Addr::new(192, 0, 2, 1)),
            ipv6: None,
        };
        assert_eq!(FTeid::from_ie(&teid.to_ie()).unwrap(), teid);

        let ue = UeIpAddress {
            ipv4: Ipv4Addr::new(10, 45, 0, 2),
            destination: true,
        };
        assert_eq!(ue.to_ie().octets(), Some(&[0x06, 10, 45, 0, 2][..]));
        assert_eq!(UeIpAddress::from_ie(&ue.to_ie()).unwrap(), ue);

        let v6: Ipv6Addr = "2001:db8::9".parse().unwrap();
        for ohc in [
            OuterHeaderCreation::v4(7, Ipv4Addr::new(192, 0, 2, 9)),
            OuterHeaderCreation::v6(7, v6),
            OuterHeaderCreation {
                teid: 7,
                ipv4: Some(Ipv4Addr::new(192, 0, 2, 9)),
                ipv6: Some(v6),
            },
        ] {
            assert_eq!(OuterHeaderCreation::from_ie(&ohc.to_ie()).unwrap(), ohc);
        }
        // N6 tunnels: IP-in-IP, UDP/IPv4, UDP/IPv6; GTP-U is not one,
        // IP-in-IPv6 not supported.
        let endpoint = Ipv4Addr::new(192, 0, 2, 7);
        let endpoint6: Ipv6Addr = "2001:db8::7".parse().unwrap();
        for n6 in [
            N6Tunnel {
                address: endpoint.into(),
                port: None,
            },
            N6Tunnel {
                address: endpoint.into(),
                port: Some(7777),
            },
            N6Tunnel {
                address: endpoint6.into(),
                port: Some(7777),
            },
        ] {
            assert_eq!(N6Tunnel::from_ie(&n6.to_ie()).unwrap(), Some(n6));
        }
        assert_eq!(
            N6Tunnel {
                address: endpoint.into(),
                port: Some(7777)
            }
            .to_ie()
            .octets(),
            Some(&[0x04, 0, 192, 0, 2, 7, 0x1e, 0x61][..])
        );
        let udp6 = N6Tunnel {
            address: endpoint6.into(),
            port: Some(7777),
        }
        .to_ie();
        assert_eq!(
            udp6.octets().map(|o| (o[0], o.len(), o[18], o[19])),
            Some((0x08, 20, 0x1e, 0x61))
        );
        assert_eq!(
            N6Tunnel::from_ie(&OuterHeaderCreation::v4(7, endpoint).to_ie()).unwrap(),
            None
        );
        assert!(N6Tunnel::from_ie(&Ie::new(t::OUTER_HEADER_CREATION, vec![0x20, 0])).is_err());
        // Redirect Information: an address, two, an address and a port.
        for redirect in [
            RedirectInformation {
                address_type: redirect_address_type::IPV4,
                address: "192.0.2.80".into(),
                other: None,
                port: None,
            },
            RedirectInformation {
                address_type: redirect_address_type::IPV4_AND_IPV6_AND_PORT,
                address: "192.0.2.80".into(),
                other: Some("2001:db8::80".into()),
                port: Some(8080),
            },
        ] {
            assert_eq!(RedirectInformation::from_ie(&redirect.to_ie()).unwrap(), redirect);
        }
        assert_eq!(
            RedirectInformation {
                address_type: redirect_address_type::IPV4,
                address: "1.2.3.4".into(),
                other: None,
                port: None,
            }
            .to_ie()
            .octets(),
            Some(&b"\x00\x00\x071.2.3.4"[..])
        );
        assert_eq!(
            OuterHeaderCreation::v6(7, v6).to_ie().octets().unwrap()[..6],
            [0x02, 0, 0, 0, 0, 7],
            "GTP-U/UDP/IPv6"
        );
        assert_eq!(
            read_apply_action(&apply_action(apply_action::FORW)).unwrap(),
            apply_action::FORW
        );
        assert_eq!(read_uint(&pdr_id(513)).unwrap(), 513);
    }
}
