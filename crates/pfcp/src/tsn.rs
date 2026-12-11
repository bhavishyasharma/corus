//! TSC IEs (TS 29.244 §5.26): bridge information for a PDU session, and
//! the TSC Management Information that carries the NW-TT's port and
//! user plane node management containers (ADR 0015).

use crate::types::ie as t;
use crate::{Error, Ie};

/// Report Type TMIR (§8.2.21, octet 5 bit 5): a TSC Management
/// Information Report.
pub const REPORT_TYPE_TMIR: u8 = 0x10;

/// Create Bridge/Router Info (§8.2.140).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CreateBridgeInfo {
    /// BII: a DS-TT port and the Bridge ID, for TSN and TSCTS.
    pub bridge: bool,
    /// RII: a port and the Router ID, for DetNet.
    pub router: bool,
}

impl CreateBridgeInfo {
    pub fn to_ie(self) -> Ie {
        Ie::new(
            t::CREATE_BRIDGE_ROUTER_INFO,
            vec![u8::from(self.bridge) | u8::from(self.router) << 1],
        )
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let o = ie.octets().ok_or(Error::Invalid("grouped Create Bridge/Router Info"))?;
        let flags = *o.first().ok_or(Error::Invalid("empty Create Bridge/Router Info"))?;
        Ok(CreateBridgeInfo {
            bridge: flags & 0x01 != 0,
            router: flags & 0x02 != 0,
        })
    }
}

/// Created Bridge/Router Info (Table 7.5.3.6-1), for a bridge: the DS-TT
/// port of the session and the Bridge ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreatedBridgeInfo {
    pub port: u16,
    pub bridge_id: u64,
}

impl CreatedBridgeInfo {
    pub fn to_ie(self) -> Ie {
        Ie::grouped(
            t::CREATED_BRIDGE_ROUTER_INFO,
            vec![port_number(self.port), user_plane_node_id(self.bridge_id)],
        )
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let port = ie
            .child(t::PORT_NUMBER)
            .ok_or(Error::Invalid("Created Bridge/Router Info without a Port Number"))?;
        let node = ie.child(t::_5GS_USER_PLANE_NODE_ID).ok_or(Error::Invalid(
            "Created Bridge/Router Info without a 5GS User Plane Node ID",
        ))?;
        Ok(CreatedBridgeInfo {
            port: read_port(port)?,
            bridge_id: read_user_plane_node_id(node)?,
        })
    }
}

/// Port Number (§8.2.141), for TSN: an Unsigned16 in the last two of
/// four octets.
pub fn port_number(port: u16) -> Ie {
    Ie::new(t::PORT_NUMBER, u32::from(port).to_be_bytes().to_vec())
}

/// NW-TT Port Number (§8.2.142), encoded as Port Number is.
pub fn nw_tt_port_number(port: u16) -> Ie {
    Ie::new(t::NW_TT_PORT_NUMBER, u32::from(port).to_be_bytes().to_vec())
}

/// A Port Number or NW-TT Port Number, for TSN.
pub fn read_port(ie: &Ie) -> Result<u16, Error> {
    let o = ie.octets().ok_or(Error::Invalid("grouped Port Number"))?;
    let o: [u8; 4] = o.try_into().map_err(|_| Error::Invalid("Port Number length"))?;
    u16::try_from(u32::from_be_bytes(o)).map_err(|_| Error::Invalid("TSN Port Number over 65535"))
}

/// 5GS User Plane Node ID (§8.2.143) with BID: the Bridge ID.
pub fn user_plane_node_id(bridge_id: u64) -> Ie {
    let mut o = vec![0x01];
    o.extend_from_slice(&bridge_id.to_be_bytes());
    Ie::new(t::_5GS_USER_PLANE_NODE_ID, o)
}

pub fn read_user_plane_node_id(ie: &Ie) -> Result<u64, Error> {
    let o = ie.octets().ok_or(Error::Invalid("grouped 5GS User Plane Node ID"))?;
    if o.first().is_none_or(|f| f & 0x01 == 0) {
        return Err(Error::Invalid("5GS User Plane Node ID without a Bridge ID"));
    }
    let id: [u8; 8] = o
        .get(1..9)
        .and_then(|b| b.try_into().ok())
        .ok_or(Error::Invalid("5GS User Plane Node ID length"))?;
    Ok(u64::from_be_bytes(id))
}

/// One TSC Management Information IE's container: a port's (with its
/// NW-TT port) or the user plane node's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TscContainer {
    /// A Port Management Information Container (§8.2.144) and its NW-TT
    /// Port Number.
    Port { port: u16, container: Vec<u8> },
    /// A User Plane Node Management Information Container (§8.2.182).
    Node(Vec<u8>),
}

/// The TSC Management Information IE types, by message.
pub mod tsc_ie {
    use crate::types::ie as t;
    /// In a Session Modification Request (Table 7.5.4.18-1).
    pub const REQUEST: u16 = t::TSC_MANAGEMENT_INFORMATION_IE_WITHIN_PFCP_SESSION_MODIFICATION_REQUEST;
    /// In a Session Modification Response (Table 7.5.5.3-1).
    pub const RESPONSE: u16 = t::TSC_MANAGEMENT_INFORMATION_IE_WITHIN_PFCP_SESSION_MODIFICATION_RESPONSE;
    /// In a Session Report Request (Table 7.5.8.5-1).
    pub const REPORT: u16 = t::TSC_MANAGEMENT_INFORMATION_IE_WITHIN_PFCP_SESSION_REPORT_REQUEST;
}

impl TscContainer {
    /// As a TSC Management Information IE of type `ty` (see [`tsc_ie`]).
    pub fn to_ie(&self, ty: u16) -> Ie {
        match self {
            TscContainer::Port { port, container } => Ie::grouped(
                ty,
                vec![
                    Ie::new(t::PORT_MANAGEMENT_INFORMATION_CONTAINER, container.clone()),
                    nw_tt_port_number(*port),
                ],
            ),
            TscContainer::Node(container) => Ie::grouped(
                ty,
                vec![Ie::new(
                    t::USER_PLANE_NODE_MANAGEMENT_INFORMATION_CONTAINER,
                    container.clone(),
                )],
            ),
        }
    }

    /// The containers of one TSC Management Information IE: its UMIC, then
    /// its PMIC (which must have an NW-TT Port Number). An IE with neither
    /// is an error.
    pub fn from_ie(ie: &Ie) -> Result<Vec<Self>, Error> {
        let octets = |c: &Ie| {
            c.octets()
                .map(<[u8]>::to_vec)
                .ok_or(Error::Invalid("grouped container"))
        };
        let mut out = Vec::new();
        if let Some(c) = ie.child(t::USER_PLANE_NODE_MANAGEMENT_INFORMATION_CONTAINER) {
            out.push(TscContainer::Node(octets(c)?));
        }
        if let Some(c) = ie.child(t::PORT_MANAGEMENT_INFORMATION_CONTAINER) {
            let port = ie.child(t::NW_TT_PORT_NUMBER).ok_or(Error::Invalid(
                "Port Management Information Container without an NW-TT Port Number",
            ))?;
            out.push(TscContainer::Port {
                port: read_port(port)?,
                container: octets(c)?,
            });
        }
        if out.is_empty() {
            return Err(Error::Invalid("TSC Management Information without a container"));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(ie: &Ie) -> Ie {
        let mut o = Vec::new();
        ie.encode(&mut o).unwrap();
        Ie::decode_list(&o).unwrap().remove(0)
    }

    #[test]
    fn bridge_info_round_trips() {
        let create = CreateBridgeInfo {
            bridge: true,
            router: false,
        };
        assert_eq!(create.to_ie().octets(), Some(&[0x01][..]));
        assert_eq!(CreateBridgeInfo::from_ie(&create.to_ie()).unwrap(), create);
        let created = CreatedBridgeInfo {
            port: 1001,
            bridge_id: 0x0102_0304_0506_0708,
        };
        let ie = created.to_ie();
        assert_eq!(
            ie.child(t::PORT_NUMBER).unwrap().octets(),
            Some(&[0, 0, 0x03, 0xe9][..])
        );
        assert_eq!(
            ie.child(t::_5GS_USER_PLANE_NODE_ID).unwrap().octets(),
            Some(&[1, 1, 2, 3, 4, 5, 6, 7, 8][..])
        );
        assert_eq!(CreatedBridgeInfo::from_ie(&round_trip(&ie)).unwrap(), created);
    }

    #[test]
    fn tsc_management_information_round_trips() {
        for c in [
            TscContainer::Port {
                port: 7,
                container: vec![1, 0, 1, 1],
            },
            TscContainer::Node(vec![1, 0, 1, 1]),
        ] {
            let ie = c.to_ie(tsc_ie::REQUEST);
            assert_eq!(TscContainer::from_ie(&round_trip(&ie)).unwrap(), vec![c]);
        }
        // A PMIC needs its port.
        let bare = Ie::grouped(
            tsc_ie::REQUEST,
            vec![Ie::new(t::PORT_MANAGEMENT_INFORMATION_CONTAINER, vec![1])],
        );
        assert!(TscContainer::from_ie(&bare).is_err());
        assert!(TscContainer::from_ie(&Ie::grouped(tsc_ie::REQUEST, vec![])).is_err());
    }
}
