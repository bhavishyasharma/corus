//! Messages as the SMF builds them, round-tripped. With
//! `CORUS_PFCP_DUMP=<file>` the test writes their octets (one hex message
//! per line) for checking with Wireshark's dissector; see lab/pfcp-tshark.sh.
//! TShark 4.2.2 decodes all of them without warnings, with every value as
//! built. It labels the Outer Header Creation description 0x0100 (octet 5
//! bit 1, GTP-U/UDP/IPv4 in TS 29.244 Table 8.2.56-1) "N19 Indication", yet
//! reads the TEID and IPv4 address that only GTP-U/UDP/IPv4 carries.

use std::net::Ipv4Addr;

use corus_pfcp::ies::{self, FSeid, FTeid, NodeId, OuterHeaderCreation, UeIpAddress, apply_action, interface};
use corus_pfcp::types::{ie as t, message as m};
use corus_pfcp::{Ie, Message, Value};

const SMF: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const GNB: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 9);
const UE: Ipv4Addr = Ipv4Addr::new(10, 45, 0, 2);

fn heartbeat_request() -> Message {
    Message::new(
        m::HEARTBEAT_REQUEST,
        None,
        1,
        vec![ies::recovery_time_stamp(3_970_000_000)],
    )
}

fn association_setup_request() -> Message {
    Message::new(
        m::ASSOCIATION_SETUP_REQUEST,
        None,
        2,
        vec![NodeId::Ipv4(SMF).to_ie(), ies::recovery_time_stamp(3_970_000_000)],
    )
}

/// One uplink and one downlink PDR, FAR and QER, the UPF choosing the N3 F-TEID.
fn session_establishment_request() -> Message {
    let uplink_pdr = Ie::grouped(
        t::CREATE_PDR,
        vec![
            ies::pdr_id(1),
            ies::precedence(255),
            Ie::grouped(
                t::PDI,
                vec![
                    ies::source_interface(interface::ACCESS),
                    FTeid::Choose {
                        ipv4: true,
                        ipv6: false,
                        choose_id: None,
                    }
                    .to_ie(),
                    ies::network_instance("internet"),
                    ies::qfi(1),
                ],
            ),
            ies::outer_header_removal(ies::outer_header_removal::GTPU_UDP_IPV4),
            ies::far_id(1),
            ies::qer_id(1),
        ],
    );
    let downlink_pdr = Ie::grouped(
        t::CREATE_PDR,
        vec![
            ies::pdr_id(2),
            ies::precedence(255),
            Ie::grouped(
                t::PDI,
                vec![
                    ies::source_interface(interface::CORE),
                    ies::network_instance("internet"),
                    UeIpAddress {
                        ipv4: UE,
                        destination: true,
                    }
                    .to_ie(),
                ],
            ),
            ies::far_id(2),
            ies::qer_id(1),
        ],
    );
    let uplink_far = Ie::grouped(
        t::CREATE_FAR,
        vec![
            ies::far_id(1),
            ies::apply_action(apply_action::FORW),
            Ie::grouped(
                t::FORWARDING_PARAMETERS,
                vec![
                    ies::destination_interface(interface::CORE),
                    ies::network_instance("internet"),
                ],
            ),
        ],
    );
    let downlink_far = Ie::grouped(
        t::CREATE_FAR,
        vec![
            ies::far_id(2),
            ies::apply_action(apply_action::FORW),
            Ie::grouped(
                t::FORWARDING_PARAMETERS,
                vec![
                    ies::destination_interface(interface::ACCESS),
                    OuterHeaderCreation { teid: 0x10, ipv4: GNB }.to_ie(),
                ],
            ),
        ],
    );
    let qer = Ie::grouped(
        t::CREATE_QER,
        vec![ies::qer_id(1), Ie::new(t::GATE_STATUS, vec![0]), ies::qfi(1)],
    );
    Message::new(
        m::SESSION_ESTABLISHMENT_REQUEST,
        Some(0),
        3,
        vec![
            NodeId::Ipv4(SMF).to_ie(),
            FSeid {
                seid: 0x1001,
                ipv4: Some(SMF),
                ipv6: None,
            }
            .to_ie(),
            uplink_pdr,
            downlink_pdr,
            uplink_far,
            downlink_far,
            qer,
        ],
    )
}

fn session_deletion_request() -> Message {
    Message::new(m::SESSION_DELETION_REQUEST, Some(0x2002), 4, vec![])
}

fn messages() -> Vec<Message> {
    vec![
        heartbeat_request(),
        association_setup_request(),
        session_establishment_request(),
        session_deletion_request(),
    ]
}

#[test]
fn round_trip() {
    let mut dump = String::new();
    for message in messages() {
        let octets = message.encode().unwrap();
        let (decoded, rest) = Message::decode(&octets).unwrap();
        assert!(rest.is_empty());
        assert_eq!(decoded, message);
        dump.push_str(&hex::encode(&octets));
        dump.push('\n');
    }
    if let Some(path) = std::env::var_os("CORUS_PFCP_DUMP") {
        std::fs::write(path, dump).unwrap();
    }
}

#[test]
fn grouped_ies_are_decoded_as_trees() {
    let octets = session_establishment_request().encode().unwrap();
    let (message, _) = Message::decode(&octets).unwrap();
    assert_eq!(message.header.seid, Some(0));
    let pdrs: Vec<_> = message.all(t::CREATE_PDR).collect();
    assert_eq!(pdrs.len(), 2);
    let pdi = pdrs[0].child(t::PDI).unwrap();
    assert!(matches!(pdi.value, Value::Grouped(_)));
    assert_eq!(
        FTeid::from_ie(pdi.child(t::F_TEID).unwrap()).unwrap(),
        FTeid::Choose {
            ipv4: true,
            ipv6: false,
            choose_id: None
        }
    );
    assert_eq!(pdrs[0].name(), Some("Create PDR"));
}

#[test]
fn header_layout() {
    // Heartbeat: version 1, no SEID; length counts from the sequence number.
    let octets = heartbeat_request().encode().unwrap();
    assert_eq!(&octets[..8], &[0x20, 0x01, 0x00, 0x0c, 0x00, 0x00, 0x01, 0x00]);
    // Session deletion: S flag and an 8-octet SEID.
    let octets = session_deletion_request().encode().unwrap();
    assert_eq!(octets[0], 0x21);
    assert_eq!(&octets[4..12], &0x2002u64.to_be_bytes());
}

#[test]
fn bad_input_is_an_error() {
    for octets in [
        &[][..],
        &[0x20, 1, 0, 9][..],
        &[0x40, 1, 0, 4, 0, 0, 1, 0][..],
        &[0x20, 1, 0, 8, 0, 0, 1, 0, 0, 96, 0, 9][..],
    ] {
        assert!(Message::decode(octets).is_err(), "{octets:02x?}");
    }
    assert!(corus_pfcp::is_request(m::SESSION_ESTABLISHMENT_REQUEST));
    assert!(!corus_pfcp::is_request(m::SESSION_ESTABLISHMENT_RESPONSE));
    assert!(corus_pfcp::is_request(m::HEARTBEAT_REQUEST));
    // Every request and response of Table 7.3-1, by name.
    for ty in 1..=57u8 {
        let Some(name) = corus_pfcp::types::message_name(ty) else {
            continue;
        };
        let request = name.ends_with("Request");
        assert_eq!(corus_pfcp::is_request(ty), request, "{ty} {name}");
    }
}

#[test]
fn network_instance_pdn_type_and_interface_type_encodings() {
    let both = corus_pfcp::ies::UeIp {
        ipv4: Some("10.45.0.2".parse().unwrap()),
        ipv6: Some("fd00:45::".parse().unwrap()),
        destination: true,
    };
    let ie = both.to_ie();
    assert_eq!(ie.octets().unwrap()[0], 0x07);
    assert_eq!(corus_pfcp::ies::UeIp::from_ie(&ie).unwrap(), both);
    assert_eq!(
        corus_pfcp::ies::read_network_instance(&corus_pfcp::ies::network_instance("ims.mnc001.mcc001.gprs")).unwrap(),
        "ims.mnc001.mcc001.gprs"
    );
    // A DNN as TS 23.003 encodes an APN: labels after their lengths (what
    // other UPFs, such as Open5GS's, expect).
    let ni = ies::network_instance("internet");
    assert_eq!(ni.ty, t::NETWORK_INSTANCE);
    assert_eq!(ni.octets(), Some(&b"\x08internet"[..]));
    assert_eq!(
        ies::network_instance("ims.mnc001.mcc001.gprs").octets(),
        Some(&b"\x03ims\x06mnc001\x06mcc001\x04gprs"[..])
    );
    let n6 = ies::interface_type(ies::interface_type::N6);
    assert_eq!((n6.ty, n6.octets()), (t::_3GPP_INTERFACE_TYPE, Some(&[17u8][..])));
    let pdn = ies::pdn_type(ies::pdn_type::IPV4);
    assert_eq!((pdn.ty, pdn.octets()), (t::PDN_TYPE, Some(&[1u8][..])));
}
