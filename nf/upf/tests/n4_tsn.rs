//! 5GS TSN bridges (TS 29.244 §5.26, ADR 0015) against a raw PFCP peer:
//! DS-TT ports for Ethernet sessions, and the NW-TT's port and user plane
//! node management carried in TSC Management Information.

mod common;

use std::time::{Duration, Instant};

use common::*;
use corus_pfcp::ies::{self, FTeid, OuterHeaderCreation, apply_action, cause, interface};
use corus_pfcp::tsn::{CreateBridgeInfo, CreatedBridgeInfo, REPORT_TYPE_TMIR, TscContainer, tsc_ie};
use corus_pfcp::types::{ie as t, message as m};
use corus_pfcp::{Ie, Message};
use corus_upf::config::{Config, EthernetNetwork, TsnBridge};
use corus_upf::nwtt::{Message as Mgmt, Operation, StaticEntry, cause as nw_cause, node, op, port};
use corus_upf_common::MacKey;

/// A UPF whose Ethernet data network "factory" is TSN bridge 7, its NW-TT
/// port 1.
async fn bridged_upf() -> (
    std::sync::Arc<corus_upf::datapath::Memory>,
    std::sync::Arc<corus_upf::session::Sessions>,
    std::net::SocketAddr,
) {
    upf_with_config(Config {
        ethernet_networks: vec![EthernetNetwork {
            network_instances: vec!["factory".into()],
            interface: "veth-lan".into(),
            tsn: Some(TsnBridge {
                bridge_id: 7,
                nw_tt_port: 1,
                ds_tt_ports: (1000, 1001),
                bridge_address: Some("02:00:00:00:00:07".into()),
            }),
        }],
        ..Default::default()
    })
    .await
}

/// An Ethernet session's rules on `dnn`, its downlink to the gNB's TEID
/// 0x88; with Create Bridge/Router Info if `bridge`.
fn ethernet_session(dnn: &str, bridge: Option<CreateBridgeInfo>) -> Vec<Ie> {
    let mut ies = vec![
        ies::pdn_type(ies::pdn_type::ETHERNET),
        Ie::grouped(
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
                            choose_id: Some(1),
                        }
                        .to_ie(),
                        ies::network_instance(dnn),
                    ],
                ),
                ies::outer_header_removal(ies::outer_header_removal::GTPU_UDP_IPV4),
                ies::far_id(1),
            ],
        ),
        Ie::grouped(
            t::CREATE_FAR,
            vec![
                ies::far_id(1),
                ies::apply_action(apply_action::FORW),
                Ie::grouped(
                    t::FORWARDING_PARAMETERS,
                    vec![ies::destination_interface(interface::CORE)],
                ),
            ],
        ),
        Ie::grouped(
            t::CREATE_PDR,
            vec![
                ies::pdr_id(2),
                ies::precedence(255),
                Ie::grouped(
                    t::PDI,
                    vec![
                        ies::source_interface(interface::CORE),
                        ies::network_instance(dnn),
                        ies::ethernet_pdu_session_information(),
                    ],
                ),
                ies::far_id(2),
            ],
        ),
        Ie::grouped(
            t::CREATE_FAR,
            vec![
                ies::far_id(2),
                ies::apply_action(apply_action::FORW),
                Ie::grouped(
                    t::FORWARDING_PARAMETERS,
                    vec![
                        ies::destination_interface(interface::ACCESS),
                        OuterHeaderCreation::v4(0x88, GNB).to_ie(),
                    ],
                ),
            ],
        ),
    ];
    ies.extend(bridge.map(|b| b.to_ie()));
    ies
}

const BII: CreateBridgeInfo = CreateBridgeInfo {
    bridge: true,
    router: false,
};

fn created(response: &Message) -> Option<CreatedBridgeInfo> {
    response
        .ie(t::CREATED_BRIDGE_ROUTER_INFO)
        .map(|ie| CreatedBridgeInfo::from_ie(ie).unwrap())
}

/// The NW-TT's answers in a Session Modification Response.
fn answers(response: &Message) -> Vec<(TscContainer, Mgmt)> {
    response
        .all(tsc_ie::RESPONSE)
        .flat_map(|ie| TscContainer::from_ie(ie).unwrap())
        .map(|c| {
            let message = match &c {
                TscContainer::Port { container, .. } | TscContainer::Node(container) => {
                    Mgmt::decode(container).unwrap()
                }
            };
            (c, message)
        })
        .collect()
}

fn node_command(ops: Vec<Operation>) -> Ie {
    TscContainer::Node(Mgmt::Command(ops).encode()).to_ie(tsc_ie::REQUEST)
}

fn port_command(port: u16, ops: Vec<Operation>) -> Ie {
    TscContainer::Port {
        port,
        container: Mgmt::Command(ops).encode(),
    }
    .to_ie(tsc_ie::REQUEST)
}

#[tokio::test]
async fn ds_tt_ports_for_bridged_sessions() {
    let (_, _, addr) = bridged_upf().await;
    let mut smf = Peer::new(addr).await;
    let setup = smf
        .request(
            m::ASSOCIATION_SETUP_REQUEST,
            None,
            vec![SMF.to_ie(), ies::recovery_time_stamp(1)],
        )
        .await;
    let features = setup.ie(t::UP_FUNCTION_FEATURES).and_then(|f| f.octets()).unwrap();
    assert_eq!(features[3] & 0x40, 0x40, "TSN (octet 8, bit 7)");

    let first = smf.establish_with(1, ethernet_session("factory", Some(BII))).await;
    assert_eq!(cause_of(&first), cause::REQUEST_ACCEPTED);
    assert_eq!(
        created(&first),
        Some(CreatedBridgeInfo {
            port: 1000,
            bridge_id: 7
        })
    );
    let second = smf.establish_with(2, ethernet_session("factory", Some(BII))).await;
    assert_eq!(created(&second).map(|c| c.port), Some(1001));
    // The ports run out.
    let third = smf.establish_with(3, ethernet_session("factory", Some(BII))).await;
    assert_eq!(cause_of(&third), cause::NO_RESOURCES_AVAILABLE);
    // Without BII, none is given.
    let plain = smf.establish_with(4, ethernet_session("factory", None)).await;
    assert_eq!(cause_of(&plain), cause::REQUEST_ACCEPTED);
    assert_eq!(created(&plain), None);
    // A session's port comes back when it goes.
    let deleted = smf
        .request(m::SESSION_DELETION_REQUEST, Some(upf_seid(&first)), vec![])
        .await;
    assert_eq!(cause_of(&deleted), cause::REQUEST_ACCEPTED);
    let again = smf.establish_with(5, ethernet_session("factory", Some(BII))).await;
    assert_eq!(created(&again).map(|c| c.port), Some(1000));
    // DetNet's router ports are not served.
    let router = smf
        .establish_with(
            6,
            ethernet_session(
                "factory",
                Some(CreateBridgeInfo {
                    bridge: false,
                    router: true,
                }),
            ),
        )
        .await;
    assert_eq!(cause_of(&router), cause::SERVICE_NOT_SUPPORTED);
}

#[tokio::test]
async fn no_bridge_no_port() {
    let (_, _, addr) = upf_with_config(Config {
        ethernet_networks: vec![EthernetNetwork {
            network_instances: vec!["factory".into()],
            interface: "veth-lan".into(),
            tsn: None,
        }],
        ..Default::default()
    })
    .await;
    let mut smf = Peer::new(addr).await;
    let setup = smf
        .request(
            m::ASSOCIATION_SETUP_REQUEST,
            None,
            vec![SMF.to_ie(), ies::recovery_time_stamp(1)],
        )
        .await;
    let features = setup.ie(t::UP_FUNCTION_FEATURES).and_then(|f| f.octets()).unwrap();
    assert_eq!(features[3] & 0x40, 0, "no TSN");
    let response = smf.establish_with(1, ethernet_session("factory", Some(BII))).await;
    assert_eq!(cause_of(&response), cause::SERVICE_NOT_SUPPORTED);
    // Nor management for a session that has no bridge.
    let plain = smf.establish_with(2, ethernet_session("factory", None)).await;
    let response = smf
        .modify(
            upf_seid(&plain),
            vec![node_command(vec![Operation::new(op::READ, node::ID)])],
        )
        .await;
    assert_eq!(cause_of(&response), cause::SERVICE_NOT_SUPPORTED);
}

#[tokio::test]
async fn bridge_and_port_management() {
    let (memory, _, addr) = bridged_upf().await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let first = smf.establish_with(1, ethernet_session("factory", Some(BII))).await;
    let seid = upf_seid(&first);
    let ds_tt = created(&first).unwrap().port;

    // The bridge, read in one MANAGE USER PLANE NODE COMMAND, and the
    // NW-TT port's LLDP settings in a MANAGE PORT COMMAND.
    let response = smf
        .modify(
            seid,
            vec![
                node_command(vec![
                    Operation::new(op::GET_CAPABILITIES, 0),
                    Operation::new(op::READ, node::ADDRESS),
                    Operation::new(op::READ, node::ID),
                    Operation::new(op::READ, node::NW_TT_PORT_NUMBERS),
                ]),
                port_command(
                    1,
                    vec![
                        Operation::new(op::READ, port::LLDP_TX_INTERVAL),
                        Operation::new(op::READ, port::LLDP_REM_CHASSIS_ID),
                        Operation::new(op::READ, 0x00e9),
                    ],
                ),
            ],
        )
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    let answers = answers(&response);
    assert_eq!(answers.len(), 2);
    let Mgmt::Complete {
        capability: Some(capability),
        status: Some(status),
        ..
    } = &answers[0].1
    else {
        panic!("{answers:?}");
    };
    assert!(matches!(answers[0].0, TscContainer::Node(_)));
    assert!(capability.contains(&node::STATIC_FILTERING_ENTRIES));
    assert_eq!(
        status.values,
        vec![
            (node::ADDRESS, vec![2, 0, 0, 0, 0, 7]),
            (node::ID, vec![0, 0, 0, 0, 0, 0, 0, 7]),
            (node::NW_TT_PORT_NUMBERS, vec![0, 1]),
        ]
    );
    assert!(matches!(answers[1].0, TscContainer::Port { port: 1, .. }));
    let Mgmt::Complete {
        status: Some(status), ..
    } = &answers[1].1
    else {
        panic!("{answers:?}");
    };
    assert_eq!(status.values, vec![(port::LLDP_TX_INTERVAL, vec![0, 30])]);
    assert_eq!(
        status.errors,
        vec![
            (port::LLDP_REM_CHASSIS_ID, nw_cause::VALUE_UNAVAILABLE),
            (0x00e9, nw_cause::NOT_SUPPORTED),
        ]
    );

    // A static filtering entry to the session's DS-TT port: frames to the
    // address go to the session before the UE has sent from it.
    let mac = [2, 0, 0, 0, 0, 0x42];
    let entry = StaticEntry {
        mac,
        vid: 0,
        port: ds_tt,
    };
    let response = smf
        .modify(
            seid,
            vec![node_command(vec![Operation::with_value(
                op::SET,
                node::STATIC_FILTERING_ENTRIES,
                StaticEntry::encode_all(&[entry]),
            )])],
        )
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    let key = MacKey {
        network: 1,
        vlan: 0,
        mac,
    };
    let session = memory.uplink.lock().unwrap().values().next().unwrap().session;
    assert_eq!(memory.macs.lock().unwrap().get(&key), Some(&session));
    // Another UE sending from the address does not take it.
    let other = smf.establish_with(2, ethernet_session("factory", None)).await;
    assert_eq!(cause_of(&other), cause::REQUEST_ACCEPTED);
    let other_session = memory
        .uplink
        .lock()
        .unwrap()
        .values()
        .map(|r| r.session)
        .find(|s| *s != session)
        .unwrap();
    memory.uplink_frame(other_session, key);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(memory.macs.lock().unwrap().get(&key), Some(&session), "static: stays");
    // The session goes, and the entry with it.
    smf.request(m::SESSION_DELETION_REQUEST, Some(seid), vec![]).await;
    assert_eq!(memory.macs.lock().unwrap().get(&key), None);

    // A container that is not a management message fails the request.
    let again = smf.establish_with(3, ethernet_session("factory", Some(BII))).await;
    let response = smf
        .modify(
            upf_seid(&again),
            vec![TscContainer::Node(vec![9, 9]).to_ie(tsc_ie::REQUEST)],
        )
        .await;
    assert_eq!(cause_of(&response), cause::MANDATORY_IE_INCORRECT);
}

#[tokio::test]
async fn notifications_until_acknowledged() {
    let (_, sessions, addr) = bridged_upf().await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let first = smf.establish_with(0x51, ethernet_session("factory", Some(BII))).await;
    let seid = upf_seid(&first);
    let response = smf
        .modify(
            seid,
            vec![port_command(
                1,
                vec![Operation::new(op::SUBSCRIBE, port::LLDP_REM_CHASSIS_ID)],
            )],
        )
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    // The NW-TT port hears a neighbour.
    sessions
        .with_bridge(1, |b| {
            b.neighbor = Some(corus_upf::session::tsn::Neighbor {
                chassis_subtype: 4,
                chassis_id: vec![2, 0, 0, 0, 0, 0x22],
                port_subtype: 5,
                port_id: b"eth0".to_vec(),
                ttl: 120,
                until: Instant::now() + Duration::from_secs(120),
            })
        })
        .unwrap();
    let report = loop {
        let message = smf.recv(WAIT).await.expect("a Session Report Request");
        if message.message_type() == m::SESSION_REPORT_REQUEST {
            break message;
        }
    };
    assert_eq!(report.header.seid, Some(0x51));
    assert_eq!(
        report.ie(t::REPORT_TYPE).and_then(|r| r.octets()),
        Some(&[REPORT_TYPE_TMIR][..])
    );
    let tsc = TscContainer::from_ie(report.ie(tsc_ie::REPORT).unwrap()).unwrap();
    let TscContainer::Port { port: 1, container } = &tsc[0] else {
        panic!("{tsc:?}");
    };
    let Some(Mgmt::Notify(status)) = Mgmt::decode(container) else {
        panic!("{container:?}");
    };
    assert_eq!(
        status.values,
        vec![(port::LLDP_REM_CHASSIS_ID, vec![2, 0, 0, 0, 0, 0x22])]
    );
    smf.send(&Message::new(
        m::SESSION_REPORT_RESPONSE,
        Some(upf_seid(&first)),
        report.header.sequence_number,
        vec![ies::cause(cause::REQUEST_ACCEPTED)],
    ))
    .await;
    // Acknowledged: nothing more.
    let ack = TscContainer::Port {
        port: 1,
        container: Mgmt::NotifyAck.encode(),
    }
    .to_ie(tsc_ie::REQUEST);
    let response = smf.modify(seid, vec![ack]).await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert!(answers(&response).is_empty());
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Some(m) = smf.recv(Duration::from_millis(200)).await {
            assert_ne!(m.message_type(), m::SESSION_REPORT_REQUEST, "no other report");
        }
    }
}

/// The SMF's side (ADR 0015): an Ethernet session to a TSC DNN asks for
/// the bridge and gets a DS-TT port; a UMIC from the PCF goes to the UPF,
/// and the NW-TT's answer comes back.
#[tokio::test]
async fn smf_bridged_session() {
    use corus_smf::session;
    let (_, _, addr) = bridged_upf().await;
    let n4 = corus_smf::n4::N4::start("127.0.0.1:0".parse().unwrap(), addr)
        .await
        .unwrap();
    assert!(n4.wait_associated(Duration::from_secs(5)).await, "association");
    let rules = session::Rules {
        pdn_type: ies::pdn_type::ETHERNET,
        tsc: true,
        ..Default::default()
    };
    let established = session::establish(&n4, 1, None, "factory", rules).await.unwrap();
    assert_eq!(
        established.bridge,
        Some(CreatedBridgeInfo {
            port: 1000,
            bridge_id: 7
        })
    );
    let command = Mgmt::Command(vec![Operation::new(op::READ, node::ID)]).encode();
    let answers = session::tsc_management(&n4, established.upf_seid, &[TscContainer::Node(command)])
        .await
        .unwrap();
    let [TscContainer::Node(complete)] = answers.as_slice() else {
        panic!("{answers:?}");
    };
    let Some(Mgmt::Complete {
        status: Some(status), ..
    }) = Mgmt::decode(complete)
    else {
        panic!("{complete:?}");
    };
    assert_eq!(status.values, vec![(node::ID, vec![0, 0, 0, 0, 0, 0, 0, 7])]);

    // Without TSC, no bridge.
    let rules = session::Rules {
        pdn_type: ies::pdn_type::ETHERNET,
        ..Default::default()
    };
    let established = session::establish(&n4, 2, None, "factory", rules).await.unwrap();
    assert_eq!(established.bridge, None);
}
