//! MA PDU sessions (ATSSS, TS 29.244 §5.20, ADR 0014) against a raw PFCP
//! peer: per-access uplink tunnels, MARs and the downlink steering they
//! give, access availability, and the PMF's ports.

mod common;

use std::net::Ipv4Addr;

use common::*;
use corus_pfcp::atsss::{
    self as ma, Access, AccessForwarding, AtsssControl, AtsssParameters, Mar, PmfAddress, PmfControl,
};
use corus_pfcp::ies::{self, FTeid, OuterHeaderCreation, apply_action, cause, interface};
use corus_pfcp::types::{ie as t, message as m};
use corus_pfcp::{Ie, Message as Message_};
use corus_upf::config::{Config, PmfConfig};
use corus_upf::pmf::Message;
use corus_upf_common::{ACCESS_MULTI, ACCESS_NON_3GPP, ACTION_DROP, be_key};

const UE: Ipv4Addr = Ipv4Addr::new(10, 45, 0, 7);
const N3IWF: Ipv4Addr = Ipv4Addr::new(10, 210, 0, 2);
const PMF: Ipv4Addr = Ipv4Addr::new(10, 255, 0, 1);

/// An uplink PDR on a chosen F-TEID, from the access of 3GPP Interface
/// Type `kind`, to FAR 9 (the core).
fn uplink_pdr(id: u16, kind: u8) -> Ie {
    Ie::grouped(
        t::CREATE_PDR,
        vec![
            ies::pdr_id(id),
            ies::precedence(255),
            Ie::grouped(
                t::PDI,
                vec![
                    ies::source_interface(interface::ACCESS),
                    FTeid::Choose {
                        ipv4: true,
                        ipv6: false,
                        choose_id: Some(id as u8),
                    }
                    .to_ie(),
                    ies::interface_type(kind),
                ],
            ),
            ies::outer_header_removal(ies::outer_header_removal::GTPU_UDP_IPV4),
            ies::far_id(9),
        ],
    )
}

/// A FAR down the tunnel to `peer` TEID `teid`.
fn access_far(id: u32, peer: Ipv4Addr, teid: u32) -> Ie {
    Ie::grouped(
        t::CREATE_FAR,
        vec![
            ies::far_id(id),
            ies::apply_action(apply_action::FORW),
            Ie::grouped(
                t::FORWARDING_PARAMETERS,
                vec![
                    ies::destination_interface(interface::ACCESS),
                    OuterHeaderCreation::v4(teid, peer).to_ie(),
                ],
            ),
        ],
    )
}

fn forwarding(far_id: u32, weight: Option<u8>, priority: Option<u8>) -> AccessForwarding {
    AccessForwarding {
        far_id,
        weight,
        priority,
        urr_ids: Vec::new(),
        rat_type: None,
    }
}

/// MAR 1: Active-Standby, 3GPP access (FAR 1) active, non-3GPP access
/// (FAR 3) standby.
fn active_standby() -> Mar {
    Mar {
        id: 1,
        functionality: ma::functionality::ATSSS_LL,
        mode: ma::mode::ACTIVE_STANDBY,
        three_gpp: Some(forwarding(1, None, Some(ma::priority::ACTIVE))),
        non_three_gpp: Some(forwarding(3, None, Some(ma::priority::STANDBY))),
        thresholds: None,
        indicator: 0,
    }
}

/// An MA PDU session's rules: an uplink tunnel per access, a downlink PDR
/// with MAR 1 and no FAR ID, the FARs of both accesses, and ATSSS-LL with
/// the PMF asked for.
fn multi_access_rules() -> Vec<Ie> {
    vec![
        uplink_pdr(2, ies::interface_type::N3_3GPP_ACCESS),
        uplink_pdr(3, ies::interface_type::N3_UNTRUSTED_NON_3GPP_ACCESS),
        Ie::grouped(
            t::CREATE_FAR,
            vec![
                ies::far_id(9),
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
                ies::pdr_id(1),
                ies::precedence(255),
                Ie::grouped(
                    t::PDI,
                    vec![
                        ies::source_interface(interface::CORE),
                        ies::UeIpAddress {
                            ipv4: UE,
                            destination: true,
                        }
                        .to_ie(),
                    ],
                ),
                ma::mar_id(1),
            ],
        ),
        access_far(1, GNB, 0x31),
        access_far(3, N3IWF, 0x33),
        active_standby().to_ie(),
        AtsssControl {
            atsss_ll: true,
            pmf: Some(PmfControl::default()),
            ..Default::default()
        }
        .to_ie(),
    ]
}

async fn multi_access_upf() -> (std::sync::Arc<corus_upf::datapath::Memory>, std::net::SocketAddr) {
    let (memory, _, addr) = upf_with_config(Config {
        pmf: PmfConfig {
            address: Some(PMF),
            address6: None,
            ports: (30000, 30003),
        },
        ..Default::default()
    })
    .await;
    (memory, addr)
}

/// The chosen F-TEID of each Created PDR, by PDR ID.
fn created_teids(response: &Message_) -> Vec<(u16, u32)> {
    response
        .all(t::CREATED_PDR)
        .map(|c| {
            let id = ies::read_uint(c.child(t::PDR_ID).unwrap()).unwrap() as u16;
            match FTeid::from_ie(c.child(t::F_TEID).unwrap()).unwrap() {
                FTeid::Assigned { teid, .. } => (id, teid),
                other => panic!("{other:?}"),
            }
        })
        .collect()
}

/// The steering of the session's default QoS flow: share and non-3GPP
/// tunnel TEID.
fn steering(memory: &corus_upf::datapath::Memory) -> Option<(u32, u32, u8)> {
    let steering = memory.steering.lock().unwrap();
    assert!(steering.len() <= 1, "{steering:?}");
    steering
        .values()
        .next()
        .map(|(share, rule)| (*share, rule.teid, rule.action))
}

#[tokio::test]
async fn multi_access_sessions() {
    let (memory, addr) = multi_access_upf().await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;

    let response = smf.establish_with(0x61, multi_access_rules()).await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    let seid = upf_seid(&response);
    // ATSSS-LL, and the PMF's address with a port per access.
    let parameters = AtsssParameters::from_ie(response.ie(t::ATSSS_CONTROL_PARAMETERS).expect("parameters")).unwrap();
    assert_eq!(
        parameters,
        AtsssParameters {
            atsss_ll: true,
            pmf: vec![(
                None,
                PmfAddress {
                    ipv4: Some(PMF),
                    ipv6: None,
                    port_3gpp: 30000,
                    port_non_3gpp: 30001,
                }
            )],
        }
    );
    // Each access's uplink tunnel says which access it is.
    let teids = created_teids(&response);
    assert_eq!(teids.len(), 2, "{teids:?}");
    {
        let uplink = memory.uplink.lock().unwrap();
        for (pdr, teid) in &teids {
            let rule = uplink[&be_key(teid.to_be_bytes())];
            let access = if *pdr == 3 { ACCESS_NON_3GPP } else { 0 };
            assert_eq!(rule.access, access | ACCESS_MULTI, "PDR {pdr}");
        }
        // The downlink rule is the 3GPP access's tunnel.
        let downlink = memory.downlink.lock().unwrap();
        assert_eq!(downlink[&be_key(UE.octets())].teid, be_key(0x31u32.to_be_bytes()));
    }
    let n3iwf_teid = be_key(0x33u32.to_be_bytes());
    // Active-Standby: everything over the active 3GPP access.
    assert_eq!(steering(&memory).map(|s| (s.0, s.1)), Some((100, n3iwf_teid)));

    // The SMF says 3GPP access is unavailable: the standby access.
    let response = smf
        .modify(seid, vec![ma::access_availability(Access::ThreeGpp, false)])
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert_eq!(steering(&memory).map(|s| s.0), Some(0));

    // Load Balancing 60/40, with 3GPP access back.
    let update = ma::update_mar(
        1,
        vec![
            Ie::new(t::STEERING_MODE, vec![ma::mode::LOAD_BALANCING]),
            Ie::grouped(
                t::UPDATE_3GPP_ACCESS_FORWARDING_ACTION_INFORMATION,
                vec![Ie::new(t::WEIGHT, vec![60])],
            ),
            Ie::grouped(
                t::UPDATE_NON_3GPP_ACCESS_FORWARDING_ACTION_INFORMATION,
                vec![Ie::new(t::WEIGHT, vec![40])],
            ),
        ],
    );
    let response = smf
        .modify(seid, vec![update, ma::access_availability(Access::ThreeGpp, true)])
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert_eq!(steering(&memory).map(|s| s.0), Some(60));

    // The UE leaves non-3GPP access: everything over 3GPP access, and no
    // second tunnel.
    let response = smf
        .modify(
            seid,
            vec![ma::update_mar(1, vec![ma::remove_access(Access::NonThreeGpp)])],
        )
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert_eq!(steering(&memory).map(|s| (s.0, s.2)), Some((100, ACTION_DROP)));

    // A modification that fails changes nothing: a MAR whose FAR does not
    // exist, named in the Failed Rule ID.
    let mut bad = active_standby();
    bad.id = 2;
    bad.non_three_gpp = Some(forwarding(77, None, None));
    let response = smf.modify(seid, vec![bad.to_ie()]).await;
    assert_eq!(cause_of(&response), cause::RULE_CREATION_MODIFICATION_FAILURE);
    assert_eq!(
        response.ie(t::FAILED_RULE_ID).and_then(|f| f.octets()),
        Some(&[5u8, 0, 2][..])
    );
    assert_eq!(steering(&memory).map(|s| s.0), Some(100));

    // A MAR a PDR names stays; removed with its PDR, the steering stops.
    let response = smf.modify(seid, vec![ma::remove_mar(1)]).await;
    assert_eq!(cause_of(&response), cause::RULE_CREATION_MODIFICATION_FAILURE);
    assert_eq!(
        response.ie(t::FAILED_RULE_ID).and_then(|f| f.octets()),
        Some(&[0u8, 0, 1][..])
    );
    let response = smf
        .modify(
            seid,
            vec![Ie::grouped(t::REMOVE_PDR, vec![ies::pdr_id(1)]), ma::remove_mar(1)],
        )
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert_eq!(steering(&memory), None);

    // Deleted: the PMF ports are free again.
    let response = smf.request(m::SESSION_DELETION_REQUEST, Some(seid), vec![]).await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    let response = smf.establish_with(0x62, multi_access_rules()).await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    let parameters = AtsssParameters::from_ie(response.ie(t::ATSSS_CONTROL_PARAMETERS).unwrap()).unwrap();
    assert_eq!(parameters.pmf[0].1.port_3gpp, 30000);
}

#[tokio::test]
async fn unsupported_steering_is_rejected() {
    let (memory, addr) = multi_access_upf().await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let changes: [fn(&mut Mar); 2] = [
        |m| m.functionality = ma::functionality::MPTCP,
        |m| m.mode = ma::mode::REDUNDANT,
    ];
    for change in changes {
        let mut mar = active_standby();
        change(&mut mar);
        let mut rules = multi_access_rules();
        rules.retain(|r| r.ty != t::CREATE_MAR);
        rules.push(mar.to_ie());
        let response = smf.establish_with(0x63, rules).await;
        assert_eq!(cause_of(&response), cause::SERVICE_NOT_SUPPORTED);
    }
    // Two MARs on one QoS flow.
    let mut rules = multi_access_rules();
    let mut second = active_standby();
    second.id = 2;
    rules.push(second.to_ie());
    rules.push(Ie::grouped(
        t::CREATE_PDR,
        vec![
            ies::pdr_id(4),
            ies::precedence(255),
            Ie::grouped(
                t::PDI,
                vec![
                    ies::source_interface(interface::CORE),
                    ies::UeIpAddress {
                        ipv4: Ipv4Addr::new(10, 45, 0, 8),
                        destination: true,
                    }
                    .to_ie(),
                ],
            ),
            ma::mar_id(2),
        ],
    ));
    let response = smf.establish_with(0x64, rules).await;
    assert_eq!(cause_of(&response), cause::RULE_CREATION_MODIFICATION_FAILURE);
    assert!(memory.steering.lock().unwrap().is_empty());
    assert!(memory.uplink.lock().unwrap().is_empty());
}

#[tokio::test]
async fn no_pmf_without_an_address() {
    let (memory, _, addr) = upf(Default::default()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let response = smf.establish_with(0x65, multi_access_rules()).await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    let parameters = AtsssParameters::from_ie(response.ie(t::ATSSS_CONTROL_PARAMETERS).unwrap()).unwrap();
    assert!(parameters.atsss_ll);
    assert!(parameters.pmf.is_empty());
    // Without the PMF, its messages are not taken from the uplink.
    assert!(
        memory
            .uplink
            .lock()
            .unwrap()
            .values()
            .all(|r| r.access & ACCESS_MULTI == 0)
    );
    assert_eq!(steering(&memory).map(|s| s.0), Some(100));
}

/// A PMF message from the UE's port 40000 to the PMF's `port`.
fn from_ue(port: u16, message: &Message) -> Vec<u8> {
    corus_upf::pmf::Datagram {
        source: UE.into(),
        destination: PMF.into(),
        source_port: 40000,
        destination_port: port,
        payload: message.encode(),
    }
    .to_ip()
    .unwrap()
}

/// The PMF messages the UPF sent the UE so far, from which port, and down
/// which tunnel (TEID).
fn to_ue(memory: &corus_upf::datapath::Memory) -> Vec<(u32, u16, Message)> {
    memory
        .sent
        .lock()
        .unwrap()
        .iter()
        .filter_map(|(rule, ip)| {
            let d = corus_upf::pmf::Datagram::parse(ip)?;
            assert_eq!(
                (d.source, d.destination, d.destination_port),
                (PMF.into(), UE.into(), 40000)
            );
            Some((
                u32::from_be_bytes(rule.teid.to_ne_bytes()),
                d.source_port,
                Message::decode(&d.payload)?,
            ))
        })
        .collect()
}

#[tokio::test]
async fn pmf_procedures() {
    let (memory, sessions, addr) = upf_with_config(Config {
        pmf: PmfConfig {
            address: Some(PMF),
            address6: None,
            ports: (30000, 30003),
        },
        ..Default::default()
    })
    .await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let mut rules = multi_access_rules();
    // Report access availability (RRCA).
    rules.push(Ie::grouped(
        t::CREATE_SRR,
        vec![ies::srr_id(1), ma::access_availability_control()],
    ));
    let response = smf.establish_with(0x66, rules).await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    let seid = upf_seid(&response);
    let teids = created_teids(&response);
    let teid = |pdr| teids.iter().find(|(p, _)| *p == pdr).unwrap().1;
    let (gnb, n3iwf) = (0x31, 0x33);

    // The UE reports 3GPP access unavailable, over non-3GPP access: the
    // acknowledgement comes back down that access, the downlink moves
    // there, and the SMF hears of it.
    memory.pmf_g_pdu(
        teid(3),
        1,
        &from_ue(
            30001,
            &Message::AccessReport {
                epti: 1,
                three_gpp: false,
                non_three_gpp: true,
            },
        ),
    );
    assert!(until(|| !to_ue(&memory).is_empty()).await);
    assert_eq!(to_ue(&memory), [(n3iwf, 30001, Message::Acknowledgement { epti: 1 })]);
    assert_eq!(steering(&memory).map(|s| s.0), Some(0));
    let report = loop {
        let r = smf.recv(WAIT).await.expect("a Session Report Request");
        if r.message_type() == m::SESSION_REPORT_REQUEST {
            break r;
        }
    };
    smf.send(&Message_::new(
        m::SESSION_REPORT_RESPONSE,
        Some(0),
        report.header.sequence_number,
        vec![ies::cause(cause::REQUEST_ACCEPTED)],
    ))
    .await;
    let availability = report
        .ie(t::SESSION_REPORT)
        .and_then(|s| s.child(t::ACCESS_AVAILABILITY_REPORT))
        .and_then(|a| a.child(t::ACCESS_AVAILABILITY_INFORMATION))
        .map(|i| ma::read_access_availability(i).unwrap());
    assert_eq!(availability, Some((Access::ThreeGpp, false)));

    // An echo request over 3GPP access: answered down it, as long.
    memory.pmf_g_pdu(
        teid(2),
        1,
        &from_ue(
            30000,
            &Message::EchoRequest {
                epti: 2,
                ri: 1,
                length: 24,
            },
        ),
    );
    assert!(until(|| to_ue(&memory).len() == 2).await);
    assert_eq!(
        to_ue(&memory)[1],
        (
            gnb,
            30000,
            Message::EchoResponse {
                epti: 2,
                ri: 1,
                length: 24
            }
        )
    );

    // UE-initiated PLR over non-3GPP access: the UPF counts the uplink
    // packets from the count request to the report request.
    let rule = memory.uplink.lock().unwrap()[&be_key(teid(3).to_be_bytes())];
    let key = corus_upf_common::FlowPolicerKey {
        session: rule.session,
        qfi: rule.qfi,
        access: ACCESS_NON_3GPP,
        _pad: [0; 2],
    };
    let set_uplink = |packets| {
        memory
            .usage
            .lock()
            .unwrap()
            .get_mut(&key)
            .expect("counted per access")
            .uplink_packets = packets;
    };
    set_uplink(10);
    memory.pmf_g_pdu(
        teid(3),
        rule.qfi,
        &from_ue(30001, &Message::PlrCountRequest { epti: 3 }),
    );
    assert!(until(|| to_ue(&memory).len() == 3).await);
    set_uplink(17);
    memory.pmf_g_pdu(
        teid(3),
        rule.qfi,
        &from_ue(
            30001,
            &Message::PlrReportRequest {
                epti: 4,
                restart: false,
            },
        ),
    );
    assert!(until(|| to_ue(&memory).len() == 4).await);
    assert_eq!(
        to_ue(&memory)[2..],
        [
            (n3iwf, 30001, Message::PlrCountResponse { epti: 3 }),
            (
                n3iwf,
                30001,
                Message::PlrReportResponse {
                    epti: 4,
                    count: 7,
                    restart: false
                }
            ),
        ]
    );

    // UE assistance: with both accesses back, Load Balancing with UEAI
    // takes the UE's split until it ends it.
    memory.pmf_g_pdu(
        teid(3),
        1,
        &from_ue(
            30001,
            &Message::AccessReport {
                epti: 5,
                three_gpp: true,
                non_three_gpp: true,
            },
        ),
    );
    let update = ma::update_mar(
        1,
        vec![
            Ie::new(t::STEERING_MODE, vec![ma::mode::LOAD_BALANCING]),
            Ie::new(t::STEERING_MODE_INDICATOR, vec![ma::indicator::UEAI]),
        ],
    );
    let response = smf.modify(seid, vec![update]).await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert_eq!(steering(&memory).map(|s| s.0), Some(50));
    memory.pmf_g_pdu(
        teid(2),
        1,
        &from_ue(30000, &Message::UadProvisioning { epti: 6, three_gpp: 30 }),
    );
    assert!(until(|| steering(&memory).map(|s| s.0) == Some(30)).await);
    memory.pmf_g_pdu(teid(2), 1, &from_ue(30000, &Message::UatCommand { epti: 7 }));
    assert!(until(|| steering(&memory).map(|s| s.0) == Some(50)).await);
    let sent = to_ue(&memory);
    assert!(sent.contains(&(gnb, 30000, Message::UadProvisioningComplete { epti: 6 })));
    assert!(sent.contains(&(gnb, 30000, Message::UatComplete { epti: 7 })));
    drop(sessions);
}

#[tokio::test]
async fn smallest_delay_from_the_upfs_rtt_measurements() {
    let (memory, addr) = multi_access_upf().await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let mut rules = multi_access_rules();
    rules.retain(|r| r.ty != t::CREATE_MAR);
    rules.push(
        Mar {
            mode: ma::mode::SMALLEST_DELAY,
            ..active_standby()
        }
        .to_ie(),
    );
    let response = smf.establish_with(0x67, rules).await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    let teids = created_teids(&response);
    let teid = |pdr| teids.iter().find(|(p, _)| *p == pdr).unwrap().1;
    // Until both are measured, 3GPP access.
    assert_eq!(steering(&memory).map(|s| s.0), Some(100));
    // The UE's messages over each access tell the UPF where it is.
    for (pdr, port) in [(2, 30000), (3, 30001)] {
        let report = Message::AccessReport {
            epti: 1,
            three_gpp: true,
            non_three_gpp: true,
        };
        memory.pmf_g_pdu(teid(pdr), 0, &from_ue(port, &report));
    }
    // The UPF's echoes on each access: non-3GPP access answers at once,
    // 3GPP access 300 ms later.
    let echoes = |port| {
        to_ue(&memory)
            .into_iter()
            .filter(move |(_, p, m)| *p == port && matches!(m, Message::EchoRequest { .. }))
            .collect::<Vec<_>>()
    };
    assert!(until(|| echoes(30000).len() == 3 && echoes(30001).len() == 3).await);
    let answer = |port: u16, pdr: u16| {
        for (_, _, m) in echoes(port) {
            let Message::EchoRequest { epti, ri, length } = m else {
                unreachable!()
            };
            assert!(epti >= corus_upf::pmf::UPF_EPTI);
            memory.pmf_g_pdu(
                teid(pdr),
                0,
                &from_ue(port, &Message::EchoResponse { epti, ri, length }),
            );
        }
    };
    answer(30001, 3);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    answer(30000, 2);
    assert!(until(|| steering(&memory).map(|s| s.0) == Some(0)).await);
}

/// The SMF's MA PDU session (ADR 0014): MAR 1 with 3GPP access, then the
/// N3IWF's tunnel as the standby non-3GPP access, then without it again.
#[tokio::test]
async fn smf_multi_access_session() {
    use corus_smf::session;
    let (memory, addr) = multi_access_upf().await;
    let n4 = corus_smf::n4::N4::start("127.0.0.1:0".parse().unwrap(), addr)
        .await
        .unwrap();
    assert!(
        n4.wait_associated(std::time::Duration::from_secs(5)).await,
        "association"
    );
    let rules = session::Rules {
        multi_access: Some(session::MultiAccess {
            mode: ma::mode::ACTIVE_STANDBY,
            pmf: true,
        }),
        ..Default::default()
    };
    let established = session::establish(&n4, 1, Some(UE), "internet", rules).await.unwrap();
    let atsss = established.atsss.unwrap();
    assert!(atsss.atsss_ll);
    assert_eq!(atsss.pmf.first().and_then(|p| p.1.ipv4), Some(PMF));
    let seid = established.upf_seid;
    session::forward_downlink(&n4, seid, session::Tunnel::v4(Ipv4Addr::new(10, 200, 0, 2), 0x77), None)
        .await
        .unwrap();
    // 3GPP access alone: all of it there.
    assert_eq!(steering(&memory).map(|s| s.0), Some(100));
    let n3iwf = session::Tunnel::v4(N3IWF, 0x99);
    let non_3gpp = session::add_non_3gpp_access(&n4, seid, "internet", (Some(UE), None), n3iwf, true, 0)
        .await
        .unwrap();
    assert_ne!(non_3gpp.teid, established.upf_n3.teid);
    let key = be_key(non_3gpp.teid.to_be_bytes());
    let rule = memory.uplink.lock().unwrap()[&key];
    assert_eq!(
        rule.access & (ACCESS_NON_3GPP | ACCESS_MULTI),
        ACCESS_NON_3GPP | ACCESS_MULTI
    );
    // 3GPP active, the N3IWF's tunnel standing by.
    assert_eq!(steering(&memory).map(|s| (s.0, s.1)), Some((100, 0x99_u32.to_be())));
    session::remove_non_3gpp_access(&n4, seid).await.unwrap();
    assert!(!memory.uplink.lock().unwrap().contains_key(&key));
}
