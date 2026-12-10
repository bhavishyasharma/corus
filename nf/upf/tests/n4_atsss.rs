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
use corus_pfcp::{Ie, Message};
use corus_upf::config::{Config, PmfConfig};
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
fn created_teids(response: &Message) -> Vec<(u16, u32)> {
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
