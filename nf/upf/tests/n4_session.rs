//! Session Modification (TS 29.244 §7.5.4) against a raw PFCP peer: rule
//! changes, usage reports in the response, and rejections that change
//! nothing.

mod common;

use std::net::Ipv4Addr;

use common::*;
use corus_pfcp::Ie;
use corus_pfcp::ies::{self, VolumeMeasurement, cause, report_trigger};
use corus_pfcp::ies::{FSeid, FTeid, interface};
use corus_pfcp::types::ie as t;
use corus_upf::config::N4Config;
use corus_upf_common::{ACTION_DROP, ACTION_FORWARD, Usage, be_key};

const UE: Ipv4Addr = Ipv4Addr::new(10, 45, 0, 9);

/// The Usage Reports (of a Modification Response) by URR ID: trigger and
/// volume.
fn reports(response: &corus_pfcp::Message) -> Vec<(u32, u32, VolumeMeasurement)> {
    response
        .all(t::USAGE_REPORT)
        .map(|r| {
            (
                ies::read_uint(r.child(t::URR_ID).unwrap()).unwrap() as u32,
                ies::read_triggers(r.child(t::USAGE_REPORT_TRIGGER).unwrap()).unwrap(),
                VolumeMeasurement::from_ie(r.child(t::VOLUME_MEASUREMENT).unwrap()).unwrap(),
            )
        })
        .collect()
}

#[tokio::test]
async fn removing_the_mbr_removes_the_limit() {
    let (memory, _, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let established = smf
        .establish_with(
            0x20,
            vec![downlink_pdr(UE, Some(1)), forwarding_far(), qer(1, Some((1000, 2000)))],
        )
        .await;
    let seid = upf_seid(&established);
    let key = be_key(UE.octets());
    assert!(memory.policers.lock().unwrap().contains_key(&key));
    let response = smf
        .modify(
            seid,
            vec![Ie::grouped(t::UPDATE_QER, vec![ies::qer_id(1), ies::mbr(0, 0)])],
        )
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert!(
        memory.policers.lock().unwrap().contains_key(&key),
        "an MBR of 0 is still an MBR"
    );
    let response = smf
        .modify(seid, vec![Ie::grouped(t::REMOVE_QER, vec![ies::qer_id(1)])])
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert!(!memory.policers.lock().unwrap().contains_key(&key), "no MBR, no limit");
}

#[tokio::test]
async fn urrs_created_queried_and_removed() {
    let (memory, _, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let established = smf
        .establish_with(0x21, vec![downlink_pdr(UE, None), forwarding_far()])
        .await;
    let seid = upf_seid(&established);
    let key = be_key(UE.octets());
    assert!(
        !memory.usage.lock().unwrap().contains_key(&key),
        "no URR, nothing counted"
    );

    // A URR created by a modification is counted.
    let response = smf.modify(seid, vec![urr(1)]).await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert!(memory.usage.lock().unwrap().contains_key(&key));
    let traffic = Usage {
        uplink_octets: 100,
        uplink_packets: 1,
        downlink_octets: 1000,
        downlink_packets: 2,
    };
    memory.usage.lock().unwrap().insert(key, traffic);

    // Queried: an immediate report.
    let response = smf
        .modify(seid, vec![Ie::grouped(t::QUERY_URR, vec![ies::urr_id(1)])])
        .await;
    let expected = VolumeMeasurement {
        uplink_octets: 100,
        downlink_octets: 1000,
        uplink_packets: 1,
        downlink_packets: 2,
    };
    assert_eq!(reports(&response), vec![(1, report_trigger::IMMER, expected)]);

    // A second URR measures from its creation, not from the session's.
    smf.modify(seid, vec![urr(2)]).await;
    let more = Usage {
        downlink_octets: 1500,
        downlink_packets: 3,
        ..traffic
    };
    memory.usage.lock().unwrap().insert(key, more);
    // QAURR: every URR.
    let response = smf.modify(seid, vec![Ie::new(t::PFCPSMREQ_FLAGS, vec![0x04])]).await;
    let since = VolumeMeasurement {
        uplink_octets: 0,
        downlink_octets: 500,
        uplink_packets: 0,
        downlink_packets: 1,
    };
    assert_eq!(
        reports(&response),
        vec![(1, report_trigger::IMMER, since), (2, report_trigger::IMMER, since)]
    );

    // Removed: its final report, then no more.
    let response = smf
        .modify(seid, vec![Ie::grouped(t::REMOVE_URR, vec![ies::urr_id(1)])])
        .await;
    assert_eq!(
        reports(&response),
        vec![(1, report_trigger::TERMR, VolumeMeasurement::default())]
    );
    let response = smf.modify(seid, vec![Ie::new(t::PFCPSMREQ_FLAGS, vec![0x04])]).await;
    assert_eq!(reports(&response).len(), 1, "only URR 2 is left");
}

#[tokio::test]
async fn a_rejected_modification_changes_nothing() {
    let (_, _, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let established = smf
        .establish_with(0x22, vec![downlink_pdr(UE, None), forwarding_far()])
        .await;
    let seid = upf_seid(&established);
    let far = |id| {
        Ie::grouped(
            t::CREATE_FAR,
            vec![ies::far_id(id), ies::apply_action(ies::apply_action::DROP)],
        )
    };
    let update = |id| {
        Ie::grouped(
            t::UPDATE_FAR,
            vec![ies::far_id(id), ies::apply_action(ies::apply_action::FORW)],
        )
    };

    // FAR 9 is created, then the update of FAR 99 fails: all of it is
    // rejected, with the SMF's SEID.
    let response = smf.modify(seid, vec![far(9), update(99)]).await;
    assert_eq!(cause_of(&response), cause::RULE_CREATION_MODIFICATION_FAILURE);
    let failed = response.ie(t::FAILED_RULE_ID).unwrap().octets().unwrap().to_vec();
    assert_eq!(failed, [1, 0, 0, 0, 99], "FAR 99");
    assert_eq!(response.header.seid, Some(0x22), "the SMF's SEID");
    let response = smf.modify(seid, vec![update(9)]).await;
    assert_eq!(
        cause_of(&response),
        cause::RULE_CREATION_MODIFICATION_FAILURE,
        "FAR 9 was not kept"
    );

    // A missing mandatory IE is named.
    let response = smf
        .modify(
            seid,
            vec![Ie::grouped(
                t::UPDATE_FAR,
                vec![ies::apply_action(ies::apply_action::FORW)],
            )],
        )
        .await;
    assert_eq!(cause_of(&response), cause::MANDATORY_IE_MISSING);
    let offending = response.ie(t::OFFENDING_IE).unwrap().octets().unwrap().to_vec();
    assert_eq!(offending, t::FAR_ID.to_be_bytes());

    // An unknown session: SEID 0.
    let response = smf.modify(0xdead, vec![]).await;
    assert_eq!(cause_of(&response), cause::SESSION_CONTEXT_NOT_FOUND);
    assert_eq!(response.header.seid, Some(0));
}

/// An uplink PDR (from Access, on an F-TEID the UPF chooses) with FAR 2
/// and QER `qer`; FAR 2 forwards to Core.
fn uplink_rules(qer: u32) -> Vec<Ie> {
    let pdr = Ie::grouped(
        t::CREATE_PDR,
        vec![
            ies::pdr_id(2),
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
                ],
            ),
            ies::far_id(2),
            ies::qer_id(qer),
        ],
    );
    let far = Ie::grouped(
        t::CREATE_FAR,
        vec![
            ies::far_id(2),
            ies::apply_action(ies::apply_action::FORW),
            Ie::grouped(
                t::FORWARDING_PARAMETERS,
                vec![ies::destination_interface(interface::CORE)],
            ),
        ],
    );
    vec![pdr, far]
}

/// The F-TEID in a Created or Updated PDR IE of `ty`.
fn chosen_teid(response: &corus_pfcp::Message, ty: u16) -> u32 {
    let ie = response.ie(ty).expect("a created or updated PDR");
    match FTeid::from_ie(ie.child(t::F_TEID).unwrap()).unwrap() {
        FTeid::Assigned { teid, .. } => teid,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn gates_pdr_updates_and_a_new_cp_seid() {
    let (memory, _, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    // QER 1 with its uplink gate closed (Gate Status UL = 1).
    let closed_up = Ie::grouped(t::CREATE_QER, vec![ies::qer_id(1), Ie::new(t::GATE_STATUS, vec![0x04])]);
    let mut rules = vec![downlink_pdr(UE, Some(1)), forwarding_far(), closed_up];
    rules.extend(uplink_rules(1));
    let established = smf.establish_with(0x23, rules).await;
    assert_eq!(cause_of(&established), cause::REQUEST_ACCEPTED);
    let seid = upf_seid(&established);
    let teid = chosen_teid(&established, t::CREATED_PDR);
    assert_ne!(teid, 0);
    let uplink = |memory: &corus_upf::datapath::Memory, teid: u32| {
        memory
            .uplink
            .lock()
            .unwrap()
            .get(&be_key(teid.to_be_bytes()))
            .copied()
            .unwrap()
    };
    let downlink = |memory: &corus_upf::datapath::Memory| {
        memory
            .downlink
            .lock()
            .unwrap()
            .get(&be_key(UE.octets()))
            .copied()
            .unwrap()
    };
    assert_eq!(uplink(&memory, teid).action, ACTION_DROP, "uplink gate closed");
    assert_eq!(downlink(&memory).action, ACTION_FORWARD, "downlink gate open");

    // Gates swapped.
    let response = smf
        .modify(
            seid,
            vec![Ie::grouped(
                t::UPDATE_QER,
                vec![ies::qer_id(1), Ie::new(t::GATE_STATUS, vec![0x01])],
            )],
        )
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert_eq!(uplink(&memory, teid).action, ACTION_FORWARD);
    assert_eq!(downlink(&memory).action, ACTION_DROP);

    // A Create QER without a Gate Status is rejected.
    let response = smf
        .modify(seid, vec![Ie::grouped(t::CREATE_QER, vec![ies::qer_id(5)])])
        .await;
    assert_eq!(cause_of(&response), cause::MANDATORY_IE_MISSING);

    // Update PDR: a new F-TEID for the uplink, chosen by the UPF; the old
    // one goes.
    let new_pdi = Ie::grouped(
        t::PDI,
        vec![
            ies::source_interface(interface::ACCESS),
            FTeid::Choose {
                ipv4: true,
                ipv6: false,
                choose_id: None,
            }
            .to_ie(),
        ],
    );
    let response = smf
        .modify(seid, vec![Ie::grouped(t::UPDATE_PDR, vec![ies::pdr_id(2), new_pdi])])
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    let moved = chosen_teid(&response, t::UPDATED_PDR);
    assert_ne!(moved, teid);
    assert!(!memory.uplink.lock().unwrap().contains_key(&be_key(teid.to_be_bytes())));
    assert_eq!(uplink(&memory, moved).action, ACTION_FORWARD);
    // Update PDR: the downlink to another FAR, which drops.
    let drop_far = Ie::grouped(
        t::CREATE_FAR,
        vec![ies::far_id(3), ies::apply_action(ies::apply_action::DROP)],
    );
    let open = Ie::grouped(t::UPDATE_QER, vec![ies::qer_id(1), Ie::new(t::GATE_STATUS, vec![0])]);
    smf.modify(seid, vec![open]).await;
    assert_eq!(downlink(&memory).action, ACTION_FORWARD);
    let response = smf
        .modify(
            seid,
            vec![
                drop_far,
                Ie::grouped(t::UPDATE_PDR, vec![ies::pdr_id(1), ies::far_id(3)]),
            ],
        )
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert_eq!(downlink(&memory).action, ACTION_DROP);

    // A new CP F-SEID: responses carry it from then on.
    let fseid = FSeid {
        seid: 0x99,
        ipv4: Some(Ipv4Addr::LOCALHOST),
        ipv6: None,
    };
    let response = smf.modify(seid, vec![fseid.to_ie()]).await;
    assert_eq!(response.header.seid, Some(0x99));
    let response = smf.modify(seid, vec![]).await;
    assert_eq!(response.header.seid, Some(0x99));
}

#[tokio::test]
async fn volume_thresholds_and_quotas_by_direction() {
    let (memory, _, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    // URR 1: a report when 500 downlink octets have passed (VOLTH). URR 2:
    // a quota of 100 uplink octets (VOLQU).
    let threshold = Ie::grouped(
        t::CREATE_URR,
        vec![
            ies::urr_id(1),
            ies::measurement_method(ies::MEASUREMENT_METHOD_VOLUM),
            ies::reporting_triggers(report_trigger::VOLTH),
            ies::Volume {
                downlink: Some(500),
                ..Default::default()
            }
            .to_ie(t::VOLUME_THRESHOLD),
        ],
    );
    let quota = Ie::grouped(
        t::CREATE_URR,
        vec![
            ies::urr_id(2),
            ies::measurement_method(ies::MEASUREMENT_METHOD_VOLUM),
            ies::reporting_triggers(report_trigger::VOLQU),
            ies::Volume {
                uplink: Some(100),
                ..Default::default()
            }
            .to_ie(t::VOLUME_QUOTA),
        ],
    );
    smf.establish_with(0x24, vec![downlink_pdr(UE, None), forwarding_far(), threshold, quota])
        .await;
    let key = be_key(UE.octets());
    let set = |ul, dl| {
        memory.usage.lock().unwrap().insert(
            key,
            Usage {
                uplink_octets: ul,
                uplink_packets: 1,
                downlink_octets: dl,
                downlink_packets: 1,
            },
        )
    };
    let report = |m: &corus_pfcp::Message| -> Vec<(u32, u32)> {
        m.all(t::USAGE_REPORT_80)
            .map(|r| {
                (
                    ies::read_uint(r.child(t::URR_ID).unwrap()).unwrap() as u32,
                    ies::read_triggers(r.child(t::USAGE_REPORT_TRIGGER).unwrap()).unwrap(),
                )
            })
            .collect()
    };

    // 600 downlink octets: over the threshold, not the uplink quota.
    set(50, 600);
    let r = smf.recv(WAIT).await.expect("a threshold report");
    assert_eq!(report(&r), vec![(1, report_trigger::VOLTH)]);
    smf.send(&corus_pfcp::Message::new(
        corus_pfcp::types::message::SESSION_REPORT_RESPONSE,
        Some(0),
        r.header.sequence_number,
        vec![ies::cause(cause::REQUEST_ACCEPTED)],
    ))
    .await;
    let downlink = || memory.downlink.lock().unwrap().get(&key).unwrap().action;
    assert_eq!(downlink(), ACTION_FORWARD);

    // 150 uplink octets: the quota is used up and traffic stops.
    set(150, 700);
    let r = smf.recv(WAIT).await.expect("a quota report");
    assert_eq!(report(&r), vec![(2, report_trigger::VOLQU)]);
    assert_eq!(downlink(), ACTION_DROP);
}
