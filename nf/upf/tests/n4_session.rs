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

/// The usage counter of the UE's QoS flow `qfi`.
fn flow(memory: &corus_upf::datapath::Memory, qfi: u8) -> corus_upf_common::FlowPolicerKey {
    corus_upf_common::FlowPolicerKey {
        session: memory.session_of(be_key(UE.octets())),
        qfi,
        access: 0,
        _pad: [0; 2],
    }
}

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
    assert!(memory.policers.lock().unwrap().contains_key(&memory.session_of(key)));
    let response = smf
        .modify(
            seid,
            vec![Ie::grouped(t::UPDATE_QER, vec![ies::qer_id(1), ies::mbr(0, 0)])],
        )
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert!(
        memory.policers.lock().unwrap().contains_key(&memory.session_of(key)),
        "an MBR of 0 is still an MBR"
    );
    let response = smf
        .modify(seid, vec![Ie::grouped(t::REMOVE_QER, vec![ies::qer_id(1)])])
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert!(
        !memory.policers.lock().unwrap().contains_key(&memory.session_of(key)),
        "no MBR, no limit"
    );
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
    assert!(
        !memory.usage.lock().unwrap().contains_key(&flow(&memory, 0)),
        "no URR, nothing counted"
    );

    // A URR created by a modification is counted.
    let response = smf.modify(seid, vec![urr(1)]).await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert!(memory.usage.lock().unwrap().contains_key(&flow(&memory, 0)));
    let traffic = Usage {
        uplink_octets: 100,
        uplink_packets: 1,
        downlink_octets: 1000,
        downlink_packets: 2,
    };
    memory.usage.lock().unwrap().insert(flow(&memory, 0), traffic);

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
    memory.usage.lock().unwrap().insert(flow(&memory, 0), more);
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
    uplink_rules_with(qer, true)
}

/// [`uplink_rules`], with or without Outer Header Removal.
fn uplink_rules_with(qer: u32, remove_gtpu: bool) -> Vec<Ie> {
    let mut pdr = Ie::grouped(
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
    if remove_gtpu && let corus_pfcp::Value::Grouped(ies) = &mut pdr.value {
        ies.push(ies::outer_header_removal(ies::outer_header_removal::GTPU_UDP_IPV4));
    }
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
    // Without Outer Header Removal the UPF would have to forward G-PDUs
    // to the core as they are: refused, naming the PDR.
    let mut refused = vec![downlink_pdr(UE, Some(1)), forwarding_far(), qer(1, None)];
    refused.extend(uplink_rules_with(1, false));
    let response = smf.establish_with(0x2f, refused).await;
    assert_eq!(cause_of(&response), cause::RULE_CREATION_MODIFICATION_FAILURE);
    let failed = response.ie(t::FAILED_RULE_ID).unwrap().octets().unwrap().to_vec();
    assert_eq!(failed, [0, 0, 2], "PDR 2");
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
            flow(&memory, 0),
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

#[tokio::test]
async fn buffering_by_the_bar() {
    use corus_pfcp::ies::{OuterHeaderCreation, apply_action};
    use corus_pfcp::types::message as m;
    let (memory, _, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    // UE in CM-IDLE: FAR 1 buffers and notifies, after 200 ms (BAR 1),
    // holding at most 2 packets. The default QoS flow has QFI 5.
    let buffer = Ie::grouped(
        t::CREATE_FAR,
        vec![
            ies::far_id(1),
            ies::apply_action(apply_action::BUFF | apply_action::NOCP),
        ],
    );
    let qfi5 = Ie::grouped(
        t::CREATE_QER,
        vec![ies::qer_id(1), Ie::new(t::GATE_STATUS, vec![0]), ies::qfi(5)],
    );
    let bar = Ie::grouped(
        t::CREATE_BAR,
        vec![
            Ie::new(t::BAR_ID, vec![1]),
            Ie::new(t::DOWNLINK_DATA_NOTIFICATION_DELAY, vec![4]),
            Ie::new(t::SUGGESTED_BUFFERING_PACKETS_COUNT, vec![2]),
        ],
    );
    let established = smf
        .establish_with(0x25, vec![downlink_pdr(UE, Some(1)), buffer, qfi5, bar])
        .await;
    assert_eq!(cause_of(&established), cause::REQUEST_ACCEPTED);
    let seid = upf_seid(&established);
    let key = be_key(UE.octets());
    let mut packet = vec![0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 201, 0, 2];
    packet.extend_from_slice(&UE.octets());
    let started = std::time::Instant::now();
    for _ in 0..3 {
        memory.downlink_packet(key, &packet);
    }
    let report = smf.recv(WAIT).await.expect("a downlink data report");
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(200),
        "notification delay"
    );
    assert_eq!(report.message_type(), m::SESSION_REPORT_REQUEST);
    let dldr = report.ie(t::DOWNLINK_DATA_REPORT).unwrap();
    let info = dldr.child(t::DOWNLINK_DATA_SERVICE_INFORMATION).unwrap();
    assert_eq!(info.octets().unwrap(), [0x02, 5], "QFI 5");
    let answer = |drobu: bool, seq| {
        let mut ies = vec![ies::cause(cause::REQUEST_ACCEPTED)];
        if drobu {
            ies.push(Ie::new(t::PFCPSRRSP_FLAGS, vec![0x01]));
        }
        corus_pfcp::Message::new(m::SESSION_REPORT_RESPONSE, Some(0), seq, ies)
    };
    smf.send(&answer(false, report.header.sequence_number)).await;

    // The UE is back: the two packets held (of three) go to the gNB.
    let forward = |action| {
        Ie::grouped(
            t::UPDATE_FAR,
            vec![
                ies::far_id(1),
                ies::apply_action(action),
                Ie::grouped(
                    t::UPDATE_FORWARDING_PARAMETERS,
                    vec![OuterHeaderCreation::v4(0x77, GNB).to_ie()],
                ),
            ],
        )
    };
    smf.modify(seid, vec![forward(apply_action::FORW)]).await;
    assert_eq!(memory.sent.lock().unwrap().len(), 2, "the suggested count");

    // Idle again; the SMF answers the report with DROBU: dropped.
    smf.modify(seid, vec![forward(apply_action::BUFF | apply_action::NOCP)])
        .await;
    memory.downlink_packet(key, &packet);
    let report = smf.recv(WAIT).await.expect("a downlink data report");
    smf.send(&answer(true, report.header.sequence_number)).await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    smf.modify(seid, vec![forward(apply_action::FORW)]).await;
    assert_eq!(memory.sent.lock().unwrap().len(), 2, "nothing more");
}

#[tokio::test]
async fn time_based_reporting() {
    use corus_pfcp::types::message as m;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let (memory, _, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let urr = |id: u32, method: u8, triggers: u32, extra: Vec<Ie>| {
        let mut ies = vec![
            ies::urr_id(id),
            ies::measurement_method(method),
            ies::reporting_triggers(triggers),
        ];
        ies.extend(extra);
        Ie::grouped(t::CREATE_URR, ies)
    };
    let seconds = |ty, s| ies::uint(ty, s, 4);
    // URR 1: duration; start and stop of traffic (inactivity 1 s), and a
    // time threshold of 2 s. URR 2: volume, linked to URR 1. URR 3: a time
    // quota of 3 s.
    let rules = vec![
        downlink_pdr(UE, None),
        forwarding_far(),
        urr(
            1,
            ies::MEASUREMENT_METHOD_DURAT,
            report_trigger::START | report_trigger::STOPT | report_trigger::TIMTH,
            vec![seconds(t::INACTIVITY_DETECTION_TIME, 1), seconds(t::TIME_THRESHOLD, 2)],
        ),
        urr(
            2,
            ies::MEASUREMENT_METHOD_VOLUM,
            report_trigger::LIUSA_REPORTING,
            vec![ies::uint(t::LINKED_URR_ID, 1, 4)],
        ),
        urr(
            3,
            ies::MEASUREMENT_METHOD_DURAT,
            report_trigger::TIMQU,
            vec![seconds(t::TIME_QUOTA, 3)],
        ),
    ];
    smf.establish_with(0x26, rules).await;
    let key = be_key(UE.octets());

    let flowing = Arc::new(AtomicBool::new(true));
    let pump = {
        let memory = memory.clone();
        let flowing = flowing.clone();
        tokio::spawn(async move {
            let mut n = 0u64;
            while flowing.load(Ordering::Relaxed) {
                n += 1;
                memory.usage.lock().unwrap().insert(
                    flow(&memory, 0),
                    Usage {
                        downlink_octets: 100 * n,
                        downlink_packets: n,
                        ..Default::default()
                    },
                );
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        })
    };
    let mut seen: Vec<(u32, u32, Option<u64>)> = Vec::new();
    // Traffic for 5 s, then none.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        if std::time::Instant::now() + std::time::Duration::from_secs(5) > deadline {
            flowing.store(false, Ordering::Relaxed);
        }
        let Some(r) = smf.recv(std::time::Duration::from_millis(500)).await else {
            continue;
        };
        if r.message_type() != m::SESSION_REPORT_REQUEST {
            continue;
        }
        for u in r.all(t::USAGE_REPORT_80) {
            let id = ies::read_uint(u.child(t::URR_ID).unwrap()).unwrap() as u32;
            let trigger = ies::read_triggers(u.child(t::USAGE_REPORT_TRIGGER).unwrap()).unwrap();
            let duration = u.child(t::DURATION_MEASUREMENT).map(|d| ies::read_uint(d).unwrap());
            if !seen.iter().any(|(i, t, _)| *i == id && *t == trigger) {
                seen.push((id, trigger, duration));
            }
        }
        smf.send(&corus_pfcp::Message::new(
            m::SESSION_REPORT_RESPONSE,
            Some(0),
            r.header.sequence_number,
            vec![ies::cause(cause::REQUEST_ACCEPTED)],
        ))
        .await;
    }
    pump.abort();
    let has = |id, trigger| seen.iter().find(|(i, t, _)| *i == id && t & trigger != 0);
    assert!(has(1, report_trigger::START).is_some(), "{seen:?}");
    let (_, _, duration) = has(1, report_trigger::TIMTH).expect("a time threshold report");
    assert!(duration.unwrap() >= 2, "{seen:?}");
    assert!(has(1, report_trigger::STOPT).is_some(), "{seen:?}");
    assert!(has(2, report_trigger::LIUSA).is_some(), "linked to URR 1: {seen:?}");
    assert!(has(3, report_trigger::TIMQU).is_some(), "{seen:?}");
    let action = memory.downlink.lock().unwrap().get(&key).unwrap().action;
    assert_eq!(action, ACTION_DROP, "the time quota is used up");
}

#[tokio::test]
async fn flows_by_precedence_marking_and_gbr() {
    use corus_pfcp::ies::outer_header_removal as ohr;
    let (memory, _, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let flow_pdr = |id: u16, from: u8, precedence: u32, filter: &str, qer: u32| {
        let mut pdi = vec![ies::source_interface(from), ies::sdf_filter(filter)];
        let mut extra = vec![];
        if from == interface::ACCESS {
            pdi.push(
                FTeid::Choose {
                    ipv4: true,
                    ipv6: false,
                    choose_id: Some(1),
                }
                .to_ie(),
            );
            extra.push(ies::outer_header_removal(ohr::GTPU_UDP_IPV4));
        } else {
            pdi.push(
                ies::UeIpAddress {
                    ipv4: UE,
                    destination: true,
                }
                .to_ie(),
            );
        }
        let mut ies = vec![
            ies::pdr_id(id),
            ies::precedence(precedence),
            Ie::grouped(t::PDI, pdi),
            ies::far_id(1),
            ies::qer_id(qer),
        ];
        ies.extend(extra);
        Ie::grouped(t::CREATE_PDR, ies)
    };
    let flow_qer = |id: u32, qfi: u8, gbr: bool| {
        let mut ies = vec![ies::qer_id(id), Ie::new(t::GATE_STATUS, vec![0]), ies::qfi(qfi)];
        if gbr {
            ies.push(ies::mbr(2000, 2000));
            ies.push(ies::gbr(1000, 1000));
        }
        Ie::grouped(t::CREATE_QER, ies)
    };
    // FAR 1 marks the outer header DSCP EF (ToS 0xb8).
    let far = Ie::grouped(
        t::CREATE_FAR,
        vec![
            ies::far_id(1),
            ies::apply_action(ies::apply_action::FORW),
            Ie::grouped(
                t::FORWARDING_PARAMETERS,
                vec![
                    ies::destination_interface(interface::ACCESS),
                    corus_pfcp::ies::OuterHeaderCreation::v4(0x77, GNB).to_ie(),
                    Ie::new(t::TRANSPORT_LEVEL_MARKING, vec![0xb8, 0xff]),
                ],
            ),
        ],
    );
    // Reflective QoS and a Paging Policy Indicator (TS 29.244 §8.2.88,
    // §8.2.116) on QERs.
    let marked = |qer: Ie, extra: Vec<Ie>| match qer.value {
        corus_pfcp::Value::Grouped(mut ies) => {
            ies.extend(extra);
            Ie::grouped(t::CREATE_QER, ies)
        }
        _ => unreachable!(),
    };
    let rqi = || Ie::new(t::RQI, vec![1]);
    let rules = vec![
        downlink_pdr(UE, Some(1)),
        far,
        marked(
            flow_qer(1, 1, false),
            vec![rqi(), Ie::new(t::PAGING_POLICY_INDICATOR, vec![2])],
        ),
        // UDP from 10.201.0.2 (precedence 10, QFI 3); UDP from port 5000
        // (precedence 5, QFI 4, GBR); and uplink to port 5000.
        flow_pdr(3, interface::CORE, 10, "permit out 17 from 10.201.0.2 to assigned", 3),
        marked(flow_qer(3, 3, false), vec![rqi()]),
        flow_pdr(4, interface::CORE, 5, "permit out 17 from any 5000 to assigned", 4),
        flow_qer(4, 4, true),
        flow_pdr(5, interface::ACCESS, 5, "permit out 17 from any 5000 to assigned", 4),
    ];
    let established = smf.establish_with(0x27, rules).await;
    assert_eq!(cause_of(&established), cause::REQUEST_ACCEPTED);
    let ue = be_key(UE.octets());
    let remote = be_key([10, 201, 0, 2]);
    // Both match; the lower precedence value wins.
    assert_eq!(memory.qfi(ue, remote, 17, 5000), Some(4));
    assert_eq!(memory.qfi(ue, remote, 17, 5001), Some(3));
    assert_eq!(
        memory.qfi(ue, be_key([10, 201, 0, 3]), 6, 80),
        Some(1),
        "the default flow"
    );
    let downlink = *memory.downlink.lock().unwrap().get(&ue).unwrap();
    assert_eq!(downlink.tos, 0xb8, "the FAR's transport level marking");
    assert_eq!(
        (downlink.rqi, downlink.ppi),
        (1, corus_upf_common::PPI_PRESENT | 2),
        "the default flow's RQI and PPI"
    );
    let marks = |qfi| {
        let flows = memory.flows.lock().unwrap();
        let f = flows.values().find(|f| f.qfi == qfi).copied().unwrap();
        (f.rqi, f.ppi)
    };
    assert_eq!(marks(3), (1, 0), "QFI 3: RQI");
    assert_eq!(marks(4), (0, 0), "QFI 4: neither");
    assert_eq!(memory.ul_flows.lock().unwrap().len(), 1, "the uplink flow");
    let policers = memory.flow_policers.lock().unwrap();
    let gbr = |qfi| {
        policers
            .values()
            .zip(policers.keys())
            .find(|(_, k)| k.qfi == qfi)
            .map(|(p, _)| p.gbr)
    };
    assert_eq!(gbr(4), Some(1), "a GBR flow, not held to the AMBR");
}

#[tokio::test]
async fn urrs_measure_their_pdrs() {
    let (memory, _, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    // URR 1 on the downlink PDR (default flow, QFI 0 here); URR 2 on a
    // flow's downlink PDR (QFI 4).
    let with_urr = |pdr: Ie, urr: u32| match pdr.value {
        corus_pfcp::Value::Grouped(mut ies) => {
            ies.push(ies::urr_id(urr));
            Ie::grouped(t::CREATE_PDR, ies)
        }
        _ => unreachable!(),
    };
    let flow_pdr = Ie::grouped(
        t::CREATE_PDR,
        vec![
            ies::pdr_id(4),
            ies::precedence(5),
            Ie::grouped(
                t::PDI,
                vec![
                    ies::source_interface(interface::CORE),
                    ies::sdf_filter("permit out 17 from any 5000 to assigned"),
                    ies::UeIpAddress {
                        ipv4: UE,
                        destination: true,
                    }
                    .to_ie(),
                ],
            ),
            ies::far_id(1),
            ies::qer_id(4),
        ],
    );
    let qfi4 = Ie::grouped(
        t::CREATE_QER,
        vec![ies::qer_id(4), Ie::new(t::GATE_STATUS, vec![0]), ies::qfi(4)],
    );
    let rules = vec![
        with_urr(downlink_pdr(UE, None), 1),
        forwarding_far(),
        with_urr(flow_pdr, 2),
        qfi4,
        urr(1),
        urr(2),
    ];
    let established = smf.establish_with(0x28, rules).await;
    assert_eq!(cause_of(&established), cause::REQUEST_ACCEPTED);
    let seid = upf_seid(&established);
    let usage = |ul, dl| Usage {
        uplink_octets: ul,
        uplink_packets: 1,
        downlink_octets: dl,
        downlink_packets: 1,
    };
    memory.usage.lock().unwrap().insert(flow(&memory, 0), usage(10, 1000));
    memory.usage.lock().unwrap().insert(flow(&memory, 4), usage(20, 300));
    let response = smf.modify(seid, vec![Ie::new(t::PFCPSMREQ_FLAGS, vec![0x04])]).await;
    let got: Vec<(u32, u64, u64)> = reports(&response)
        .into_iter()
        .map(|(id, _, v)| (id, v.uplink_octets, v.downlink_octets))
        .collect();
    // Downlink PDRs only: no uplink; each its own flow.
    assert_eq!(got, vec![(1, 0, 1000), (2, 0, 300)]);
}

/// A QoS flow leaves a URR's PDRs (a PCC rule removed, a modification
/// undone): the next report is the traffic since the last, not the
/// counts' wrapped difference, which a CHF would take off a balance.
#[tokio::test]
async fn a_urr_survives_its_pdrs_leaving() {
    let (memory, _, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let with_urr = |pdr: Ie| match pdr.value {
        corus_pfcp::Value::Grouped(mut ies) => {
            ies.push(ies::urr_id(1));
            Ie::grouped(t::CREATE_PDR, ies)
        }
        _ => unreachable!(),
    };
    let media = Ie::grouped(
        t::CREATE_PDR,
        vec![
            ies::pdr_id(4),
            ies::precedence(5),
            Ie::grouped(
                t::PDI,
                vec![
                    ies::source_interface(interface::CORE),
                    ies::sdf_filter("permit out 17 from any 4000 to assigned"),
                    ies::UeIpAddress {
                        ipv4: UE,
                        destination: true,
                    }
                    .to_ie(),
                ],
            ),
            ies::far_id(1),
            ies::qer_id(4),
        ],
    );
    let qfi4 = Ie::grouped(
        t::CREATE_QER,
        vec![ies::qer_id(4), Ie::new(t::GATE_STATUS, vec![0]), ies::qfi(4)],
    );
    let rules = vec![
        with_urr(downlink_pdr(UE, None)),
        forwarding_far(),
        with_urr(media),
        qfi4,
        urr(1),
    ];
    let established = smf.establish_with(0x29, rules).await;
    assert_eq!(cause_of(&established), cause::REQUEST_ACCEPTED);
    let seid = upf_seid(&established);
    let down = |octets| Usage {
        downlink_octets: octets,
        downlink_packets: 1,
        ..Usage::default()
    };
    let query = Ie::new(t::PFCPSMREQ_FLAGS, vec![0x04]);
    let downlink = |response: &corus_pfcp::Message| -> Vec<u64> {
        reports(response)
            .into_iter()
            .map(|(_, _, v)| v.downlink_octets)
            .collect()
    };
    memory.usage.lock().unwrap().insert(flow(&memory, 0), down(1000));
    memory.usage.lock().unwrap().insert(flow(&memory, 4), down(300));
    let response = smf.modify(seid, vec![query.clone()]).await;
    assert_eq!(downlink(&response), vec![1300], "both flows");

    // The media PDR goes, and its flow's counter with it; 100 more octets
    // on the default flow.
    let response = smf
        .modify(seid, vec![Ie::grouped(t::REMOVE_PDR, vec![ies::pdr_id(4)])])
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    memory.usage.lock().unwrap().remove(&flow(&memory, 4));
    memory.usage.lock().unwrap().insert(flow(&memory, 0), down(1100));
    let response = smf.modify(seid, vec![query]).await;
    assert_eq!(downlink(&response), vec![100], "since the last report, not wrapped");
}

#[tokio::test]
async fn data_networks_by_network_instance() {
    use corus_pfcp::ies::outer_header_removal as ohr;
    let ims = corus_upf::config::N6Network {
        network_instances: vec!["ims".into()],
        interface: "n6-ims".into(),
        gateway: None,
    };
    let (_, routing, addr) = upf_with_networks(vec![ims]).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let uplink = |network: &str| {
        Ie::grouped(
            t::CREATE_FAR,
            vec![
                ies::far_id(2),
                ies::apply_action(ies::apply_action::FORW),
                Ie::grouped(
                    t::FORWARDING_PARAMETERS,
                    vec![
                        ies::destination_interface(interface::CORE),
                        ies::network_instance(network),
                    ],
                ),
            ],
        )
    };
    let uplink_pdr = Ie::grouped(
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
            ies::outer_header_removal(ohr::GTPU_UDP_IPV4),
        ],
    );
    let established = smf
        .establish_with(
            0x29,
            vec![downlink_pdr(UE, None), forwarding_far(), uplink_pdr, uplink("ims")],
        )
        .await;
    assert_eq!(cause_of(&established), cause::REQUEST_ACCEPTED);
    let seid = upf_seid(&established);
    let routes = || routing.routes.lock().unwrap().clone();
    assert_eq!(routes().get(&UE), Some(&0), "routed to the ims network");

    // The default data network: no route of its own.
    let to_internet = Ie::grouped(
        t::UPDATE_FAR,
        vec![
            ies::far_id(2),
            Ie::grouped(t::UPDATE_FORWARDING_PARAMETERS, vec![ies::network_instance("internet")]),
        ],
    );
    smf.modify(seid, vec![to_internet]).await;
    assert!(routes().is_empty());
    let back = Ie::grouped(
        t::UPDATE_FAR,
        vec![
            ies::far_id(2),
            Ie::grouped(t::UPDATE_FORWARDING_PARAMETERS, vec![ies::network_instance("ims")]),
        ],
    );
    smf.modify(seid, vec![back]).await;
    assert_eq!(routes().get(&UE), Some(&0));
    let deleted = smf
        .request(corus_pfcp::types::message::SESSION_DELETION_REQUEST, Some(seid), vec![])
        .await;
    assert_eq!(cause_of(&deleted), cause::REQUEST_ACCEPTED);
    assert!(routes().is_empty(), "gone with the session");
}

#[tokio::test]
async fn ue_addresses_chosen_by_the_upf() {
    use corus_pfcp::types::message as m;
    let config = corus_upf::config::Config {
        n3: corus_upf::config::N3Config {
            address: N3,
            address6: None,
            interface: "lo".into(),
        },
        ue_pools: vec![corus_upf::config::UePool {
            dnn: "internet".into(),
            network_instance: None,
            ranges: vec![(Ipv4Addr::new(10, 60, 0, 1), Ipv4Addr::new(10, 60, 0, 2))],
            ipv6_ranges: Vec::new(),
        }],
        ..Default::default()
    };
    let memory = std::sync::Arc::new(corus_upf::datapath::Memory::default());
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    corus_upf::serve(&config, socket, memory.clone(), std::future::pending())
        .await
        .unwrap();
    let mut smf = Peer::new(addr).await;
    let setup = smf
        .request(
            m::ASSOCIATION_SETUP_REQUEST,
            None,
            vec![SMF.to_ie(), ies::recovery_time_stamp(1)],
        )
        .await;
    let features = setup.ie(t::UP_FUNCTION_FEATURES).unwrap().octets().unwrap().to_vec();
    assert!(features.len() >= 3 && features[2] & 0x04 != 0, "UEIP: {features:02x?}");

    // A downlink PDR asking for a destination address (CHV4, S/D).
    let chv4 = || {
        Ie::grouped(
            t::CREATE_PDR,
            vec![
                ies::pdr_id(1),
                ies::precedence(255),
                Ie::grouped(
                    t::PDI,
                    vec![
                        ies::source_interface(interface::CORE),
                        ies::network_instance("internet"),
                        Ie::new(t::UE_IP_ADDRESS, vec![0x10 | 0x04]),
                    ],
                ),
                ies::far_id(1),
            ],
        )
    };
    let chosen = |response: &corus_pfcp::Message| {
        let created = response.ie(t::CREATED_PDR).expect("a created PDR");
        ies::UeIpAddress::from_ie(created.child(t::UE_IP_ADDRESS).expect("the UE address")).unwrap()
    };
    let first = smf.establish_with(0x30, vec![chv4(), forwarding_far()]).await;
    assert_eq!(cause_of(&first), cause::REQUEST_ACCEPTED);
    let a = chosen(&first);
    assert_eq!(a.ipv4, Ipv4Addr::new(10, 60, 0, 1));
    assert!(a.destination);
    assert!(memory.downlink.lock().unwrap().contains_key(&be_key(a.ipv4.octets())));
    let second = smf.establish_with(0x31, vec![chv4(), forwarding_far()]).await;
    assert_eq!(chosen(&second).ipv4, Ipv4Addr::new(10, 60, 0, 2));
    let third = smf.establish_with(0x32, vec![chv4(), forwarding_far()]).await;
    assert_eq!(cause_of(&third), cause::NO_RESOURCES_AVAILABLE, "the pool is used up");

    // Freed with its session.
    let deleted = smf
        .request(m::SESSION_DELETION_REQUEST, Some(upf_seid(&first)), vec![])
        .await;
    assert_eq!(cause_of(&deleted), cause::REQUEST_ACCEPTED);
    let again = smf.establish_with(0x33, vec![chv4(), forwarding_far()]).await;
    assert_eq!(chosen(&again).ipv4, Ipv4Addr::new(10, 60, 0, 1));
}

#[tokio::test]
async fn applications_by_their_pfds() {
    use corus_pfcp::types::message as m;
    let (memory, _, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let pfds = |flows: &[&str]| {
        let contents: Vec<Ie> = flows
            .iter()
            .map(|f| {
                let mut v = vec![0x01, 0];
                v.extend_from_slice(&(f.len() as u16).to_be_bytes());
                v.extend_from_slice(f.as_bytes());
                Ie::new(t::PFD_CONTENTS, v)
            })
            .collect();
        let mut entry = vec![Ie::new(t::APPLICATION_ID, b"video".to_vec())];
        if !contents.is_empty() {
            entry.push(Ie::grouped(t::PFD_CONTEXT, contents));
        }
        vec![Ie::grouped(t::APPLICATION_ID_S_PFDS, entry)]
    };
    let provisioned = smf
        .request(
            m::PFD_MANAGEMENT_REQUEST,
            None,
            pfds(&["permit out 17 from 10.201.0.2 5000 to assigned"]),
        )
        .await;
    assert_eq!(cause_of(&provisioned), cause::REQUEST_ACCEPTED);

    // The application's PDR: QFI 7, URR 2 reporting its start.
    let app_pdr = Ie::grouped(
        t::CREATE_PDR,
        vec![
            ies::pdr_id(7),
            ies::precedence(5),
            Ie::grouped(
                t::PDI,
                vec![
                    ies::source_interface(interface::CORE),
                    Ie::new(t::APPLICATION_ID, b"video".to_vec()),
                    ies::UeIpAddress {
                        ipv4: UE,
                        destination: true,
                    }
                    .to_ie(),
                ],
            ),
            ies::far_id(1),
            ies::qer_id(7),
            ies::urr_id(2),
        ],
    );
    let qfi7 = Ie::grouped(
        t::CREATE_QER,
        vec![ies::qer_id(7), Ie::new(t::GATE_STATUS, vec![0]), ies::qfi(7)],
    );
    let start = Ie::grouped(
        t::CREATE_URR,
        vec![
            ies::urr_id(2),
            ies::measurement_method(ies::MEASUREMENT_METHOD_VOLUM),
            ies::reporting_triggers(report_trigger::START),
        ],
    );
    let established = smf
        .establish_with(
            0x34,
            vec![downlink_pdr(UE, None), forwarding_far(), app_pdr, qfi7, start],
        )
        .await;
    assert_eq!(cause_of(&established), cause::REQUEST_ACCEPTED);
    let ue = be_key(UE.octets());
    let remote = be_key([10, 201, 0, 2]);
    assert_eq!(memory.qfi(ue, remote, 17, 5000), Some(7), "the application's flow");
    assert_eq!(memory.qfi(ue, remote, 17, 5001), Some(0), "not the application");

    // Its traffic starts: reported with the application.
    memory.usage.lock().unwrap().insert(
        flow(&memory, 7),
        Usage {
            downlink_octets: 100,
            downlink_packets: 1,
            ..Default::default()
        },
    );
    let report = smf.recv(WAIT).await.expect("a start report");
    let usage = report.ie(t::USAGE_REPORT_80).unwrap();
    let detected = usage
        .child(t::APPLICATION_DETECTION_INFORMATION)
        .expect("the application");
    assert_eq!(detected.child(t::APPLICATION_ID).unwrap().octets().unwrap(), b"video");

    // New PFDs: the session follows them; none: the application matches
    // nothing.
    smf.request(
        m::PFD_MANAGEMENT_REQUEST,
        None,
        pfds(&["permit out 17 from 10.201.0.2 6000 to assigned"]),
    )
    .await;
    assert_eq!(memory.qfi(ue, remote, 17, 5000), Some(0));
    assert_eq!(memory.qfi(ue, remote, 17, 6000), Some(7));
    smf.request(m::PFD_MANAGEMENT_REQUEST, None, vec![]).await;
    assert_eq!(memory.qfi(ue, remote, 17, 6000), Some(0), "all PFDs removed");
}

/// A PDR on an F-TEID the UPF chooses (CHOOSE ID `choose`), from `src`,
/// removing GTP-U, with FAR `far` and, if any, SDF filter `filter`.
fn tunnel_pdr(id: u16, src: u8, choose: u8, far: u32, filter: Option<&str>) -> Ie {
    let mut pdi = vec![
        ies::source_interface(src),
        FTeid::Choose {
            ipv4: true,
            ipv6: false,
            choose_id: Some(choose),
        }
        .to_ie(),
    ];
    if src == interface::CORE {
        pdi.push(
            ies::UeIpAddress {
                ipv4: UE,
                destination: true,
            }
            .to_ie(),
        );
    }
    pdi.extend(filter.map(ies::sdf_filter));
    Ie::grouped(
        t::CREATE_PDR,
        vec![
            ies::pdr_id(id),
            ies::precedence(if filter.is_some() { 10 } else { 255 }),
            Ie::grouped(t::PDI, pdi),
            ies::far_id(far),
            ies::outer_header_removal(ies::outer_header_removal::GTPU_UDP_IPV4),
        ],
    )
}

/// FAR `id`, forwarding to `dst`, through a tunnel to `peer` TEID `teid` if
/// given.
fn far_to(id: u32, dst: u8, tunnel: Option<(Ipv4Addr, u32)>) -> Ie {
    let mut parameters = vec![ies::destination_interface(dst)];
    parameters.extend(tunnel.map(|(ipv4, teid)| corus_pfcp::ies::OuterHeaderCreation::v4(teid, ipv4).to_ie()));
    Ie::grouped(
        t::CREATE_FAR,
        vec![
            ies::far_id(id),
            ies::apply_action(ies::apply_action::FORW),
            Ie::grouped(t::FORWARDING_PARAMETERS, parameters),
        ],
    )
}

#[tokio::test]
async fn n9_tunnels_and_an_uplink_classifier() {
    use corus_upf_common::{ACTION_TUNNEL, ROUTE_TUNNEL};
    let (memory, _, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let psa = Ipv4Addr::new(10, 210, 0, 9);
    let teids = |response: &corus_pfcp::Message| -> Vec<(u16, u32)> {
        response
            .all(t::CREATED_PDR)
            .map(|c| {
                let id = ies::read_uint(c.child(t::PDR_ID).unwrap()).unwrap() as u16;
                let FTeid::Assigned { teid, .. } = FTeid::from_ie(c.child(t::F_TEID).unwrap()).unwrap() else {
                    panic!()
                };
                (id, teid)
            })
            .collect()
    };
    let key = |teid: u32| be_key(teid.to_be_bytes());

    // An intermediate UPF: uplink from the gNB on to the PSA over N9,
    // downlink from the PSA on to the gNB.
    let established = smf
        .establish_with(
            0x40,
            vec![
                tunnel_pdr(1, interface::ACCESS, 1, 1, None),
                far_to(1, interface::CORE, Some((psa, 0x900))),
                tunnel_pdr(2, interface::CORE, 2, 2, None),
                far_to(2, interface::ACCESS, Some((GNB, 0x77))),
            ],
        )
        .await;
    assert_eq!(cause_of(&established), cause::REQUEST_ACCEPTED);
    let created = teids(&established);
    let (up, down) = (created[0].1, created[1].1);
    let rule = |teid: u32| {
        *memory
            .uplink
            .lock()
            .unwrap()
            .get(&key(teid))
            .unwrap_or_else(|| panic!("no uplink rule for TEID {teid:#x}"))
    };
    let tunnel = |teid| *memory.relays.lock().unwrap().get(&key(teid)).unwrap();
    assert_eq!((rule(up).action, rule(up).toward_ue), (ACTION_TUNNEL, 0));
    assert_eq!(tunnel(up).teid, key(0x900));
    assert_eq!(tunnel(up).gnb_ipv4, be_key(psa.octets()), "to the PSA");
    assert_eq!((rule(down).action, rule(down).toward_ue), (ACTION_TUNNEL, 1));
    assert_eq!(rule(down).ue_ipv4, be_key(UE.octets()), "to the UE only");
    assert_eq!(tunnel(down).gnb_ipv4, be_key(GNB.octets()), "to the gNB");

    // An uplink classifier: out to N6 here, but traffic to 10.220.0.5 goes
    // on to the remote PSA.
    let ulcl = smf
        .establish_with(
            0x41,
            vec![
                tunnel_pdr(5, interface::ACCESS, 1, 1, None),
                far_to(1, interface::CORE, None),
                tunnel_pdr(
                    3,
                    interface::ACCESS,
                    1,
                    3,
                    Some("permit out ip from 10.220.0.5 to assigned"),
                ),
                far_to(3, interface::CORE, Some((psa, 0x901))),
                downlink_pdr(UE, None),
                Ie::grouped(
                    t::CREATE_FAR,
                    vec![ies::far_id(9), ies::apply_action(ies::apply_action::DROP)],
                ),
            ],
        )
        .await;
    assert_eq!(cause_of(&ulcl), cause::REQUEST_ACCEPTED);
    let local = teids(&ulcl)[0].1;
    assert_eq!(
        rule(local).action,
        corus_upf_common::ACTION_FORWARD,
        "the default: N6 here"
    );
    assert_ne!(rule(local).flows, 0);
    assert_eq!(tunnel(local).teid, key(0x901), "the branch's tunnel");
    let branched = memory
        .ul_flows
        .lock()
        .unwrap()
        .values()
        .any(|v| v.route == ROUTE_TUNNEL);
    assert!(branched, "the branch's filter routes on to the PSA");

    // Two tunnels from one TEID: refused.
    let two = smf
        .establish_with(
            0x42,
            vec![
                tunnel_pdr(1, interface::ACCESS, 1, 1, None),
                far_to(1, interface::CORE, Some((psa, 0x902))),
                tunnel_pdr(
                    3,
                    interface::ACCESS,
                    1,
                    3,
                    Some("permit out ip from 10.220.0.5 to assigned"),
                ),
                far_to(3, interface::CORE, Some((Ipv4Addr::new(10, 210, 0, 10), 0x903))),
            ],
        )
        .await;
    assert_eq!(cause_of(&two), cause::RULE_CREATION_MODIFICATION_FAILURE);
}

/// CP to UP data forwarding (ADR 0007's Router Advertisement path): a PDR
/// from the CP function, on an F-TEID the UPF gives on its N4 address,
/// whose packets go on down the gNB's tunnel.
#[tokio::test]
async fn packets_from_the_cp_function() {
    use corus_upf_common::ACTION_TUNNEL;
    let (memory, _, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let established = smf
        .establish_with(
            0x50,
            vec![
                tunnel_pdr(9, interface::CP_FUNCTION, 9, 9, None),
                far_to(9, interface::ACCESS, Some((GNB, 0x77))),
            ],
        )
        .await;
    assert_eq!(cause_of(&established), cause::REQUEST_ACCEPTED);
    let created = established.ie(t::CREATED_PDR).unwrap();
    let FTeid::Assigned { teid, ipv4, .. } = FTeid::from_ie(created.child(t::F_TEID).unwrap()).unwrap() else {
        panic!()
    };
    assert_eq!(ipv4, Some(Ipv4Addr::LOCALHOST), "the N4 address, not N3's");
    let key = be_key(teid.to_be_bytes());
    let rule = memory.uplink.lock().unwrap()[&key];
    assert_eq!((rule.action, rule.toward_ue), (ACTION_TUNNEL, 1));

    // A packet from the SMF goes down the gNB's tunnel.
    let n3 = corus_upf::n3::N3::new(N3);
    let ra = [0x60, 0, 0, 0, 0, 0, 58, 255];
    let from_smf = corus_gtpu::downlink_g_pdu(teid, 0, &ra);
    let sent = memory.n3_message(&n3, &from_smf, "127.0.0.1:2152".parse().unwrap());
    let (octets, to) = sent.expect("relayed");
    assert_eq!(to, std::net::SocketAddr::from((GNB, 2152)));
    assert_eq!(corus_gtpu::parse_g_pdu(&octets).unwrap().payload, ra);
}

/// IPv6 /64s chosen by the UPF (CHV6), alone and with an IPv4 address
/// (ADR 0007).
#[tokio::test]
async fn ue_prefixes_chosen_by_the_upf() {
    use corus_pfcp::types::message as m;
    use std::net::Ipv6Addr;
    let config = corus_upf::config::Config {
        n3: corus_upf::config::N3Config {
            address: N3,
            address6: None,
            interface: "lo".into(),
        },
        ue_pools: vec![corus_upf::config::UePool {
            dnn: "internet".into(),
            network_instance: None,
            ranges: vec![(Ipv4Addr::new(10, 60, 0, 1), Ipv4Addr::new(10, 60, 0, 2))],
            ipv6_ranges: vec![("fd00:46::".parse().unwrap(), "fd00:46:0:1::".parse().unwrap())],
        }],
        ..Default::default()
    };
    let memory = std::sync::Arc::new(corus_upf::datapath::Memory::default());
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    corus_upf::serve(&config, socket, memory.clone(), std::future::pending())
        .await
        .unwrap();
    let mut smf = Peer::new(addr).await;
    smf.request(
        m::ASSOCIATION_SETUP_REQUEST,
        None,
        vec![SMF.to_ie(), ies::recovery_time_stamp(1)],
    )
    .await;

    // A downlink PDR asking for addresses (S/D).
    let choose = |v4: bool| {
        Ie::grouped(
            t::CREATE_PDR,
            vec![
                ies::pdr_id(1),
                ies::precedence(255),
                Ie::grouped(
                    t::PDI,
                    vec![
                        ies::source_interface(interface::CORE),
                        ies::network_instance("internet"),
                        ies::ChooseUe {
                            v4,
                            v6: true,
                            destination: true,
                        }
                        .to_ie(),
                    ],
                ),
                ies::far_id(1),
            ],
        )
    };
    let chosen = |response: &corus_pfcp::Message| {
        let created = response.ie(t::CREATED_PDR).expect("a created PDR");
        ies::UeIp::from_ie(created.child(t::UE_IP_ADDRESS).expect("the UE addresses")).unwrap()
    };
    let prefix = |s: &str| s.parse::<Ipv6Addr>().unwrap();
    let key6 = |a: Ipv6Addr| u64::from_ne_bytes(a.octets()[..8].try_into().unwrap());

    let both = smf.establish_with(0x40, vec![choose(true), forwarding_far()]).await;
    assert_eq!(cause_of(&both), cause::REQUEST_ACCEPTED);
    let ue = chosen(&both);
    assert_eq!(ue.ipv4, Some(Ipv4Addr::new(10, 60, 0, 1)));
    assert_eq!(ue.ipv6, Some(prefix("fd00:46::")));
    assert!(ue.destination);
    assert!(
        memory
            .downlink6
            .lock()
            .unwrap()
            .contains_key(&key6(prefix("fd00:46::")))
    );
    assert!(memory.downlink.lock().unwrap().contains_key(&be_key([10, 60, 0, 1])));

    let v6 = smf.establish_with(0x41, vec![choose(false), forwarding_far()]).await;
    let ue = chosen(&v6);
    assert_eq!((ue.ipv4, ue.ipv6), (None, Some(prefix("fd00:46:0:1::"))));
    let used_up = smf.establish_with(0x42, vec![choose(false), forwarding_far()]).await;
    assert_eq!(
        cause_of(&used_up),
        cause::NO_RESOURCES_AVAILABLE,
        "the /64s are used up"
    );
    // Rejected for want of a /64: the IPv4 address it got goes back.
    let rejected = smf.establish_with(0x43, vec![choose(true), forwarding_far()]).await;
    assert_eq!(cause_of(&rejected), cause::NO_RESOURCES_AVAILABLE);

    // Freed with its session.
    let deleted = smf
        .request(m::SESSION_DELETION_REQUEST, Some(upf_seid(&v6)), vec![])
        .await;
    assert_eq!(cause_of(&deleted), cause::REQUEST_ACCEPTED);
    let again = smf.establish_with(0x44, vec![choose(true), forwarding_far()]).await;
    let ue = chosen(&again);
    assert_eq!(ue.ipv4, Some(Ipv4Addr::new(10, 60, 0, 2)));
    assert_eq!(ue.ipv6, Some(prefix("fd00:46:0:1::")));
}

/// A dual-stack N3 (ADR 0007, 6c): F-TEIDs the UPF chooses carry the
/// addresses asked for, and a tunnel to a gNB with only an IPv6 address
/// goes over IPv6. Without an IPv6 N3, an IPv6 F-TEID cannot be chosen.
#[tokio::test]
async fn n3_over_ipv6() {
    use corus_pfcp::ies::{OuterHeaderCreation, apply_action};
    use std::net::Ipv6Addr;
    let n3_v6: Ipv6Addr = "2001:db8:200::1".parse().unwrap();
    let gnb_v6: Ipv6Addr = "2001:db8:200::2".parse().unwrap();
    let start = |address6| async move {
        let config = corus_upf::config::Config {
            n3: corus_upf::config::N3Config {
                address: N3,
                address6,
                interface: "lo".into(),
            },
            ..Default::default()
        };
        let memory = std::sync::Arc::new(corus_upf::datapath::Memory::default());
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        corus_upf::serve(&config, socket, memory.clone(), std::future::pending())
            .await
            .unwrap();
        let mut smf = Peer::new(addr).await;
        assert_eq!(smf.associate(1).await, cause::REQUEST_ACCEPTED);
        (memory, smf)
    };
    let uplink = |ipv4: bool, ipv6: bool| {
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
                            ipv4,
                            ipv6,
                            choose_id: None,
                        }
                        .to_ie(),
                    ],
                ),
                ies::outer_header_removal(ies::outer_header_removal::GTPU_UDP_IPV6),
                ies::far_id(2),
            ],
        )
    };
    let downlink = Ie::grouped(
        t::CREATE_PDR,
        vec![
            ies::pdr_id(2),
            ies::precedence(255),
            Ie::grouped(
                t::PDI,
                vec![
                    ies::source_interface(interface::CORE),
                    ies::UeIpAddress {
                        ipv4: Ipv4Addr::new(10, 45, 0, 2),
                        destination: true,
                    }
                    .to_ie(),
                ],
            ),
            ies::far_id(1),
        ],
    );
    let to_gnb = Ie::grouped(
        t::CREATE_FAR,
        vec![
            ies::far_id(1),
            ies::apply_action(apply_action::FORW),
            Ie::grouped(
                t::FORWARDING_PARAMETERS,
                vec![
                    ies::destination_interface(interface::ACCESS),
                    OuterHeaderCreation::v6(0x77, gnb_v6).to_ie(),
                ],
            ),
        ],
    );
    let to_core = Ie::grouped(
        t::CREATE_FAR,
        vec![
            ies::far_id(2),
            ies::apply_action(apply_action::FORW),
            Ie::grouped(
                t::FORWARDING_PARAMETERS,
                vec![ies::destination_interface(interface::CORE)],
            ),
        ],
    );

    let (memory, mut smf) = start(Some(n3_v6)).await;
    let response = smf
        .establish_with(
            0x60,
            vec![uplink(false, true), downlink.clone(), to_gnb.clone(), to_core.clone()],
        )
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    let created = response.ie(t::CREATED_PDR).unwrap();
    let FTeid::Assigned { ipv4, ipv6, .. } = FTeid::from_ie(created.child(t::F_TEID).unwrap()).unwrap() else {
        panic!("an assigned F-TEID")
    };
    assert_eq!((ipv4, ipv6), (None, Some(n3_v6)), "IPv6 only, as asked");
    let rule = memory.downlink.lock().unwrap()[&be_key([10, 45, 0, 2])];
    assert_eq!(rule.outer6, 1);
    assert_eq!(rule.gnb_ipv6, gnb_v6.octets());
    assert_eq!(rule.n3_ipv6, n3_v6.octets());
    assert_eq!(rule.far_end(), std::net::IpAddr::V6(gnb_v6));

    let both = smf
        .establish_with(0x61, vec![uplink(true, true), to_core.clone()])
        .await;
    let created = both.ie(t::CREATED_PDR).unwrap();
    let FTeid::Assigned { ipv4, ipv6, .. } = FTeid::from_ie(created.child(t::F_TEID).unwrap()).unwrap() else {
        panic!("an assigned F-TEID")
    };
    assert_eq!((ipv4, ipv6), (Some(N3), Some(n3_v6)), "both");

    // An IPv4-only N3: no IPv6 F-TEID, and no tunnel to an IPv6-only gNB.
    let (_, mut smf) = start(None).await;
    let v6_only = smf
        .establish_with(0x62, vec![uplink(false, true), to_core.clone()])
        .await;
    assert_eq!(cause_of(&v6_only), cause::INVALID_F_TEID_ALLOCATION_OPTION);
    let tunnel = smf
        .establish_with(0x63, vec![uplink(true, false), downlink, to_gnb, to_core])
        .await;
    assert_eq!(cause_of(&tunnel), cause::RULE_CREATION_MODIFICATION_FAILURE);
}

/// An NTP timestamp `seconds` from now.
fn ntp_in(seconds: u64) -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    (now + seconds + 2_208_988_800) << 32
}

/// The downlink Packet Rate Status in a report (of IE type `ty`) for QER 1.
fn rate_status(response: &corus_pfcp::Message, ty: u16) -> ies::PacketRateStatus {
    let report = response.ie(ty).expect("a Packet Rate Status Report");
    assert_eq!(ies::read_uint(report.child(t::QER_ID).unwrap()).unwrap(), 1);
    ies::PacketRateStatus::from_ie(report.child(t::PACKET_RATE_STATUS).unwrap()).unwrap()
}

#[tokio::test]
async fn packet_rates_enforced_queried_and_reported() {
    use corus_pfcp::types::message as m;
    use ies::{PacketRate, PacketRateStatus, Rate, TimeUnit};
    let (memory, _, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let rate = PacketRate {
        downlink: Some(Rate {
            unit: TimeUnit::Minute,
            max: 10,
        }),
        additional_downlink: Some(Rate {
            unit: TimeUnit::Minute,
            max: 2,
        }),
        ..Default::default()
    };
    // The packets left of an earlier session's window (§5.4.15.2).
    let status = PacketRateStatus {
        downlink: Some(3),
        additional_downlink: Some(1),
        validity_time: ntp_in(3600),
        ..Default::default()
    };
    let established = smf
        .establish_with(
            0x21,
            vec![
                downlink_pdr(UE, Some(1)),
                forwarding_far(),
                Ie::grouped(
                    t::CREATE_QER,
                    vec![
                        ies::qer_id(1),
                        Ie::new(t::GATE_STATUS, vec![0]),
                        rate.to_ie(),
                        status.to_ie(),
                        ies::qer_control_indications(true),
                    ],
                ),
            ],
        )
        .await;
    assert_eq!(cause_of(&established), cause::REQUEST_ACCEPTED);
    let seid = upf_seid(&established);
    let session = memory.session_of(be_key(UE.octets()));
    let window = |memory: &corus_upf::datapath::Memory| memory.packet_rates.lock().unwrap()[&session].downlink[0];
    let w = window(&memory);
    assert_eq!((w.max, w.unit_ns, w.initial), (12, 60_000_000_000, 4));
    assert!(
        w.initial_end_ns > 3_500_000_000_000,
        "the status holds for its validity time"
    );
    assert_eq!(
        memory.packet_rates.lock().unwrap()[&session].uplink[0].max,
        0,
        "no uplink rate"
    );

    // Two of the status's packets sent: one left, and the additional one.
    memory.packet_rates.lock().unwrap().get_mut(&session).unwrap().downlink[0].count = 2;
    let faster = PacketRate {
        downlink: Some(Rate {
            unit: TimeUnit::Hour,
            max: 100,
        }),
        ..Default::default()
    };
    let response = smf
        .modify(
            seid,
            vec![
                Ie::grouped(
                    t::QUERY_PACKET_RATE_STATUS_IE_WITHIN_PFCP_SESSION_MODIFICATION_REQUEST,
                    vec![ies::qer_id(1)],
                ),
                Ie::grouped(t::UPDATE_QER, vec![ies::qer_id(1), faster.to_ie()]),
            ],
        )
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    let reported = rate_status(
        &response,
        t::PACKET_RATE_STATUS_REPORT_IE_WITHIN_PFCP_SESSION_MODIFICATION_RESPONSE,
    );
    assert_eq!(
        (reported.uplink, reported.downlink, reported.additional_downlink),
        (None, Some(1), Some(1)),
        "the status before the update (§5.4.15.3 NOTE 2)"
    );
    let w = window(&memory);
    assert_eq!(
        (w.max, w.unit_ns, w.initial),
        (100, 3_600_000_000_000, 0),
        "the new rate installed, the status applied only once"
    );
    // Other changes to the QER keep the window and its count.
    memory.packet_rates.lock().unwrap().get_mut(&session).unwrap().downlink[0].count = 7;
    let response = smf
        .modify(
            seid,
            vec![Ie::grouped(t::UPDATE_QER, vec![ies::qer_id(1), ies::mbr(1000, 2000)])],
        )
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert!(
        response
            .ie(t::PACKET_RATE_STATUS_REPORT_IE_WITHIN_PFCP_SESSION_MODIFICATION_RESPONSE)
            .is_none()
    );
    assert_eq!(window(&memory).count, 7);

    let response = smf.request(m::SESSION_DELETION_REQUEST, Some(seid), vec![]).await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    let reported = rate_status(&response, t::PACKET_RATE_STATUS_REPORT);
    assert!(reported.downlink.is_some(), "RCSR: the status at release");
    assert!(
        !memory.packet_rates.lock().unwrap().contains_key(&session),
        "the limits removed"
    );
}

#[tokio::test]
async fn no_status_report_without_rcsr() {
    use corus_pfcp::types::message as m;
    let (memory, _, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let rate = ies::PacketRate {
        uplink: Some(ies::Rate {
            unit: ies::TimeUnit::Day,
            max: 5,
        }),
        ..Default::default()
    };
    let mut rules = uplink_rules(1);
    rules.push(Ie::grouped(
        t::CREATE_QER,
        vec![ies::qer_id(1), Ie::new(t::GATE_STATUS, vec![0]), rate.to_ie()],
    ));
    let established = smf.establish_with(0x22, rules).await;
    assert_eq!(cause_of(&established), cause::REQUEST_ACCEPTED);
    let rates = memory
        .packet_rates
        .lock()
        .unwrap()
        .values()
        .next()
        .copied()
        .expect("limits installed");
    assert_eq!((rates.uplink[0].max, rates.uplink[0].unit_ns), (5, 86_400_000_000_000));
    let response = smf
        .request(m::SESSION_DELETION_REQUEST, Some(upf_seid(&established)), vec![])
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert!(response.ie(t::PACKET_RATE_STATUS_REPORT).is_none());
    assert!(memory.packet_rates.lock().unwrap().is_empty());
}

/// The QoS Monitoring Reports in the Session Report Requests that come
/// within `for_ms`, answered: SRR, QFI and measurement.
async fn session_reports(smf: &mut Peer, for_ms: u64) -> Vec<(u8, u8, ies::QosMeasurement)> {
    use corus_pfcp::types::message as m;
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(for_ms);
    let mut out = Vec::new();
    while std::time::Instant::now() < deadline {
        let Some(r) = smf.recv(std::time::Duration::from_millis(200)).await else {
            continue;
        };
        if r.message_type() != m::SESSION_REPORT_REQUEST {
            continue;
        }
        smf.send(&corus_pfcp::Message::new(
            m::SESSION_REPORT_RESPONSE,
            Some(0),
            r.header.sequence_number,
            vec![ies::cause(cause::REQUEST_ACCEPTED)],
        ))
        .await;
        if r.ie(t::SESSION_REPORT).is_none() {
            continue;
        }
        assert_eq!(r.ie(t::REPORT_TYPE).unwrap().octets().unwrap(), &[0x20], "SESR");
        out.extend(qos_reports(r.all(t::SESSION_REPORT)));
    }
    out
}

fn qos_reports<'a>(reports: impl Iterator<Item = &'a Ie>) -> Vec<(u8, u8, ies::QosMeasurement)> {
    let mut out = Vec::new();
    for s in reports {
        let srr = ies::read_uint(s.child(t::SRR_ID).unwrap()).unwrap() as u8;
        for q in s.all(t::QOS_MONITORING_REPORT) {
            assert!(q.child(t::TIME_STAMP).is_some());
            out.push((
                srr,
                ies::read_uint(q.child(t::QFI).unwrap()).unwrap() as u8,
                ies::QosMeasurement::from_ie(q.child(t::QOS_MONITORING_MEASUREMENT).unwrap()).unwrap(),
            ));
        }
    }
    out
}

#[tokio::test]
async fn data_rate_monitoring() {
    use corus_pfcp::types::message as m;
    use ies::{QosMonitoringControl, requested_qos as rq};
    use std::sync::atomic::{AtomicBool, Ordering};
    let (memory, _, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let srr = |ty: u16, id: u8, controls: Vec<QosMonitoringControl>| {
        let mut ies = vec![ies::srr_id(id)];
        ies.extend(controls.iter().map(QosMonitoringControl::to_ie));
        Ie::grouped(ty, ies)
    };
    let periodic = QosMonitoringControl {
        qfis: vec![9],
        requested: rq::DLDR | rq::ULDR,
        periodic: true,
        measurement_period: Some(1),
        ..Default::default()
    };
    let established = smf
        .establish_with(
            0x27,
            vec![
                downlink_pdr(UE, Some(1)),
                forwarding_far(),
                Ie::grouped(
                    t::CREATE_QER,
                    vec![ies::qer_id(1), Ie::new(t::GATE_STATUS, vec![0]), ies::qfi(9)],
                ),
                srr(t::CREATE_SRR, 1, vec![periodic.clone()]),
            ],
        )
        .await;
    assert_eq!(cause_of(&established), cause::REQUEST_ACCEPTED);
    let seid = upf_seid(&established);

    // 1 Mbit/s down: 25 000 octets every 200 ms.
    let flowing = std::sync::Arc::new(AtomicBool::new(true));
    let pump = {
        let (memory, flowing) = (memory.clone(), flowing.clone());
        tokio::spawn(async move {
            let started = std::time::Instant::now();
            while flowing.load(Ordering::Relaxed) {
                let ms = started.elapsed().as_millis() as u64;
                memory.usage.lock().unwrap().insert(
                    flow(&memory, 9),
                    Usage {
                        downlink_octets: ms * 125,
                        ..Default::default()
                    },
                );
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
    };
    let reports = session_reports(&mut smf, 5000).await;
    assert!(reports.len() >= 2, "periodic, each second: {reports:?}");
    let (srr_id, qfi, last) = *reports.last().unwrap();
    assert_eq!((srr_id, qfi, last.ul_rate), (1, 9, Some(0)));
    let rate = last.dl_rate.unwrap();
    assert!((900..=1100).contains(&rate), "about 1000 kbit/s down: {reports:?}");

    // Event triggered instead: over 500 kbit/s; the old monitoring stops
    // and is reported.
    let event = QosMonitoringControl {
        qfis: vec![9],
        requested: rq::DLDR,
        event_triggered: true,
        minimum_wait: Some(60),
        rate_thresholds: (Some(500), None),
        ..Default::default()
    };
    let response = smf.modify(seid, vec![srr(t::UPDATE_SRR, 1, vec![event])]).await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    let reports = session_reports(&mut smf, 4500).await;
    assert_eq!(
        reports.iter().filter(|(_, _, m)| m.ul_rate.is_some()).count(),
        1,
        "the periodic monitoring's last report: {reports:?}"
    );
    assert_eq!(
        reports.iter().filter(|(_, _, m)| m.ul_rate.is_none()).count(),
        1,
        "one event, then the Minimum Wait Time: {reports:?}"
    );

    let response = smf.modify(seid, vec![srr(t::UPDATE_SRR, 7, vec![])]).await;
    assert_eq!(
        cause_of(&response),
        cause::RULE_CREATION_MODIFICATION_FAILURE,
        "no SRR 7"
    );

    // Released: the last measurements in the Deletion Response.
    flowing.store(false, Ordering::Relaxed);
    pump.await.unwrap();
    let response = smf.request(m::SESSION_DELETION_REQUEST, Some(seid), vec![]).await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    let last = qos_reports(response.all(t::SESSION_REPORT));
    assert_eq!(last.len(), 1, "{last:?}");
    assert!(last[0].2.dl_rate.is_some());
}

#[tokio::test]
async fn data_rate_monitoring_counts_from_creation() {
    use ies::{QosMonitoringControl, requested_qos as rq};
    let (memory, _, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let control = QosMonitoringControl {
        qfis: vec![9],
        requested: rq::DLDR,
        periodic: true,
        measurement_period: Some(1),
        ..Default::default()
    };
    let established = smf
        .establish_with(
            0x28,
            vec![
                downlink_pdr(UE, Some(1)),
                forwarding_far(),
                Ie::grouped(
                    t::CREATE_QER,
                    vec![ies::qer_id(1), Ie::new(t::GATE_STATUS, vec![0]), ies::qfi(9)],
                ),
                Ie::grouped(t::CREATE_SRR, vec![ies::srr_id(1), control.to_ie()]),
            ],
        )
        .await;
    assert_eq!(cause_of(&established), cause::REQUEST_ACCEPTED);
    // A burst at once, before the reporting has looked at the counts.
    memory.usage.lock().unwrap().insert(
        flow(&memory, 9),
        Usage {
            downlink_octets: 50_000,
            downlink_packets: 40,
            ..Default::default()
        },
    );
    let reports = session_reports(&mut smf, 3500).await;
    assert!(
        reports.iter().any(|(_, _, m)| m.dl_rate.is_some_and(|r| r > 0)),
        "the burst measured: {reports:?}"
    );
}

/// Per QoS flow packet delay (TS 29.244 §5.24.4.3, QFQM): the UPF sends
/// QoS monitoring packets down the flow's tunnel; the gNB's answers, with
/// its time stamps and RAN delays, give the DL, UL and round trip delays
/// in the reports; a period without an answer is a measurement failure.
#[tokio::test]
async fn packet_delay_monitoring() {
    use ies::{QosMonitoringControl, requested_qos as rq};
    let (memory, _, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let control = QosMonitoringControl {
        qfis: vec![9],
        requested: rq::DLPD | rq::ULPD | rq::RPPD,
        periodic: true,
        measurement_period: Some(1),
        ..Default::default()
    };
    let established = smf
        .establish_with(
            0x28,
            vec![
                downlink_pdr(UE, Some(1)),
                forwarding_far(),
                tunnel_pdr(2, interface::ACCESS, 1, 2, None),
                far_to(2, interface::CORE, None),
                Ie::grouped(
                    t::CREATE_QER,
                    vec![ies::qer_id(1), Ie::new(t::GATE_STATUS, vec![0]), ies::qfi(9)],
                ),
                Ie::grouped(t::CREATE_SRR, vec![ies::srr_id(1), control.to_ie()]),
            ],
        )
        .await;
    assert_eq!(cause_of(&established), cause::REQUEST_ACCEPTED);
    let created = established.ie(t::CREATED_PDR).unwrap();
    let FTeid::Assigned { teid: uplink, .. } = FTeid::from_ie(created.child(t::F_TEID).unwrap()).unwrap() else {
        panic!()
    };

    // No answer within the first period: a failure.
    let reports = session_reports(&mut smf, 2500).await;
    assert!(
        !reports.is_empty() && reports.iter().all(|(_, _, m)| m.delay_failure && m.dl_delay.is_none()),
        "{reports:?}"
    );

    // The QoS monitoring packet: no T-PDU, the DL container with QMP and
    // the DL Sending Time Stamp, to the gNB's tunnel.
    let (packet, to) = memory
        .g_pdus
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|(o, _)| o.len() == 24 && o[13] == 0x08)
        .cloned()
        .expect("a QoS monitoring packet");
    assert_eq!(to, std::net::SocketAddr::from((GNB, 2152)));
    assert_eq!(
        (u32::from_be_bytes(packet[4..8].try_into().unwrap()), packet[14]),
        (0x77, 9)
    );
    let stamp = u64::from_be_bytes(packet[15..23].try_into().unwrap());

    // The gNB answers 1 ms after it got the packet (on its own clock), with
    // 4 ms DL and 6 ms UL in the RAN.
    let gnb_clock = 77u64 << 32;
    let fields = corus_gtpu::QosMonitoring {
        dl_sending: stamp,
        dl_received: gnb_clock,
        ul_sending: gnb_clock + (1u64 << 32) / 1000,
        dl_delay: Some(4),
        ul_delay: Some(6),
        n3n9_delay: None,
    };
    let mut answer = vec![0x34, 0xff, 0, 0];
    answer.extend_from_slice(&uplink.to_be_bytes());
    answer.extend_from_slice(&[0, 0, 0, corus_gtpu::PDU_SESSION_CONTAINER]);
    answer.extend(fields.container(9));
    let length = (answer.len() - 8) as u16;
    answer[2..4].copy_from_slice(&length.to_be_bytes());
    let n3 = corus_upf::n3::N3::new(N3);
    assert_eq!(memory.n3_message(&n3, &answer, (GNB, 2152).into()), None);

    let reports = session_reports(&mut smf, 2500).await;
    let measured: Vec<_> = reports.iter().filter(|(_, _, m)| !m.delay_failure).collect();
    assert_eq!(measured.len(), 1, "{reports:?}");
    let (srr, qfi, m) = measured[0];
    assert_eq!((*srr, *qfi), (1, 9));
    // The RAN's part, plus half the N3 round trip (well under a second).
    let (dl, ul, rt) = (m.dl_delay.unwrap(), m.ul_delay.unwrap(), m.rt_delay.unwrap());
    assert!(
        (4..1004).contains(&dl) && (6..1006).contains(&ul) && (10..2010).contains(&rt),
        "{m:?}"
    );
    assert_eq!(dl - 4, ul - 6);
}

/// Traffic steering (TS 29.244 §5.4.8): a FAR's Forwarding Policy sends
/// its PDR's uplink flow to the policy's N6-LAN (the datapath's steering
/// target, by the policy's index); the default uplink PDR's, everything
/// else; PDRs from the N6-LAN are downlink flows; an unknown policy is a
/// rule failure.
#[tokio::test]
async fn traffic_steering() {
    use corus_pfcp::types::message as m;
    use corus_upf::config::{Config, ForwardingPolicy, N3Config};
    use corus_upf_common::ROUTE_STEER;
    let config = Config {
        n3: N3Config {
            address: N3,
            address6: None,
            interface: "lo".into(),
        },
        forwarding_policies: vec![
            ForwardingPolicy {
                identifiers: vec!["antimalware".into()],
                interface: "sf0".into(),
                next_hop: Ipv4Addr::new(10, 203, 0, 2),
            },
            ForwardingPolicy {
                identifiers: vec!["parental".into(), "video".into()],
                interface: "sf1".into(),
                next_hop: Ipv4Addr::new(10, 204, 0, 2),
            },
        ],
        ..Default::default()
    };
    let memory = std::sync::Arc::new(corus_upf::datapath::Memory::default());
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    corus_upf::serve(&config, socket, memory.clone(), std::future::pending())
        .await
        .unwrap();
    let mut smf = Peer::new(addr).await;
    let setup = smf
        .request(
            m::ASSOCIATION_SETUP_REQUEST,
            None,
            vec![SMF.to_ie(), ies::recovery_time_stamp(1)],
        )
        .await;
    let features = setup.ie(t::UP_FUNCTION_FEATURES).unwrap().octets().unwrap().to_vec();
    assert!(features[0] & 0x08 != 0, "TRST: {features:02x?}");

    let steered_far = |id: u32, policy: &str| {
        Ie::grouped(
            t::CREATE_FAR,
            vec![
                ies::far_id(id),
                ies::apply_action(ies::apply_action::FORW),
                Ie::grouped(
                    t::FORWARDING_PARAMETERS,
                    vec![
                        ies::destination_interface(interface::CORE),
                        ies::forwarding_policy(policy),
                    ],
                ),
            ],
        )
    };
    // UDP to port 5000 goes to the parental control chain; UDP from port
    // 6000 coming back from the N6-LAN is downlink, with QFI 5.
    let from_n6_lan = Ie::grouped(
        t::CREATE_PDR,
        vec![
            ies::pdr_id(7),
            ies::precedence(20),
            Ie::grouped(
                t::PDI,
                vec![
                    ies::source_interface(interface::N6_LAN),
                    ies::sdf_filter("permit out 17 from any 6000 to assigned"),
                    ies::UeIpAddress {
                        ipv4: UE,
                        destination: true,
                    }
                    .to_ie(),
                ],
            ),
            ies::far_id(9),
            ies::qer_id(5),
        ],
    );
    let established = smf
        .establish_with(
            0x60,
            vec![
                tunnel_pdr(5, interface::ACCESS, 1, 1, None),
                far_to(1, interface::CORE, None),
                tunnel_pdr(
                    3,
                    interface::ACCESS,
                    1,
                    3,
                    Some("permit out 17 from any 5000 to assigned"),
                ),
                steered_far(3, "parental"),
                downlink_pdr(UE, None),
                from_n6_lan,
                Ie::grouped(
                    t::CREATE_QER,
                    vec![ies::qer_id(5), Ie::new(t::GATE_STATUS, vec![0]), ies::qfi(5)],
                ),
                far_to(9, interface::ACCESS, Some((GNB, 0x77))),
            ],
        )
        .await;
    assert_eq!(cause_of(&established), cause::REQUEST_ACCEPTED);
    let seid = upf_seid(&established);
    let routes = || {
        let mut r: Vec<(u8, u32, u16)> = memory
            .ul_flows
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (v.route, v.index, u16::from_be(k.port)))
            .collect();
        r.sort();
        r
    };
    assert_eq!(routes(), vec![(ROUTE_STEER, 1, 5000)], "to policy 1, port 5000");
    assert!(
        memory.flows.lock().unwrap().values().any(|v| v.qfi == 5),
        "the N6-LAN PDR is a downlink flow"
    );

    // The default uplink steered to the antimalware chain too, behind
    // port 5000's.
    let update = |policy: &str| {
        Ie::grouped(
            t::UPDATE_FAR,
            vec![
                ies::far_id(1),
                Ie::grouped(t::UPDATE_FORWARDING_PARAMETERS, vec![ies::forwarding_policy(policy)]),
            ],
        )
    };
    let response = smf.modify(seid, vec![update("antimalware")]).await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert_eq!(routes(), vec![(ROUTE_STEER, 0, 0), (ROUTE_STEER, 1, 5000)]);

    // A policy the UPF does not have.
    let response = smf.modify(seid, vec![update("nonesuch")]).await;
    assert_eq!(cause_of(&response), cause::RULE_CREATION_MODIFICATION_FAILURE);
    assert_eq!(routes(), vec![(ROUTE_STEER, 0, 0), (ROUTE_STEER, 1, 5000)], "unchanged");
}

/// N6 tunnelling (TS 29.244 §8.2.56 NOTE 5, TS 23.501 §5.6.7): a FAR to
/// the core with an IP-in-IP, UDP/IPv4 or UDP/IPv6 Outer Header Creation
/// sends its PDR's uplink flow through that tunnel (the datapath's N6
/// tunnel, by index; one per endpoint, shared); a downlink PDR with Outer
/// Header Removal IPv4 or UDP/IPv4 is accepted; IP-in-IPv6 is a rule
/// failure.
#[tokio::test]
async fn n6_tunnelling() {
    use corus_pfcp::ies::N6Tunnel;
    use corus_upf_common::ROUTE_N6_TUNNEL;
    let (memory, _, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let ipip = N6Tunnel {
        address: Ipv4Addr::new(10, 201, 0, 2).into(),
        port: None,
    };
    let udp = N6Tunnel {
        address: Ipv4Addr::new(10, 201, 0, 2).into(),
        port: Some(7777),
    };
    let tunnel_far = |id: u32, t: N6Tunnel| {
        Ie::grouped(
            t::CREATE_FAR,
            vec![
                ies::far_id(id),
                ies::apply_action(ies::apply_action::FORW),
                Ie::grouped(
                    t::FORWARDING_PARAMETERS,
                    vec![ies::destination_interface(interface::CORE), t.to_ie()],
                ),
            ],
        )
    };
    let from_tunnel = Ie::grouped(
        t::CREATE_PDR,
        [
            downlink_pdr(UE, None).children().to_vec(),
            vec![ies::outer_header_removal(ies::outer_header_removal::IPV4)],
        ]
        .concat(),
    );
    let established = smf
        .establish_with(
            0x61,
            vec![
                tunnel_pdr(5, interface::ACCESS, 1, 2, None),
                tunnel_far(2, ipip),
                tunnel_pdr(
                    3,
                    interface::ACCESS,
                    1,
                    3,
                    Some("permit out 17 from any 5000 to assigned"),
                ),
                tunnel_far(3, udp),
                from_tunnel,
                forwarding_far(),
            ],
        )
        .await;
    assert_eq!(cause_of(&established), cause::REQUEST_ACCEPTED);
    let seid = upf_seid(&established);
    let routes = || {
        let mut r: Vec<(u8, u32, u16)> = memory
            .ul_flows
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (v.route, v.index, u16::from_be(k.port)))
            .collect();
        r.sort();
        r
    };
    let tunnels = |m: &corus_upf::datapath::Memory| {
        let mut t: Vec<(u32, N6Tunnel)> = m.n6_tunnels.lock().unwrap().iter().map(|(i, t)| (*i, *t)).collect();
        t.sort_by_key(|(i, _)| *i);
        t.into_iter().map(|(_, t)| t).collect::<Vec<_>>()
    };
    let all = tunnels(&memory);
    assert_eq!(all.len(), 2);
    let index = |t: N6Tunnel| all.iter().position(|x| *x == t).unwrap() as u32;
    let mut want = vec![(ROUTE_N6_TUNNEL, index(ipip), 0), (ROUTE_N6_TUNNEL, index(udp), 5000)];
    want.sort();
    assert_eq!(routes(), want);

    // Port 5000's flow moves to the IP-in-IP tunnel: no new one.
    let update = Ie::grouped(
        t::UPDATE_FAR,
        vec![
            ies::far_id(3),
            Ie::grouped(t::UPDATE_FORWARDING_PARAMETERS, vec![ipip.to_ie()]),
        ],
    );
    let response = smf.modify(seid, vec![update]).await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert_eq!(tunnels(&memory).len(), 2);
    want = vec![(ROUTE_N6_TUNNEL, index(ipip), 0), (ROUTE_N6_TUNNEL, index(ipip), 5000)];
    want.sort();
    assert_eq!(routes(), want);

    // UDP/IPv6: a third tunnel.
    let udp6 = N6Tunnel {
        address: "2001:db8:ff::5".parse::<std::net::Ipv6Addr>().unwrap().into(),
        port: Some(7777),
    };
    let update = Ie::grouped(
        t::UPDATE_FAR,
        vec![
            ies::far_id(3),
            Ie::grouped(t::UPDATE_FORWARDING_PARAMETERS, vec![udp6.to_ie()]),
        ],
    );
    let response = smf.modify(seid, vec![update]).await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    let all = tunnels(&memory);
    assert_eq!(all.len(), 3);
    want = vec![(ROUTE_N6_TUNNEL, index(ipip), 0), (ROUTE_N6_TUNNEL, 2, 5000)];
    want.sort();
    assert_eq!(routes(), want);

    // IP-in-IPv6: not supported.
    let v6 = Ie::grouped(
        t::UPDATE_FAR,
        vec![
            ies::far_id(3),
            Ie::grouped(
                t::UPDATE_FORWARDING_PARAMETERS,
                vec![Ie::new(t::OUTER_HEADER_CREATION, [vec![0x20, 0], vec![0; 16]].concat())],
            ),
        ],
    );
    let response = smf.modify(seid, vec![v6]).await;
    assert_eq!(cause_of(&response), cause::RULE_CREATION_MODIFICATION_FAILURE);
    assert_eq!(routes(), want, "unchanged");
}

/// Traffic redirection (TS 29.244 §5.4.7): a FAR to the core with Redirect
/// Information (an IPv4 address) redirects its PDR's uplink flow to that
/// address (the datapath's redirect address, by index; one per address,
/// shared). The UPF announces TREU. A URL is a rule failure: redirecting
/// to it takes an HTTP answer from the UPF.
#[tokio::test]
async fn traffic_redirection() {
    use corus_pfcp::ies::{RedirectInformation, redirect_address_type};
    use corus_upf_common::ROUTE_REDIRECT;
    let (memory, _, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    let setup = smf
        .request(
            corus_pfcp::types::message::ASSOCIATION_SETUP_REQUEST,
            None,
            vec![SMF.to_ie(), ies::recovery_time_stamp(1)],
        )
        .await;
    let features = setup.ie(t::UP_FUNCTION_FEATURES).unwrap().octets().unwrap().to_vec();
    assert!(features[0] & 0x80 != 0, "TREU: {features:02x?}");
    let to = |address_type: u8, address: &str| RedirectInformation {
        address_type,
        address: address.into(),
        other: None,
        port: None,
    };
    let redirect_far = |id: u32, r: RedirectInformation| {
        Ie::grouped(
            t::CREATE_FAR,
            vec![
                ies::far_id(id),
                ies::apply_action(ies::apply_action::FORW),
                Ie::grouped(
                    t::FORWARDING_PARAMETERS,
                    vec![ies::destination_interface(interface::CORE), r.to_ie()],
                ),
            ],
        )
    };
    let portal = to(redirect_address_type::IPV4, "10.201.0.80");
    let established = smf
        .establish_with(
            0x62,
            vec![
                tunnel_pdr(5, interface::ACCESS, 1, 2, None),
                far_to(2, interface::CORE, None),
                tunnel_pdr(3, interface::ACCESS, 1, 3, Some("permit out 6 from any 80 to assigned")),
                redirect_far(3, portal.clone()),
                downlink_pdr(UE, None),
                forwarding_far(),
            ],
        )
        .await;
    assert_eq!(cause_of(&established), cause::REQUEST_ACCEPTED);
    let seid = upf_seid(&established);
    let routes = || {
        let mut r: Vec<(u8, u32, u16)> = memory
            .ul_flows
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (v.route, v.index, u16::from_be(k.port)))
            .collect();
        r.sort();
        r
    };
    assert_eq!(routes(), vec![(ROUTE_REDIRECT, 0, 80)]);
    assert_eq!(
        memory.redirects.lock().unwrap().get(&0),
        Some(&Ipv4Addr::new(10, 201, 0, 80))
    );

    // Redirected to a URL: not supported, and nothing changes.
    let url = Ie::grouped(
        t::UPDATE_FAR,
        vec![
            ies::far_id(3),
            Ie::grouped(
                t::UPDATE_FORWARDING_PARAMETERS,
                vec![to(redirect_address_type::URL, "http://portal.example/").to_ie()],
            ),
        ],
    );
    let response = smf.modify(seid, vec![url]).await;
    assert_eq!(cause_of(&response), cause::RULE_CREATION_MODIFICATION_FAILURE);
    assert_eq!(routes(), vec![(ROUTE_REDIRECT, 0, 80)], "unchanged");
}

/// An Ethernet PDU session's rules on Network Instance `dnn`: its uplink
/// to N6, with proxying, and its downlink (ETHI) to TEID 0x88.
fn ethernet_rules(dnn: &str) -> Vec<Ie> {
    vec![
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
                ies::apply_action(ies::apply_action::FORW),
                Ie::grouped(
                    t::FORWARDING_PARAMETERS,
                    vec![
                        ies::destination_interface(interface::CORE),
                        ies::proxying(ies::proxying::ARP | ies::proxying::INS),
                    ],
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
        far_to(2, interface::ACCESS, Some((GNB, 0x88))),
    ]
}

/// Ethernet and Non-IP (Unstructured) PDU sessions (PDN Type, TS 29.244
/// §8.2.79, ADR 0010). An Ethernet session on a Network Instance with an
/// Ethernet data network gets an uplink rule that sends its frames there
/// and a downlink rule by session (its PDR has ETHI); the MAC addresses
/// its uplink comes from are learned, a limited number, and forgotten
/// with it. With Proxying in its uplink FAR, the IP addresses its ARP and
/// Neighbour Discovery frames show are answered for. A group-addressed
/// frame on its data network is sent down its tunnel. One on another
/// Network Instance, or a Non-IP one without an IPv6 address, is refused
/// with Service not supported.
#[tokio::test]
async fn ethernet_sessions() {
    use corus_upf::config::{Config, EthernetNetwork, N3Config};
    use corus_upf_common::MacKey;
    let config = Config {
        n3: N3Config {
            address: N3,
            address6: None,
            interface: "lo".into(),
        },
        ethernet_networks: vec![EthernetNetwork {
            network_instances: vec!["factory".into()],
            interface: "veth-lan".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let memory = std::sync::Arc::new(corus_upf::datapath::Memory::default());
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    corus_upf::serve(&config, socket, memory.clone(), std::future::pending())
        .await
        .unwrap();
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let refused = |r: &corus_pfcp::Message| {
        cause_of(r) == cause::SERVICE_NOT_SUPPORTED
            && r.ie(t::OFFENDING_IE).and_then(|o| o.octets()) == Some(&t::PDN_TYPE.to_be_bytes()[..])
    };
    let mut other = ethernet_rules("internet");
    other.insert(0, ies::pdn_type(ies::pdn_type::ETHERNET));
    assert!(
        refused(&smf.establish_with(0x71, other).await),
        "no Ethernet data network"
    );
    let mut non_ip = ethernet_rules("factory");
    non_ip.insert(0, ies::pdn_type(ies::pdn_type::NON_IP));
    assert!(refused(&smf.establish_with(0x72, non_ip).await), "Non-IP");

    let mut ethernet = ethernet_rules("factory");
    ethernet.insert(0, ies::pdn_type(ies::pdn_type::ETHERNET));
    let established = smf.establish_with(0x73, ethernet).await;
    assert_eq!(cause_of(&established), cause::REQUEST_ACCEPTED);
    let seid = upf_seid(&established);
    let uplink: Vec<_> = memory.uplink.lock().unwrap().values().copied().collect();
    assert_eq!(uplink.len(), 1);
    assert_eq!(
        (uplink[0].ethernet, uplink[0].ue_ipv4, uplink[0].action),
        (1, 0, ACTION_FORWARD)
    );
    let session = uplink[0].session;
    let downlink = memory.ethernet_downlink.lock().unwrap().get(&session).copied().unwrap();
    assert_eq!((downlink.action, u32::from_be(downlink.teid)), (ACTION_FORWARD, 0x88));
    assert!(memory.downlink.lock().unwrap().is_empty(), "no rule by IP address");

    // Learned from the uplink, up to the limit.
    let key = |i: usize| MacKey {
        network: 7,
        vlan: 0,
        mac: [0x02, 0, 0, 0, (i >> 8) as u8, i as u8],
    };
    for i in 0..corus_upf::session::MAX_MACS + 2 {
        memory.uplink_frame(session, key(i));
    }
    let learned = || memory.macs.lock().unwrap().len();
    for _ in 0..100 {
        if learned() == corus_upf::session::MAX_MACS {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(learned(), corus_upf::session::MAX_MACS);
    assert_eq!(memory.macs.lock().unwrap().get(&key(0)), Some(&session));

    // An ARP frame from the UE shows its IPv4 address; an advertisement,
    // its IPv6 one: both answered for with its MAC address.
    let ue4: std::net::IpAddr = "10.205.0.10".parse().unwrap();
    let ue6: std::net::IpAddr = "fd00:205::10".parse().unwrap();
    memory.uplink_neighbour(session, key(0), ue4);
    memory.uplink_neighbour(session, key(0), ue6);
    let proxied = || memory.proxies.lock().unwrap().clone();
    for _ in 0..100 {
        if proxied().len() == 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let mut ip4 = [0u8; 16];
    ip4[..4].copy_from_slice(&[10, 205, 0, 10]);
    let proxy4 = corus_upf_common::ProxyKey {
        network: 7,
        vlan: 0,
        family: 4,
        _pad: 0,
        ip: ip4,
    };
    assert_eq!(proxied().get(&proxy4), Some(&key(0).mac));
    assert_eq!(proxied().len(), 2);

    // A broadcast on its data network (index 1): down its tunnel, whole.
    let broadcast = [[0xffu8; 6].as_slice(), &[0x02, 0, 0, 0, 5, 2], &[0x88, 0xb5], b"hello"].concat();
    memory.group_frame(1, &broadcast);
    let flooded = || {
        memory
            .sent
            .lock()
            .unwrap()
            .iter()
            .filter(|(r, f)| u32::from_be(r.teid) == 0x88 && *f == broadcast)
            .count()
    };
    for _ in 0..100 {
        if flooded() == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(flooded(), 1);
    memory.group_frame(2, &broadcast);

    // Deleted: its rules and addresses go.
    let deleted = smf
        .request(corus_pfcp::types::message::SESSION_DELETION_REQUEST, Some(seid), vec![])
        .await;
    assert_eq!(cause_of(&deleted), cause::REQUEST_ACCEPTED);
    assert!(memory.ethernet_downlink.lock().unwrap().is_empty());
    assert_eq!(learned(), 0);
    assert!(proxied().is_empty());
    assert_eq!(flooded(), 1, "not to another data network's sessions");
}

/// MAC address reporting (TS 29.244 §5.13.5): a URR with MACAR reports
/// the addresses learned behind the UE, and those quiet for its Ethernet
/// Inactivity Timer, which are forgotten. Ethernet Context Information
/// (§5.13.6) puts addresses behind the UE without reporting them.
#[tokio::test]
async fn mac_address_reporting() {
    use corus_pfcp::types::message as m;
    use corus_upf::config::{Config, EthernetNetwork, N3Config};
    use corus_upf_common::MacKey;
    use report_trigger as rt;
    let config = Config {
        n3: N3Config {
            address: N3,
            address6: None,
            interface: "lo".into(),
        },
        ethernet_networks: vec![EthernetNetwork {
            network_instances: vec!["factory".into()],
            interface: "veth-lan".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let memory = std::sync::Arc::new(corus_upf::datapath::Memory::default());
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    corus_upf::serve(&config, socket, memory.clone(), std::future::pending())
        .await
        .unwrap();
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let mut rules = ethernet_rules("factory");
    if let corus_pfcp::Value::Grouped(pdr) = &mut rules[0].value {
        pdr.push(ies::urr_id(1));
    }
    rules.insert(0, ies::pdn_type(ies::pdn_type::ETHERNET));
    rules.push(Ie::grouped(
        t::CREATE_URR,
        vec![
            ies::urr_id(1),
            ies::measurement_method(ies::MEASUREMENT_METHOD_VOLUM),
            ies::reporting_triggers(rt::MACAR_REPORTING),
            ies::ethernet_inactivity_timer(2),
        ],
    ));
    let established = smf.establish_with(0x74, rules).await;
    assert_eq!(cause_of(&established), cause::REQUEST_ACCEPTED);
    let seid = upf_seid(&established);
    let session = memory.uplink.lock().unwrap().values().next().unwrap().session;
    let a = MacKey {
        network: 1,
        vlan: 0,
        mac: [0x02, 0, 0, 0, 0, 0x0a],
    };
    let b = MacKey {
        network: 1,
        vlan: 5,
        mac: [0x02, 0, 0, 0, 0, 0x0b],
    };
    memory.uplink_frame(session, a);

    // The MAC address lists in Session Report Requests for `for_ms`.
    let lists = async |smf: &mut Peer, for_ms: u64| {
        let mut out: Vec<(u16, ies::MacAddresses)> = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(for_ms);
        while std::time::Instant::now() < deadline {
            let Some(r) = smf.recv(std::time::Duration::from_millis(200)).await else {
                continue;
            };
            if r.message_type() != m::SESSION_REPORT_REQUEST {
                continue;
            }
            for u in r.all(t::USAGE_REPORT_80) {
                let trigger = ies::read_triggers(u.child(t::USAGE_REPORT_TRIGGER).unwrap()).unwrap();
                assert_eq!(trigger, rt::MACAR);
                assert!(
                    u.child(t::VOLUME_MEASUREMENT).is_none(),
                    "no measurement with MACAR alone"
                );
                let info = u
                    .child(t::ETHERNET_TRAFFIC_INFORMATION)
                    .expect("Ethernet Traffic Information");
                for l in info.children() {
                    out.push((l.ty, ies::MacAddresses::from_ie(l).unwrap()));
                }
            }
            smf.send(&corus_pfcp::Message::new(
                m::SESSION_REPORT_RESPONSE,
                Some(0),
                r.header.sequence_number,
                vec![ies::cause(cause::REQUEST_ACCEPTED)],
            ))
            .await;
        }
        out
    };
    // Learned: reported. Frames from it keep it.
    let first = lists(&mut smf, 1500).await;
    assert_eq!(
        first,
        vec![(
            t::MAC_ADDRESSES_DETECTED,
            ies::MacAddresses {
                macs: vec![a.mac],
                ..Default::default()
            }
        )]
    );
    for _ in 0..3 {
        memory.uplink_frame(session, a);
        assert!(lists(&mut smf, 1000).await.is_empty());
    }
    assert!(memory.macs.lock().unwrap().contains_key(&a));

    // From the previous anchor: behind the UE, not reported.
    let context = ies::MacAddresses {
        macs: vec![b.mac],
        c_vid: Some(5),
        s_vid: None,
    };
    let response = smf
        .modify(
            seid,
            vec![Ie::grouped(
                t::ETHERNET_CONTEXT_INFORMATION,
                vec![context.to_ie(t::MAC_ADDRESSES_DETECTED)],
            )],
        )
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert_eq!(memory.macs.lock().unwrap().get(&b), Some(&session));

    // Quiet for the timer: both forgotten and reported removed.
    let removed = lists(&mut smf, 4000).await;
    let mut gone: Vec<(Option<u16>, [u8; 6])> = removed
        .iter()
        .inspect(|(ty, _)| assert_eq!(*ty, t::MAC_ADDRESSES_REMOVED))
        .flat_map(|(_, l)| l.macs.iter().map(|m| (l.c_vid, *m)))
        .collect();
    gone.sort();
    assert_eq!(gone, vec![(None, a.mac), (Some(5), b.mac)]);
    assert!(memory.macs.lock().unwrap().is_empty());
}

/// Ethernet Packet Filters (TS 29.244 §5.13.3A, §8.2.85, ADR 0010 step 5):
/// a downlink PDR of an Ethernet session matching a source MAC address
/// and an Ethertype gives the frames it matches its QER's QFI; the
/// session's downlink rule then looks its flows up. Filters the UPF does
/// not match on (a destination MAC address here) are refused.
#[tokio::test]
async fn ethernet_packet_filters() {
    use corus_upf::config::{Config, EthernetNetwork, N3Config};
    use corus_upf_common::EthFlowKey;
    let config = Config {
        n3: N3Config {
            address: N3,
            address6: None,
            interface: "lo".into(),
        },
        ethernet_networks: vec![EthernetNetwork {
            network_instances: vec!["factory".into()],
            interface: "veth-lan".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let memory = std::sync::Arc::new(corus_upf::datapath::Memory::default());
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    corus_upf::serve(&config, socket, memory.clone(), std::future::pending())
        .await
        .unwrap();
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let server = [0x02, 0, 0, 0, 0, 0x5e];
    let flow_pdr = |filter: ies::EthernetPacketFilter| {
        Ie::grouped(
            t::CREATE_PDR,
            vec![
                ies::pdr_id(3),
                ies::precedence(10),
                Ie::grouped(
                    t::PDI,
                    vec![
                        ies::source_interface(interface::CORE),
                        ies::network_instance("factory"),
                        ies::ethernet_pdu_session_information(),
                        filter.to_ie(),
                    ],
                ),
                ies::far_id(2),
                ies::qer_id(1),
            ],
        )
    };
    let filter = ies::EthernetPacketFilter {
        id: None,
        bidirectional: false,
        macs: vec![ies::MacAddress {
            source: Some(server),
            ..Default::default()
        }],
        ethertype: Some(0x88b5),
        c_vid: None,
        s_vid: Some(7),
        sdf: Vec::new(),
    };
    let qer = Ie::grouped(
        t::CREATE_QER,
        vec![ies::qer_id(1), Ie::new(t::GATE_STATUS, vec![0]), ies::qfi(6)],
    );

    // A destination MAC address is not matched on: refused.
    let mut refused = ethernet_rules("factory");
    refused.insert(0, ies::pdn_type(ies::pdn_type::ETHERNET));
    refused.push(flow_pdr(ies::EthernetPacketFilter {
        macs: vec![ies::MacAddress {
            destination: Some(server),
            ..Default::default()
        }],
        ..filter.clone()
    }));
    refused.push(qer.clone());
    let response = smf.establish_with(0x75, refused).await;
    assert_eq!(cause_of(&response), cause::RULE_CREATION_MODIFICATION_FAILURE);

    let mut rules = ethernet_rules("factory");
    rules.insert(0, ies::pdn_type(ies::pdn_type::ETHERNET));
    rules.push(flow_pdr(filter));
    rules.push(qer);
    let established = smf.establish_with(0x76, rules).await;
    assert_eq!(cause_of(&established), cause::REQUEST_ACCEPTED);
    let seid = upf_seid(&established);
    let session = memory.uplink.lock().unwrap().values().next().unwrap().session;
    let rule = *memory.ethernet_downlink.lock().unwrap().get(&session).unwrap();
    assert_eq!(rule.flows, 1);
    let flows = memory.eth_flows.lock().unwrap().clone();
    let key = EthFlowKey {
        session,
        ethertype: 0x88b5,
        vlan: 7,
        mac: server,
        _pad: [0; 2],
    };
    assert_eq!(flows.len(), 1);
    let value = flows.get(&key).unwrap();
    assert_eq!((value.qfi, value.precedence), (6, 10));

    // Removing the PDR removes its flow.
    let response = smf
        .modify(seid, vec![Ie::grouped(t::REMOVE_PDR, vec![ies::pdr_id(3)])])
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert!(memory.eth_flows.lock().unwrap().is_empty());
    let rule = *memory.ethernet_downlink.lock().unwrap().get(&session).unwrap();
    assert_eq!(rule.flows, 0);
}

/// Non-IP (Unstructured) PDU sessions (TS 23.501 §5.6.10.3, ADR 0010):
/// point-to-point N6 tunnelling over UDP/IPv6. The uplink rule sends the
/// payloads into the uplink FAR's N6 tunnel (by index, plus one), from the
/// session's IPv6 address; the downlink rule, by its /64, takes only the
/// UDP payload (Outer Header Removal UDP/IPv6). A FAR to the core without
/// a UDP/IPv6 tunnel is a rule failure. The address goes with the session.
#[tokio::test]
async fn non_ip_sessions() {
    use corus_pfcp::ies::N6Tunnel;
    use corus_pfcp::types::message as m;
    use std::net::Ipv6Addr;
    let (memory, _, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let address: Ipv6Addr = "2001:db8:45:7::1".parse().unwrap();
    let server = N6Tunnel {
        address: "2001:db8:ff::5".parse::<Ipv6Addr>().unwrap().into(),
        port: Some(7777),
    };
    let ue_ip = |destination| {
        ies::UeIp {
            ipv4: None,
            ipv6: Some(address),
            destination,
        }
        .to_ie()
    };
    let rules = |tunnel: Option<N6Tunnel>| {
        let mut parameters = vec![ies::destination_interface(interface::CORE)];
        parameters.extend(tunnel.map(|t| t.to_ie()));
        vec![
            ies::pdn_type(ies::pdn_type::NON_IP),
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
                            ue_ip(false),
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
                    ies::apply_action(ies::apply_action::FORW),
                    Ie::grouped(t::FORWARDING_PARAMETERS, parameters),
                ],
            ),
            Ie::grouped(
                t::CREATE_PDR,
                vec![
                    ies::pdr_id(2),
                    ies::precedence(255),
                    Ie::grouped(t::PDI, vec![ies::source_interface(interface::CORE), ue_ip(true)]),
                    ies::outer_header_removal(ies::outer_header_removal::UDP_IPV6),
                    ies::far_id(2),
                ],
            ),
            far_to(2, interface::ACCESS, Some((GNB, 0x99))),
        ]
    };
    // Routed rather than tunnelled: the payload is not IP.
    let response = smf.establish_with(0x81, rules(None)).await;
    assert_eq!(cause_of(&response), cause::RULE_CREATION_MODIFICATION_FAILURE);

    let established = smf.establish_with(0x82, rules(Some(server))).await;
    assert_eq!(cause_of(&established), cause::REQUEST_ACCEPTED);
    let seid = upf_seid(&established);
    let index = *memory
        .n6_tunnels
        .lock()
        .unwrap()
        .iter()
        .find(|(_, t)| **t == server)
        .unwrap()
        .0;
    let up = *memory.uplink.lock().unwrap().values().next().unwrap();
    assert_eq!(up.n6_tunnel, index + 1);
    let down = *memory
        .downlink6
        .lock()
        .unwrap()
        .get(&corus_upf_common::be_key6(address.octets()))
        .unwrap();
    assert_eq!((down.non_ip, down.action), (1, corus_upf_common::ACTION_FORWARD));
    assert_eq!(memory.non_ip.lock().unwrap().get(&up.session), Some(&address));

    let response = smf.request(m::SESSION_DELETION_REQUEST, Some(seid), vec![]).await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert!(memory.non_ip.lock().unwrap().is_empty());
}

/// Framed routes (TS 23.501 §5.6.14, FRRT): a downlink PDR's Framed-Route
/// and Framed-IPv6-Route go to its session's downlink rules, by the UE's
/// address and /64; another session cannot have them, nor a session
/// without a UE address of their IP version; an update without them and
/// the session's deletion remove them.
#[tokio::test]
async fn framed_routes() {
    use corus_pfcp::ies::FramedRoute;
    use corus_pfcp::types::message as m;
    use std::net::Ipv6Addr;
    let (memory, _, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    let setup = smf
        .request(
            m::ASSOCIATION_SETUP_REQUEST,
            None,
            vec![SMF.to_ie(), ies::recovery_time_stamp(1)],
        )
        .await;
    let features = setup.ie(t::UP_FUNCTION_FEATURES).unwrap().octets().unwrap().to_vec();
    assert!(features[1] & 0x20 != 0, "FRRT: {features:02x?}");

    let v4 = FramedRoute::parse("198.51.100.0/24").unwrap();
    let v6 = FramedRoute::parse("2001:db8:100::/48").unwrap();
    let ue6: Ipv6Addr = "2001:db8:45::".parse().unwrap();
    let downlink_pdi = |ue4: Option<Ipv4Addr>, ue6: Option<Ipv6Addr>, routes: &[FramedRoute]| {
        let mut pdi = vec![
            ies::source_interface(interface::CORE),
            ies::UeIp {
                ipv4: ue4,
                ipv6: ue6,
                destination: true,
            }
            .to_ie(),
        ];
        pdi.extend(routes.iter().map(FramedRoute::to_ie));
        Ie::grouped(t::PDI, pdi)
    };
    let rules = |ue4: Ipv4Addr, ue6: Option<Ipv6Addr>, routes: &[FramedRoute]| {
        vec![
            Ie::grouped(
                t::CREATE_PDR,
                vec![
                    ies::pdr_id(2),
                    ies::precedence(255),
                    downlink_pdi(Some(ue4), ue6, routes),
                    ies::far_id(2),
                ],
            ),
            far_to(2, interface::ACCESS, Some((GNB, 0x99))),
        ]
    };
    let ue = Ipv4Addr::new(10, 45, 0, 2);
    let established = smf.establish_with(0x91, rules(ue, Some(ue6), &[v4, v6])).await;
    assert_eq!(cause_of(&established), cause::REQUEST_ACCEPTED);
    let seid = upf_seid(&established);
    {
        let routes = memory.framed_routes.lock().unwrap();
        assert_eq!(routes.get(&v4), Some(&u64::from(corus_upf_common::be_key(ue.octets()))));
        assert_eq!(routes.get(&v6), Some(&corus_upf_common::be_key6(ue6.octets())));
    }

    // Another session's routes; an IPv6 route without an IPv6 address.
    let other = Ipv4Addr::new(10, 45, 0, 3);
    let response = smf.establish_with(0x92, rules(other, None, &[v4])).await;
    assert_eq!(cause_of(&response), cause::RULE_CREATION_MODIFICATION_FAILURE);
    let response = smf.establish_with(0x93, rules(other, None, &[v6])).await;
    assert_eq!(cause_of(&response), cause::RULE_CREATION_MODIFICATION_FAILURE);

    // Updated without the IPv6 route: only the IPv4 one stays.
    let response = smf
        .request(
            m::SESSION_MODIFICATION_REQUEST,
            Some(seid),
            vec![Ie::grouped(
                t::UPDATE_PDR,
                vec![ies::pdr_id(2), downlink_pdi(Some(ue), Some(ue6), &[v4])],
            )],
        )
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert_eq!(
        memory.framed_routes.lock().unwrap().keys().copied().collect::<Vec<_>>(),
        [v4]
    );

    let response = smf.request(m::SESSION_DELETION_REQUEST, Some(seid), vec![]).await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert!(memory.framed_routes.lock().unwrap().is_empty());
    // Free again: another session may have it now.
    let response = smf.establish_with(0x94, rules(other, None, &[v4])).await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
}

/// Redundant transmission on N3 (TS 29.244 §5.24.2, ADR 0013): a second
/// uplink F-TEID the UPF chooses, eliminating the flow's duplicates
/// (EDRT), and a second downlink tunnel its packets are duplicated to
/// (DFRT); null-length IEs remove them, and a second F-TEID added later
/// comes after the first in the Updated PDR.
#[tokio::test]
async fn redundant_transmission() {
    use corus_pfcp::ies::{OuterHeaderCreation, RedundantDetection, RedundantForwarding, apply_action};
    use corus_pfcp::types::message as m;
    let (memory, _, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(1).await;
    let choose = FTeid::Choose {
        ipv4: true,
        ipv6: false,
        choose_id: None,
    };
    let second_gnb = Ipv4Addr::new(10, 200, 0, 9);
    let uplink_pdi = |first: FTeid, second: Option<Ie>| {
        let mut pdi = vec![ies::source_interface(interface::ACCESS), first.to_ie()];
        pdi.extend(second);
        Ie::grouped(t::PDI, pdi)
    };
    let detection = |fteid| {
        RedundantDetection {
            fteid,
            network_instance: None,
        }
        .to_ie()
    };
    let qer = Ie::grouped(
        t::CREATE_QER,
        vec![ies::qer_id(1), Ie::new(t::GATE_STATUS, vec![0]), ies::qfi(5)],
    );
    let rules = vec![
        Ie::grouped(
            t::CREATE_PDR,
            vec![
                ies::pdr_id(2),
                ies::precedence(255),
                uplink_pdi(choose, Some(detection(choose))),
                ies::outer_header_removal(ies::outer_header_removal::GTPU_UDP_IPV4),
                ies::far_id(2),
                ies::qer_id(1),
            ],
        ),
        Ie::grouped(
            t::CREATE_FAR,
            vec![
                ies::far_id(2),
                ies::apply_action(apply_action::FORW | apply_action::EDRT),
                Ie::grouped(
                    t::FORWARDING_PARAMETERS,
                    vec![ies::destination_interface(interface::CORE)],
                ),
            ],
        ),
        downlink_pdr(UE, Some(1)),
        Ie::grouped(
            t::CREATE_FAR,
            vec![
                ies::far_id(1),
                ies::apply_action(apply_action::FORW | apply_action::DFRT),
                Ie::grouped(
                    t::FORWARDING_PARAMETERS,
                    vec![
                        ies::destination_interface(interface::ACCESS),
                        OuterHeaderCreation::v4(0x77, GNB).to_ie(),
                    ],
                ),
                RedundantForwarding {
                    outer_header: OuterHeaderCreation::v4(0xaa, second_gnb),
                    network_instance: None,
                }
                .to_ie(),
            ],
        ),
        qer,
    ];
    let response = smf.establish_with(0x51, rules).await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    let seid = upf_seid(&response);
    let teids = |pdr: &Ie| -> Vec<u32> {
        pdr.all(t::F_TEID)
            .map(|f| match FTeid::from_ie(f).unwrap() {
                FTeid::Assigned { teid, .. } => teid,
                other => panic!("{other:?}"),
            })
            .collect()
    };
    let created = teids(response.ie(t::CREATED_PDR).expect("a Created PDR"));
    assert_eq!(created.len(), 2, "{created:?}");
    assert_ne!(created[0], created[1]);
    {
        let uplink = memory.uplink.lock().unwrap();
        let (first, second) = (
            uplink[&be_key(created[0].to_be_bytes())],
            uplink[&be_key(created[1].to_be_bytes())],
        );
        assert_eq!(first, second);
        let redundant = memory.redundant.lock().unwrap();
        let tunnel = redundant.values().next().expect("a second tunnel");
        assert_eq!(redundant.len(), 1);
        assert_eq!(redundant.keys().next().map(|k| k & 0xff), Some(5));
        assert_eq!(
            (tunnel.teid, tunnel.gnb_ipv4),
            (be_key(0xaau32.to_be_bytes()), be_key(second_gnb.octets()))
        );
        let eliminating = memory.eliminating.lock().unwrap();
        assert_eq!(eliminating.iter().map(|k| k & 0xff).collect::<Vec<_>>(), [5]);
    }

    // Removed: the second F-TEID by a null length, the second tunnel
    // likewise, and elimination with EDRT cleared.
    let null = |ty| Ie::grouped(ty, vec![]);
    let assigned = FTeid::Assigned {
        teid: created[0],
        ipv4: Some(Ipv4Addr::LOCALHOST),
        ipv6: None,
    };
    let response = smf
        .modify(
            seid,
            vec![
                Ie::grouped(
                    t::UPDATE_PDR,
                    vec![
                        ies::pdr_id(2),
                        uplink_pdi(assigned, Some(null(t::REDUNDANT_TRANSMISSION_PARAMETERS))),
                    ],
                ),
                Ie::grouped(
                    t::UPDATE_FAR,
                    vec![ies::far_id(1), null(t::REDUNDANT_TRANSMISSION_FORWARDING_PARAMETERS)],
                ),
                Ie::grouped(
                    t::UPDATE_FAR,
                    vec![ies::far_id(2), ies::apply_action(apply_action::FORW)],
                ),
            ],
        )
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert!(
        !memory
            .uplink
            .lock()
            .unwrap()
            .contains_key(&be_key(created[1].to_be_bytes()))
    );
    assert!(
        memory
            .uplink
            .lock()
            .unwrap()
            .contains_key(&be_key(created[0].to_be_bytes()))
    );
    assert!(memory.redundant.lock().unwrap().is_empty());
    assert!(memory.eliminating.lock().unwrap().is_empty());

    // Added again later: the Updated PDR has the first F-TEID, then the
    // new second one.
    let response = smf
        .modify(
            seid,
            vec![Ie::grouped(
                t::UPDATE_PDR,
                vec![ies::pdr_id(2), uplink_pdi(assigned, Some(detection(choose)))],
            )],
        )
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    let updated = teids(response.ie(t::UPDATED_PDR).expect("an Updated PDR"));
    assert_eq!(updated.len(), 2, "{updated:?}");
    assert_eq!(updated[0], created[0]);
    assert!(
        memory
            .uplink
            .lock()
            .unwrap()
            .contains_key(&be_key(updated[1].to_be_bytes()))
    );

    // A second F-TEID needs a first.
    let response = smf
        .modify(
            seid,
            vec![Ie::grouped(
                t::CREATE_PDR,
                vec![
                    ies::pdr_id(9),
                    ies::precedence(255),
                    Ie::grouped(
                        t::PDI,
                        vec![ies::source_interface(interface::ACCESS), detection(choose)],
                    ),
                    ies::far_id(2),
                ],
            )],
        )
        .await;
    assert_eq!(cause_of(&response), cause::RULE_CREATION_MODIFICATION_FAILURE);

    let response = smf.request(m::SESSION_DELETION_REQUEST, Some(seid), vec![]).await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert!(memory.uplink.lock().unwrap().is_empty());
    assert!(memory.redundant.lock().unwrap().is_empty());
}
