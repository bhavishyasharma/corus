//! PFCP node procedures (TS 29.244 §6.2) and the UPF's own requests,
//! against a raw PFCP peer that answers (or does not) as each test needs.

mod common;

use std::net::SocketAddr;

use common::*;
use corus_pfcp::ies::{self, cause};
use corus_pfcp::types::{ie as t, message as m};
use corus_pfcp::{Ie, Message};
use corus_upf::config::N4Config;

#[tokio::test]
async fn sessions_need_an_association() {
    let (_, sessions, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    assert_eq!(smf.establish(0x10).await, cause::NO_ESTABLISHED_PFCP_ASSOCIATION);
    assert_eq!(sessions.count(), 0);
    assert_eq!(smf.associate(100).await, cause::REQUEST_ACCEPTED);
    assert_eq!(smf.establish(0x10).await, cause::REQUEST_ACCEPTED);
    assert_eq!(sessions.count(), 1);

    let update = smf
        .request(m::ASSOCIATION_UPDATE_REQUEST, None, vec![SMF.to_ie()])
        .await;
    assert_eq!(cause_of(&update), cause::REQUEST_ACCEPTED);
    let set_deletion = smf
        .request(m::SESSION_SET_DELETION_REQUEST, None, vec![SMF.to_ie()])
        .await;
    assert_eq!(cause_of(&set_deletion), cause::REQUEST_ACCEPTED);
    let pfd = smf.request(m::PFD_MANAGEMENT_REQUEST, None, vec![]).await;
    assert_eq!(cause_of(&pfd), cause::REQUEST_ACCEPTED);
}

#[tokio::test]
async fn release_and_restart_delete_sessions() {
    let (_, sessions, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(100).await;
    smf.establish(0x10).await;
    let release = smf
        .request(m::ASSOCIATION_RELEASE_REQUEST, None, vec![SMF.to_ie()])
        .await;
    assert_eq!(cause_of(&release), cause::REQUEST_ACCEPTED);
    assert_eq!(sessions.count(), 0, "released with the association");
    let again = smf
        .request(m::ASSOCIATION_RELEASE_REQUEST, None, vec![SMF.to_ie()])
        .await;
    assert_eq!(cause_of(&again), cause::NO_ESTABLISHED_PFCP_ASSOCIATION);

    smf.associate(100).await;
    smf.establish(0x11).await;
    // The same recovery time: the same SMF, sessions kept.
    smf.associate(100).await;
    assert_eq!(sessions.count(), 1);
    // A new one: it restarted, and its sessions are gone.
    smf.associate(200).await;
    assert_eq!(sessions.count(), 0);
}

/// An SMF that restarted and restored its sessions asks for them to be
/// kept: PFCP Session Retention Information in its Association Setup
/// Request.
#[tokio::test]
async fn restarted_smf_keeps_its_sessions_when_it_asks() {
    let (_, sessions, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(100).await;
    smf.establish(0x10).await;
    let response = smf
        .request(
            m::ASSOCIATION_SETUP_REQUEST,
            None,
            vec![
                SMF.to_ie(),
                ies::recovery_time_stamp(200),
                corus_pfcp::Ie::grouped(t::SESSION_RETENTION_INFORMATION, vec![]),
            ],
        )
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    assert_eq!(sessions.count(), 1, "kept");
    // The new recovery time is the SMF's now: Heartbeats with it keep them.
    let heartbeat = smf
        .request(m::HEARTBEAT_REQUEST, None, vec![ies::recovery_time_stamp(200)])
        .await;
    assert_eq!(heartbeat.message_type(), m::HEARTBEAT_RESPONSE);
    assert_eq!(sessions.count(), 1);
}

#[tokio::test]
async fn heartbeats_find_a_restarted_or_lost_smf() {
    let (_, sessions, addr) = upf(fast()).await;
    let mut smf = Peer::new(addr).await;
    smf.associate(100).await;
    smf.establish(0x10).await;

    // Answered with the same recovery time: nothing changes.
    for _ in 0..3 {
        let heartbeat = smf.recv(WAIT).await.expect("a heartbeat");
        assert_eq!(heartbeat.message_type(), m::HEARTBEAT_REQUEST);
        assert!(heartbeat.ie(t::RECOVERY_TIME_STAMP).is_some());
        smf.send(&Message::new(
            m::HEARTBEAT_RESPONSE,
            None,
            heartbeat.header.sequence_number,
            vec![ies::recovery_time_stamp(100)],
        ))
        .await;
    }
    assert_eq!(sessions.count(), 1);

    // A new recovery time: the SMF restarted.
    let heartbeat = smf.recv(WAIT).await.unwrap();
    smf.send(&Message::new(
        m::HEARTBEAT_RESPONSE,
        None,
        heartbeat.header.sequence_number,
        vec![ies::recovery_time_stamp(300)],
    ))
    .await;
    assert!(until(|| sessions.count() == 0).await, "sessions of a restarted SMF");

    // No answers: after N1 retransmissions the SMF is lost.
    smf.associate(300).await;
    smf.establish(0x12).await;
    assert_eq!(sessions.count(), 1);
    let first = smf.recv(WAIT).await.unwrap();
    let again = smf.recv(WAIT).await.unwrap();
    assert_eq!(
        again.header.sequence_number, first.header.sequence_number,
        "retransmitted"
    );
    assert!(until(|| sessions.count() == 0).await, "sessions of a lost SMF");
    assert_eq!(smf.establish(0x13).await, cause::NO_ESTABLISHED_PFCP_ASSOCIATION);
}

#[tokio::test]
async fn reports_are_retransmitted_and_unknown_sessions_deleted() {
    let (memory, sessions, addr) = upf(N4Config {
        // No heartbeats in the way.
        heartbeat_interval_ms: 3_600_000,
        ..fast()
    })
    .await;
    let mut smf = Peer::new(addr).await;
    smf.associate(100).await;
    smf.establish(0x10).await;

    let n3 = corus_upf::n3::N3::new(N3);
    let ei = corus_gtpu::error_indication(0x77, GNB, 2152);
    memory.n3_message(&n3, &ei, SocketAddr::from((GNB, 2152)));
    let report = smf.recv(WAIT).await.expect("a report");
    assert_eq!(report.message_type(), m::SESSION_REPORT_REQUEST);
    assert_eq!(report.header.seid, Some(0x10));
    let again = smf.recv(WAIT).await.expect("retransmitted");
    assert_eq!(again.header.sequence_number, report.header.sequence_number);
    smf.send(&Message::new(
        m::SESSION_REPORT_RESPONSE,
        Some(0),
        report.header.sequence_number,
        vec![ies::cause(cause::SESSION_CONTEXT_NOT_FOUND)],
    ))
    .await;
    assert!(until(|| sessions.count() == 0).await, "the SMF has no such session");
}

#[tokio::test]
async fn unsupported_version() {
    let (_, _, addr) = upf(N4Config::default()).await;
    let smf = Peer::new(addr).await;
    let mut request = Message::new(m::HEARTBEAT_REQUEST, None, 0x42, vec![ies::recovery_time_stamp(1)])
        .encode()
        .unwrap();
    request[0] = (request[0] & 0x1f) | 2 << 5;
    smf.socket.send_to(&request, addr).await.unwrap();
    let response = smf.recv(WAIT).await.unwrap();
    assert_eq!(response.message_type(), m::VERSION_NOT_SUPPORTED_RESPONSE);
    assert_eq!(response.header.sequence_number, 0x42);
}

/// GTP-U path QoS monitoring (TS 29.244 §5.24.5): Echo Requests to the
/// peer the SMF names, an immediate and then periodic reports of their
/// delay in Node Report Requests, until a null control stops them.
#[tokio::test]
async fn gtpu_path_delay_is_reported() {
    let (_, _, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    let setup = smf
        .request(
            m::ASSOCIATION_SETUP_REQUEST,
            None,
            vec![SMF.to_ie(), ies::recovery_time_stamp(100)],
        )
        .await;
    let features = setup.ie(t::UP_FUNCTION_FEATURES).unwrap().octets().unwrap().to_vec();
    assert!(features.len() >= 5 && features[4] & 0x04 != 0, "GPQM: {features:02x?}");

    // The peer: answers each Echo Request after 4 ms.
    let peer = tokio::net::UdpSocket::bind(("127.0.0.1", 2152))
        .await
        .expect("port 2152 free");
    let echoes = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let counted = echoes.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = peer.recv_from(&mut buf).await {
            if let Some(corus_gtpu::Signalling::EchoRequest { sequence }) = corus_gtpu::parse_signalling(&buf[..n]) {
                counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tokio::time::sleep(std::time::Duration::from_millis(4)).await;
                let _ = peer.send_to(&corus_gtpu::echo_response(sequence), from).await;
            }
        }
    });

    let control = ies::PathQosControl {
        peers: vec![ies::RemotePeer::new(std::net::Ipv4Addr::LOCALHOST)],
        trigger: ies::qos_report_trigger::PER | ies::qos_report_trigger::IRE,
        dscps: vec![46],
        period: Some(1),
        ..Default::default()
    };
    // Malformed: neither a peer nor an interface type.
    let bad = ies::PathQosControl {
        peers: vec![],
        ..control.clone()
    };
    let update = smf
        .request(m::ASSOCIATION_UPDATE_REQUEST, None, vec![SMF.to_ie(), bad.to_ie()])
        .await;
    assert_eq!(cause_of(&update), cause::MANDATORY_IE_INCORRECT);
    let update = smf
        .request(m::ASSOCIATION_UPDATE_REQUEST, None, vec![SMF.to_ie(), control.to_ie()])
        .await;
    assert_eq!(cause_of(&update), cause::REQUEST_ACCEPTED);

    let mut triggers = Vec::new();
    while triggers.len() < 2 {
        let request = smf.recv(WAIT).await.expect("a node report");
        if request.message_type() != m::NODE_REPORT_REQUEST {
            continue;
        }
        let flags = request.ie(t::NODE_REPORT_TYPE).unwrap().octets().unwrap()[0];
        assert_eq!(flags, ies::node_report_type::GPQR);
        smf.send(&Message::new(
            m::NODE_REPORT_RESPONSE,
            None,
            request.header.sequence_number,
            vec![SMF.to_ie(), ies::cause(cause::REQUEST_ACCEPTED)],
        ))
        .await;
        for r in request.all(t::GTP_U_PATH_QOS_REPORT) {
            let r = ies::PathQosReport::from_ie(r).unwrap();
            assert_eq!(r.peer.address, std::net::Ipv4Addr::LOCALHOST);
            let info = r.information[0];
            assert_eq!(info.dscp, Some(46));
            // Half of a round trip of at least 4 ms.
            assert!(info.average >= 2 && info.minimum.unwrap() >= 2, "{info:?}");
            assert_eq!(r.start.is_some(), r.trigger == ies::qos_report_trigger::PER);
            triggers.push(r.trigger);
        }
    }
    assert_eq!(
        triggers[..2],
        [ies::qos_report_trigger::IRE, ies::qos_report_trigger::PER]
    );

    // A null control: monitoring stops, and so do the echoes.
    let stop = Ie::grouped(t::GTP_U_PATH_QOS_CONTROL_INFORMATION, vec![]);
    let update = smf
        .request(m::ASSOCIATION_UPDATE_REQUEST, None, vec![SMF.to_ie(), stop])
        .await;
    assert_eq!(cause_of(&update), cause::REQUEST_ACCEPTED);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let sent = echoes.load(std::sync::atomic::Ordering::Relaxed);
    tokio::time::sleep(std::time::Duration::from_millis(2200)).await;
    assert_eq!(
        echoes.load(std::sync::atomic::Ordering::Relaxed),
        sent,
        "echoes after stopping"
    );
}

/// Session Set Modification (TS 29.244 §7.4.7, ADR 0012): sessions whose
/// CP F-SEID has a CP IP Address report to the Alternative SMF IP Address
/// from then on; the alternative is mandatory, and some selector is too.
#[tokio::test]
async fn session_set_modification() {
    use std::net::{IpAddr, Ipv4Addr};
    let (_, sessions, addr) = upf(N4Config::default()).await;
    let mut smf = Peer::new(addr).await;
    assert_eq!(smf.associate(1).await, cause::REQUEST_ACCEPTED);
    assert_eq!(smf.establish(0x61).await, cause::REQUEST_ACCEPTED);
    let before = sessions.sending_to(0x77, GNB.into());
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].0.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));

    let alternative = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9));
    let cp = ies::addresses(t::CP_IP_ADDRESS, &[Ipv4Addr::LOCALHOST.into()]);
    let set = |ies: Vec<Ie>| {
        let mut all = vec![SMF.to_ie()];
        all.extend(ies);
        all
    };
    let response = smf
        .request(m::SESSION_SET_MODIFICATION_REQUEST, None, set(vec![cp.clone()]))
        .await;
    assert_eq!(cause_of(&response), cause::MANDATORY_IE_MISSING);
    let alt = ies::addresses(t::ALTERNATIVE_SMF_IP_ADDRESS, &[alternative]);
    let response = smf
        .request(m::SESSION_SET_MODIFICATION_REQUEST, None, set(vec![alt.clone()]))
        .await;
    assert_eq!(cause_of(&response), cause::CONDITIONAL_IE_MISSING);
    assert_eq!(sessions.sending_to(0x77, GNB.into()), before, "unmoved");

    let response = smf
        .request(m::SESSION_SET_MODIFICATION_REQUEST, None, set(vec![alt, cp]))
        .await;
    assert_eq!(cause_of(&response), cause::REQUEST_ACCEPTED);
    let after = sessions.sending_to(0x77, GNB.into());
    assert_eq!(after[0].0, std::net::SocketAddr::new(alternative, before[0].0.port()));
    assert_eq!(after[0].1, 0x61);
}

/// Load and overload control (TS 29.244 §6.2.8, §6.2.9, ADR 0012): an SMF
/// with LOAD and OVRL gets the UPF's newest load and overload information
/// in session responses; beyond max-sessions, sessions are refused. One
/// without the features gets none.
#[tokio::test]
async fn load_and_overload_control() {
    use corus_pfcp::ies::{LoadControl, OverloadControl, cp_function_features as cpf};
    let (_, _, addr) = upf(N4Config {
        max_sessions: 4,
        overload_threshold: 50,
        ..Default::default()
    })
    .await;
    let mut smf = Peer::new(addr).await;
    let setup = smf
        .request(
            m::ASSOCIATION_SETUP_REQUEST,
            None,
            vec![
                SMF.to_ie(),
                ies::recovery_time_stamp(1),
                Ie::new(t::CP_FUNCTION_FEATURES, vec![cpf::LOAD | cpf::OVRL]),
            ],
        )
        .await;
    assert_eq!(cause_of(&setup), cause::REQUEST_ACCEPTED);
    let info = |r: &Message| {
        (
            r.ie(t::LOAD_CONTROL_INFORMATION)
                .map(|i| LoadControl::from_ie(i).unwrap()),
            r.ie(t::OVERLOAD_CONTROL_INFORMATION)
                .map(|i| OverloadControl::from_ie(i).unwrap()),
        )
    };
    let mut loads = Vec::new();
    let mut overloads = Vec::new();
    let mut first = None;
    for cp_seid in 1..=4u64 {
        let r = smf.establish_with(cp_seid, vec![]).await;
        assert_eq!(cause_of(&r), cause::REQUEST_ACCEPTED);
        first = first.or(Some(upf_seid(&r)));
        let (load, overload) = info(&r);
        loads.push(load.expect("a newer load each time").metric);
        overloads.extend(overload.map(|o| (o.metric, o.period, o.aoci)));
    }
    assert_eq!(loads, [25, 50, 75, 100]);
    // Not overloaded, then from 50%: 1%, half way, all.
    assert_eq!(
        overloads,
        [
            (0, Some(0), true),
            (1, Some(60), true),
            (50, Some(60), true),
            (100, Some(60), true)
        ]
    );
    let refused = smf.establish_with(5, vec![]).await;
    assert_eq!(cause_of(&refused), cause::NO_RESOURCES_AVAILABLE);
    assert_eq!(info(&refused), (None, None), "nothing newer");

    // Another SMF, without LOAD and OVRL: refused too, and told nothing.
    let mut other = Peer::new(addr).await;
    let setup = other
        .request(
            m::ASSOCIATION_SETUP_REQUEST,
            None,
            vec![
                ies::NodeId::Ipv4(std::net::Ipv4Addr::new(10, 100, 0, 2)).to_ie(),
                ies::recovery_time_stamp(1),
            ],
        )
        .await;
    assert_eq!(cause_of(&setup), cause::REQUEST_ACCEPTED);
    let refused = other.establish_with(9, vec![]).await;
    assert_eq!(cause_of(&refused), cause::NO_RESOURCES_AVAILABLE);
    assert_eq!(info(&refused), (None, None));
    // One session fewer: 75%, and the overload eases.
    let deleted = smf.request(m::SESSION_DELETION_REQUEST, first, vec![]).await;
    assert_eq!(cause_of(&deleted), cause::REQUEST_ACCEPTED);
    let (load, overload) = info(&deleted);
    assert_eq!(load.map(|l| l.metric), Some(75));
    assert_eq!(overload.map(|o| o.metric), Some(50));
}
