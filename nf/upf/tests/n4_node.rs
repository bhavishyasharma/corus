//! PFCP node procedures (TS 29.244 §6.2) and the UPF's own requests,
//! against a raw PFCP peer that answers (or does not) as each test needs.

mod common;

use std::net::SocketAddr;

use common::*;
use corus_pfcp::Message;
use corus_pfcp::ies::{self, cause};
use corus_pfcp::types::{ie as t, message as m};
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
    assert_eq!(cause_of(&pfd), cause::SERVICE_NOT_SUPPORTED);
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
