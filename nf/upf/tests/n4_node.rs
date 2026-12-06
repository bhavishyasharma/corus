//! PFCP node procedures (TS 29.244 §6.2) and the UPF's own requests,
//! against a raw PFCP peer that answers (or does not) as each test needs.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use corus_pfcp::ies::{self, FSeid, NodeId, OuterHeaderCreation, apply_action, cause, interface};
use corus_pfcp::types::{ie as t, message as m};
use corus_pfcp::{Ie, Message};
use corus_upf::config::{Config, N3Config, N4Config};
use corus_upf::datapath::Memory;
use corus_upf::session::Sessions;
use tokio::net::UdpSocket;

const N3: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 1);
const GNB: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 2);
const SMF: NodeId = NodeId::Ipv4(Ipv4Addr::new(10, 100, 0, 1));
const WAIT: Duration = Duration::from_secs(5);

async fn upf(n4: N4Config) -> (Arc<Memory>, Arc<Sessions>, SocketAddr) {
    let config = Config {
        n3: N3Config {
            address: N3,
            interface: "lo".into(),
        },
        n4,
        ..Default::default()
    };
    let memory = Arc::new(Memory::default());
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let sessions = corus_upf::serve(&config, socket, memory.clone(), std::future::pending())
        .await
        .unwrap();
    (memory, sessions, addr)
}

/// Fast timers: Heartbeats every 100 ms, T1 100 ms, N1 2.
fn fast() -> N4Config {
    N4Config {
        heartbeat_interval_ms: 100,
        t1_ms: 100,
        n1: 2,
        ..Default::default()
    }
}

/// A PFCP peer playing the SMF.
struct Peer {
    socket: UdpSocket,
    upf: SocketAddr,
    seq: u32,
}

impl Peer {
    async fn new(upf: SocketAddr) -> Peer {
        Peer {
            socket: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            upf,
            seq: 1,
        }
    }

    /// The next message from the UPF, if one comes in time.
    async fn recv(&self, within: Duration) -> Option<Message> {
        let mut buf = vec![0u8; 65_535];
        let (n, _) = tokio::time::timeout(within, self.socket.recv_from(&mut buf))
            .await
            .ok()?
            .ok()?;
        Some(Message::decode(&buf[..n]).unwrap().0)
    }

    async fn send(&self, message: &Message) {
        self.socket.send_to(&message.encode().unwrap(), self.upf).await.unwrap();
    }

    /// Send a request; its response (requests from the UPF meanwhile are
    /// left unanswered).
    async fn request(&mut self, ty: u8, seid: Option<u64>, ies: Vec<Ie>) -> Message {
        let seq = self.seq;
        self.seq += 1;
        self.send(&Message::new(ty, seid, seq, ies)).await;
        loop {
            let message = self.recv(WAIT).await.expect("a response");
            if message.message_type() == ty + 1 && message.header.sequence_number == seq {
                return message;
            }
        }
    }

    async fn associate(&mut self, recovery: u32) -> u8 {
        let response = self
            .request(
                m::ASSOCIATION_SETUP_REQUEST,
                None,
                vec![SMF.to_ie(), ies::recovery_time_stamp(recovery)],
            )
            .await;
        cause_of(&response)
    }

    /// Establish a session whose downlink goes to the gNB's TEID 0x77.
    async fn establish(&mut self, cp_seid: u64) -> u8 {
        let far = Ie::grouped(
            t::CREATE_FAR,
            vec![
                ies::far_id(1),
                ies::apply_action(apply_action::FORW),
                Ie::grouped(
                    t::FORWARDING_PARAMETERS,
                    vec![
                        ies::destination_interface(interface::ACCESS),
                        OuterHeaderCreation { teid: 0x77, ipv4: GNB }.to_ie(),
                    ],
                ),
            ],
        );
        let fseid = FSeid {
            seid: cp_seid,
            ipv4: Some(Ipv4Addr::LOCALHOST),
            ipv6: None,
        };
        let response = self
            .request(
                m::SESSION_ESTABLISHMENT_REQUEST,
                Some(0),
                vec![SMF.to_ie(), fseid.to_ie(), far],
            )
            .await;
        cause_of(&response)
    }
}

fn cause_of(message: &Message) -> u8 {
    ies::read_uint(message.ie(t::CAUSE).expect("a cause")).unwrap() as u8
}

/// Wait until `f` holds.
async fn until(f: impl Fn() -> bool) -> bool {
    for _ in 0..100 {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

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
