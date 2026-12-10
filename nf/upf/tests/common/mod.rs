//! A raw PFCP peer playing the SMF, and a UPF for it, for tests that
//! need to control what the SMF sends and answers.
#![allow(dead_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use corus_pfcp::ies::{self, FSeid, NodeId, OuterHeaderCreation, apply_action, interface};
use corus_pfcp::types::{ie as t, message as m};
use corus_pfcp::{Ie, Message};
use corus_upf::config::{Config, N3Config, N4Config};
use corus_upf::datapath::Memory;
use corus_upf::session::Sessions;
use tokio::net::UdpSocket;

pub const N3: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 1);
pub const GNB: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 2);
pub const SMF: NodeId = NodeId::Ipv4(Ipv4Addr::new(10, 100, 0, 1));
pub const WAIT: Duration = Duration::from_secs(5);

pub async fn upf(n4: N4Config) -> (Arc<Memory>, Arc<Sessions>, SocketAddr) {
    upf_with_config(Config {
        n4,
        ..Default::default()
    })
    .await
}

/// A UPF with `config`, its N3 on [`N3`].
pub async fn upf_with_config(config: Config) -> (Arc<Memory>, Arc<Sessions>, SocketAddr) {
    let config = Config {
        n3: N3Config {
            address: N3,
            address6: None,
            interface: "lo".into(),
        },
        ..config
    };
    let memory = Arc::new(Memory::default());
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let sessions = corus_upf::serve(&config, socket, memory.clone(), std::future::pending())
        .await
        .unwrap();
    (memory, sessions, addr)
}

/// A UPF with `config`'s data networks, and the routing of UEs to them.
pub async fn upf_with_networks(
    networks: Vec<corus_upf::config::N6Network>,
) -> (Arc<Memory>, Arc<corus_upf::networks::Recorded>, SocketAddr) {
    let config = Config {
        n3: N3Config {
            address: N3,
            address6: None,
            interface: "lo".into(),
        },
        n6_networks: networks,
        ..Default::default()
    };
    let memory = Arc::new(Memory::default());
    let routing = Arc::new(corus_upf::networks::Recorded::default());
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    corus_upf::serve_with(&config, socket, memory.clone(), routing.clone(), std::future::pending())
        .await
        .unwrap();
    (memory, routing, addr)
}

/// Fast timers: Heartbeats every 100 ms, T1 100 ms, N1 2.
pub fn fast() -> N4Config {
    N4Config {
        heartbeat_interval_ms: 100,
        t1_ms: 100,
        n1: 2,
        ..Default::default()
    }
}

/// A PFCP peer playing the SMF.
pub struct Peer {
    pub socket: UdpSocket,
    pub upf: SocketAddr,
    pub seq: u32,
}

impl Peer {
    pub async fn new(upf: SocketAddr) -> Peer {
        Peer {
            socket: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            upf,
            seq: 1,
        }
    }

    /// The next message from the UPF, if one comes in time.
    pub async fn recv(&self, within: Duration) -> Option<Message> {
        let mut buf = vec![0u8; 65_535];
        let (n, _) = tokio::time::timeout(within, self.socket.recv_from(&mut buf))
            .await
            .ok()?
            .ok()?;
        Some(Message::decode(&buf[..n]).unwrap().0)
    }

    pub async fn send(&self, message: &Message) {
        self.socket.send_to(&message.encode().unwrap(), self.upf).await.unwrap();
    }

    /// Send a request; its response (requests from the UPF meanwhile are
    /// left unanswered).
    pub async fn request(&mut self, ty: u8, seid: Option<u64>, ies: Vec<Ie>) -> Message {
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

    pub async fn associate(&mut self, recovery: u32) -> u8 {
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
    pub async fn establish(&mut self, cp_seid: u64) -> u8 {
        let far = Ie::grouped(
            t::CREATE_FAR,
            vec![
                ies::far_id(1),
                ies::apply_action(apply_action::FORW),
                Ie::grouped(
                    t::FORWARDING_PARAMETERS,
                    vec![
                        ies::destination_interface(interface::ACCESS),
                        OuterHeaderCreation::v4(0x77, GNB).to_ie(),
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

impl Peer {
    /// Establish a session with `rules` (Create PDR, FAR, QER, URR IEs):
    /// the response.
    pub async fn establish_with(&mut self, cp_seid: u64, rules: Vec<Ie>) -> Message {
        let fseid = FSeid {
            seid: cp_seid,
            ipv4: Some(Ipv4Addr::LOCALHOST),
            ipv6: None,
        };
        let mut ies = vec![SMF.to_ie(), fseid.to_ie()];
        ies.extend(rules);
        self.request(m::SESSION_ESTABLISHMENT_REQUEST, Some(0), ies).await
    }

    /// Modify the session with the UPF's SEID `seid`: the response.
    pub async fn modify(&mut self, seid: u64, ies: Vec<Ie>) -> Message {
        self.request(m::SESSION_MODIFICATION_REQUEST, Some(seid), ies).await
    }
}

/// The UPF's SEID in an establishment response.
pub fn upf_seid(response: &Message) -> u64 {
    FSeid::from_ie(response.ie(t::F_SEID).expect("an F-SEID")).unwrap().seid
}

/// A downlink PDR (from Core, to `ue`) with FAR 1 and QER `qer`, if any.
pub fn downlink_pdr(ue: Ipv4Addr, qer: Option<u32>) -> Ie {
    let mut ies = vec![
        ies::pdr_id(1),
        ies::precedence(255),
        Ie::grouped(
            t::PDI,
            vec![
                ies::source_interface(interface::CORE),
                ies::UeIpAddress {
                    ipv4: ue,
                    destination: true,
                }
                .to_ie(),
            ],
        ),
        ies::far_id(1),
    ];
    ies.extend(qer.map(ies::qer_id));
    Ie::grouped(t::CREATE_PDR, ies)
}

/// FAR 1, forwarding to the gNB's TEID 0x77.
pub fn forwarding_far() -> Ie {
    Ie::grouped(
        t::CREATE_FAR,
        vec![
            ies::far_id(1),
            ies::apply_action(apply_action::FORW),
            Ie::grouped(
                t::FORWARDING_PARAMETERS,
                vec![
                    ies::destination_interface(interface::ACCESS),
                    OuterHeaderCreation::v4(0x77, GNB).to_ie(),
                ],
            ),
        ],
    )
}

/// A QER with gates open and an MBR (kbit/s up, down).
pub fn qer(id: u32, mbr: Option<(u64, u64)>) -> Ie {
    let mut ies = vec![ies::qer_id(id), Ie::new(t::GATE_STATUS, vec![0])];
    ies.extend(mbr.map(|(ul, dl)| ies::mbr(ul, dl)));
    Ie::grouped(t::CREATE_QER, ies)
}

/// A volume-measuring URR with no triggers.
pub fn urr(id: u32) -> Ie {
    Ie::grouped(
        t::CREATE_URR,
        vec![
            ies::urr_id(id),
            ies::measurement_method(ies::MEASUREMENT_METHOD_VOLUM),
            ies::reporting_triggers(0),
        ],
    )
}

pub fn cause_of(message: &Message) -> u8 {
    ies::read_uint(message.ie(t::CAUSE).expect("a cause")).unwrap() as u8
}

/// Wait until `f` holds.
pub async fn until(f: impl Fn() -> bool) -> bool {
    for _ in 0..100 {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}
