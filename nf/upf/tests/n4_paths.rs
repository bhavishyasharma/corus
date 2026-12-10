//! GTP-U path supervision (TS 29.244 §5.12, ADR 0012): a remote GTP-U
//! peer a session sends to stops answering Echo Requests, and the SMF gets
//! a User Plane Path Failure Report; once it answers again, a User Plane
//! Path Recovery Report. Its own test binary: it plays a GTP-U peer on
//! 127.0.0.1 port 2152, as n4_node does.

mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use common::*;
use corus_pfcp::ies::{self, OuterHeaderCreation, apply_action, cause, interface};
use corus_pfcp::types::{ie as t, message as m};
use corus_pfcp::{Ie, Message};
use corus_upf::config::N4Config;

/// The next Node Report Request, answered; `None` if none comes.
async fn node_report(smf: &Peer) -> Option<Message> {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let message = smf.recv(left).await?;
        if message.message_type() != m::NODE_REPORT_REQUEST {
            continue;
        }
        let response = Message::new(
            m::NODE_REPORT_RESPONSE,
            None,
            message.header.sequence_number,
            vec![SMF.to_ie(), ies::cause(cause::REQUEST_ACCEPTED)],
        );
        let _ = smf.socket.send_to(&response.encode().unwrap(), smf.upf).await;
        return Some(message);
    }
}

fn peers_in(report: &Message, ty: u16) -> Vec<IpAddr> {
    report
        .all(ty)
        .flat_map(|r| r.all(t::REMOTE_GTP_U_PEER))
        .map(|p| ies::RemotePeer::from_ie(p).unwrap().address)
        .collect()
}

#[tokio::test]
async fn path_failure_and_recovery() {
    let (_, _, addr) = upf(N4Config {
        gtpu_echo_interval_ms: 400,
        gtpu_t3_ms: 100,
        gtpu_n3: 1,
        ..Default::default()
    })
    .await;
    let mut smf = Peer::new(addr).await;
    assert_eq!(smf.associate(1).await, cause::REQUEST_ACCEPTED);
    // A session whose downlink goes to a gNB at 127.0.0.1, which nothing
    // answers for yet.
    let gnb = Ipv4Addr::LOCALHOST;
    let far = Ie::grouped(
        t::CREATE_FAR,
        vec![
            ies::far_id(1),
            ies::apply_action(apply_action::FORW),
            Ie::grouped(
                t::FORWARDING_PARAMETERS,
                vec![
                    ies::destination_interface(interface::ACCESS),
                    OuterHeaderCreation::v4(0x77, gnb).to_ie(),
                ],
            ),
        ],
    );
    let established = smf.establish_with(0x51, vec![far]).await;
    assert_eq!(cause_of(&established), cause::REQUEST_ACCEPTED);

    let failure = node_report(&smf).await.expect("a path failure report");
    let flags = failure.ie(t::NODE_REPORT_TYPE).unwrap().octets().unwrap()[0];
    assert_eq!(flags, ies::node_report_type::UPFR);
    assert_eq!(peers_in(&failure, t::USER_PLANE_PATH_FAILURE_REPORT), [IpAddr::V4(gnb)]);

    // The gNB answers Echo Requests now: recovered.
    let peer = tokio::net::UdpSocket::bind((gnb, 2152)).await.expect("port 2152 free");
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = peer.recv_from(&mut buf).await {
            if let Some(corus_gtpu::Signalling::EchoRequest { sequence }) = corus_gtpu::parse_signalling(&buf[..n]) {
                let _ = peer.send_to(&corus_gtpu::echo_response(sequence), from).await;
            }
        }
    });
    let recovery = tokio::time::timeout(Duration::from_secs(5), node_report(&smf))
        .await
        .ok()
        .flatten()
        .expect("a path recovery report");
    let flags = recovery.ie(t::NODE_REPORT_TYPE).unwrap().octets().unwrap()[0];
    assert_eq!(flags, ies::node_report_type::UPRR);
    assert_eq!(
        peers_in(&recovery, t::USER_PLANE_PATH_RECOVERY_REPORT),
        [IpAddr::V4(gnb)]
    );
}
