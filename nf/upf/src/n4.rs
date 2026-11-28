//! The UPF's side of N4 (TS 29.244): heartbeats, association setup from the
//! SMF, and session requests. A retransmitted request gets the response it
//! got the first time (TS 29.244 §6.4), so it is not applied twice.
//!
//! The UPF also takes the downlink packets the datapath buffers for a UE in
//! CM-IDLE, and reports downlink data to the SMF (PFCP Session Report
//! Request, TS 29.244 §7.5.8).

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;

use corus_pfcp::ies::{self, NodeId, cause};
use corus_pfcp::types::{ie as t, message as m};
use corus_pfcp::{Ie, Message};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::datapath::Buffered;
use crate::session::{Report, Sessions};

/// Responses kept for answering retransmissions.
const RESPONSE_CACHE: usize = 1024;

/// UP Function Features (TS 29.244 §8.2.25): FTUP, the UP function
/// allocates F-TEIDs.
const UP_FUNCTION_FEATURES: [u8; 2] = [0x10, 0x00];

/// Report Type (TS 29.244 §8.2.21): DLDR and USAR.
const REPORT_TYPE_DLDR: u8 = 0x01;
const REPORT_TYPE_USAR: u8 = 0x02;

pub async fn serve(
    socket: UdpSocket,
    node_id: NodeId,
    sessions: Arc<Sessions>,
    mut buffered: Option<mpsc::UnboundedReceiver<Buffered>>,
) {
    let recovery = ies::ntp_now();
    let mut cache: HashMap<(SocketAddr, u32), Vec<u8>> = HashMap::new();
    let mut order: VecDeque<(SocketAddr, u32)> = VecDeque::new();
    let mut buf = vec![0u8; 65_535];
    let mut sequence: u32 = 1;
    let mut usage_tick = tokio::time::interval(std::time::Duration::from_secs(1));
    loop {
        let received = tokio::select! {
            _ = usage_tick.tick() => {
                for ((peer, cp_seid), reports) in sessions.due_usage_reports(std::time::Instant::now()) {
                    let mut ies = vec![Ie::new(t::REPORT_TYPE, vec![REPORT_TYPE_USAR])];
                    ies.extend(reports);
                    send_report(&socket, peer, cp_seid, ies, &mut sequence).await;
                }
                continue;
            }
            r = socket.recv_from(&mut buf) => r,
            Some((ue, packet)) = async {
                match buffered.as_mut() {
                    Some(b) => b.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(report) = sessions.buffered(ue, packet) {
                    report_downlink_data(&socket, report, &mut sequence).await;
                }
                continue;
            }
        };
        let (n, from) = match received {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "N4 receive failed");
                continue;
            }
        };
        let request = match Message::decode(&buf[..n]) {
            Ok((request, _)) => request,
            Err(e) => {
                tracing::warn!(%from, error = %e, "undecodable PFCP message");
                continue;
            }
        };
        if !corus_pfcp::is_request(request.message_type()) {
            if request.message_type() == m::SESSION_REPORT_RESPONSE {
                let accepted = request.ie(t::CAUSE).and_then(|c| ies::read_uint(c).ok())
                    == Some(u64::from(cause::REQUEST_ACCEPTED));
                tracing::debug!(%from, accepted, "session report response");
            }
            continue;
        }
        let key = (from, request.header.sequence_number);
        if let Some(response) = cache.get(&key) {
            let _ = socket.send_to(response, from).await;
            continue;
        }
        let seq = request.header.sequence_number;
        let response = match request.message_type() {
            m::HEARTBEAT_REQUEST => Message::new(
                m::HEARTBEAT_RESPONSE,
                None,
                seq,
                vec![ies::recovery_time_stamp(recovery)],
            ),
            m::ASSOCIATION_SETUP_REQUEST => {
                let peer = request.ie(t::NODE_ID).and_then(|n| NodeId::from_ie(n).ok());
                tracing::info!(%from, ?peer, "PFCP association set up");
                Message::new(
                    m::ASSOCIATION_SETUP_RESPONSE,
                    None,
                    seq,
                    vec![
                        node_id.to_ie(),
                        ies::cause(cause::REQUEST_ACCEPTED),
                        ies::recovery_time_stamp(recovery),
                        Ie::new(t::UP_FUNCTION_FEATURES, UP_FUNCTION_FEATURES.to_vec()),
                    ],
                )
            }
            m::ASSOCIATION_RELEASE_REQUEST => Message::new(
                m::ASSOCIATION_RELEASE_RESPONSE,
                None,
                seq,
                vec![node_id.to_ie(), ies::cause(cause::REQUEST_ACCEPTED)],
            ),
            t if t >= m::SESSION_ESTABLISHMENT_REQUEST => sessions.handle(&request, from),
            other => {
                tracing::debug!(%from, message_type = other, "PFCP request not handled");
                continue;
            }
        };
        let Ok(octets) = response.encode() else { continue };
        let _ = socket.send_to(&octets, from).await;
        cache.insert(key, octets);
        order.push_back(key);
        if order.len() > RESPONSE_CACHE
            && let Some(old) = order.pop_front()
        {
            cache.remove(&old);
        }
    }
}

/// A Downlink Data Report. Not
/// retransmitted: when the SMF asks to be notified again, the next held
/// packet is reported.
async fn report_downlink_data(socket: &UdpSocket, (peer, cp_seid, pdr): Report, sequence: &mut u32) {
    tracing::info!(%peer, cp_seid, pdr, "downlink data for an idle UE; reported");
    let ies = vec![
        Ie::new(t::REPORT_TYPE, vec![REPORT_TYPE_DLDR]),
        Ie::grouped(t::DOWNLINK_DATA_REPORT, vec![ies::pdr_id(pdr)]),
    ];
    send_report(socket, peer, cp_seid, ies, sequence).await;
}

/// PFCP Session Report Request (TS 29.244 §7.5.8) to the SMF at `peer`.
async fn send_report(socket: &UdpSocket, peer: SocketAddr, cp_seid: u64, ies: Vec<Ie>, sequence: &mut u32) {
    let seq = *sequence;
    *sequence = (*sequence + 1) & 0x00ff_ffff;
    match Message::new(m::SESSION_REPORT_REQUEST, Some(cp_seid), seq, ies).encode() {
        Ok(octets) => {
            let _ = socket.send_to(&octets, peer).await;
        }
        Err(e) => tracing::warn!(error = %e, "encoding a session report failed"),
    }
}
