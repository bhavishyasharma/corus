//! The UPF's side of N4 (TS 29.244): heartbeats, association setup from the
//! SMF, and session requests. A retransmitted request gets the response it
//! got the first time (TS 29.244 §6.4), so it is not applied twice.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;

use corus_pfcp::ies::{self, NodeId, cause};
use corus_pfcp::types::{ie as t, message as m};
use corus_pfcp::{Ie, Message};
use tokio::net::UdpSocket;

use crate::session::Sessions;

/// Responses kept for answering retransmissions.
const RESPONSE_CACHE: usize = 1024;

/// UP Function Features (TS 29.244 §8.2.25): FTUP, the UP function
/// allocates F-TEIDs.
const UP_FUNCTION_FEATURES: [u8; 2] = [0x10, 0x00];

pub async fn serve(socket: UdpSocket, node_id: NodeId, sessions: Arc<Sessions>) {
    let recovery = ies::ntp_now();
    let mut cache: HashMap<(SocketAddr, u32), Vec<u8>> = HashMap::new();
    let mut order: VecDeque<(SocketAddr, u32)> = VecDeque::new();
    let mut buf = vec![0u8; 65_535];
    loop {
        let (n, from) = match socket.recv_from(&mut buf).await {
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
            t if t >= m::SESSION_ESTABLISHMENT_REQUEST => sessions.handle(&request),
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
