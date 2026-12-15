//! The AMF as several workers (ADR 0006 §6). Each worker has its own TNL
//! association with each gNB (TS 38.412 §7), and serves the UEs whose
//! signalling the gNBs send on it. The workers share, through their store
//! ([`corus_mns::peers`]):
//!
//! - **Slots.** A worker's slot is in the AMF UE NGAP IDs and 5G-TMSIs it
//!   assigns, so that no two workers assign the same, and a UE-associated
//!   message names the worker that serves the UE.
//! - **Addresses.** Each worker publishes its own N2 and SBI address (the
//!   SBI by its name, where it has one). Each tells its gNBs the others' in
//!   AMF CONFIGURATION UPDATE (AMF TNL Association to Add List, TS 38.413
//!   §8.7.3), so a gNB connects to every worker; and which have gone (to
//!   Remove List).
//! - **gNBs.** NG Setup is made once per gNB, on the association it first
//!   sets up (TS 38.413 §8.7.1), with any worker. That worker records the
//!   gNB; another that the gNB connects to then serves it as set up.
//! - **Forwarding.** A message for a UE another worker serves, on a
//!   worker's association, goes to that worker, which handles it as if it
//!   came on its own association with the gNB. Its answer goes on that
//!   association, so the gNB binds the UE there (UE-TNLA-binding, TS 38.412
//!   §7). An SBI request for such a UE is redirected there (307, TS 29.500
//!   §6.10.9).
//!
//! A UE's context in the UDSF names the worker that serves it
//! ([`crate::ue::context`]): the one that last saved it. A UE whose worker
//! has gone is restored by the worker it next comes to.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;

use axum::response::{IntoResponse, Response};
use base64::Engine;
use corus_mns::peers::{Members, Peers};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{mpsc, watch};

use crate::Amf;

/// At most this many workers.
pub const SLOTS: u16 = 16;
/// Where the slot is in an AMF UE NGAP ID (40 bits, TS 38.413 §9.3.3.1)
/// and in a 5G-TMSI (32 bits, TS 23.003 §2.10.1).
pub(crate) const ID_SHIFT: u32 = 36;
const TMSI_SHIFT: u32 = 28;
/// The gNB records' kind in the shared records.
const GNB: &str = "gnb";

/// What a worker publishes to the others.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Member {
    /// Its own N2 address, for its TNL associations.
    pub n2: Option<IpAddr>,
    /// Its own SBI apiRoot.
    pub sbi: Option<String>,
}

impl Member {
    /// This worker's, from its configuration: none without an address of
    /// its own.
    pub fn of(config: &crate::Config) -> Member {
        Member {
            n2: config.worker,
            // By its name if it has one: the SBI certificate the workers
            // share names no worker's address.
            sbi: config.worker.map(|ip| {
                let authority = match &config.worker_name {
                    Some(name) => format!("{name}:{}", config.sbi.bind.port()),
                    None => std::net::SocketAddr::new(ip, config.sbi.bind.port()).to_string(),
                };
                format!("{}://{authority}", corus_sbi::tls::scheme())
            }),
        }
    }
}

/// Mail between workers.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
enum Mail {
    /// An NGAP PDU from the gNB at `gnb` (its address) for a UE the
    /// addressee serves.
    N2 { gnb: IpAddr, pdu: String },
}

/// This worker among the AMF's workers.
#[derive(Debug)]
pub(crate) struct Workers {
    peers: Peers,
    members: watch::Receiver<Members>,
}

/// The address of an association's peer (`ip:port`, as the transport
/// gives it).
pub(crate) fn peer_ip(peer: &str) -> Option<IpAddr> {
    peer.parse::<std::net::SocketAddr>()
        .map(|a| a.ip())
        .or_else(|_| peer.parse())
        .ok()
}

impl Amf {
    /// Work as one of the AMF's workers, in `peers`.
    pub fn join(self: &Arc<Self>, mut peers: Peers) {
        let inbox = peers.inbox();
        let workers = Workers {
            members: peers.members(),
            peers,
        };
        tracing::info!(slot = workers.peers.slot(), "AMF worker joined");
        if self.workers.set(workers).is_err() {
            tracing::warn!("this AMF worker already joined");
            return;
        }
        if let Some(mut inbox) = inbox {
            let amf = Arc::downgrade(self);
            tokio::spawn(async move {
                while let Some(mail) = inbox.recv().await {
                    let Some(amf) = amf.upgrade() else { return };
                    amf.received(&mail);
                }
            });
        }
    }

    /// This worker's slot: 0 when it is the only one.
    pub(crate) fn slot(&self) -> u16 {
        self.workers.get().map_or(0, |w| w.peers.slot())
    }

    /// The low bits of a 5G-TMSI with this worker's slot.
    pub(crate) fn tmsi_with_slot(&self, tmsi: u32) -> u32 {
        if self.workers.get().is_none() {
            return tmsi;
        }
        (tmsi & ((1 << TMSI_SHIFT) - 1)) | (u32::from(self.slot()) << TMSI_SHIFT)
    }

    /// The live workers.
    pub(crate) fn members(&self) -> Option<watch::Receiver<Members>> {
        self.workers.get().map(|w| w.members.clone())
    }

    /// Whether `slot` is another worker, alive.
    pub(crate) fn live_elsewhere(&self, slot: u16) -> bool {
        self.workers
            .get()
            .is_some_and(|w| slot != w.peers.slot() && w.members.borrow().contains_key(&slot))
    }

    /// The other live workers' slots.
    pub(crate) fn other_slots(&self) -> Vec<u16> {
        self.workers.get().map_or_else(Vec::new, |w| {
            let me = w.peers.slot();
            w.members.borrow().keys().copied().filter(|s| *s != me).collect()
        })
    }

    fn member(&self, slot: u16) -> Option<Member> {
        let w = self.workers.get()?;
        let info = w.members.borrow().get(&slot).cloned()?;
        serde_json::from_value(info).ok()
    }

    /// The other live workers' N2 addresses.
    pub(crate) fn other_n2s(members: &Members, me: u16) -> BTreeSet<IpAddr> {
        members
            .iter()
            .filter(|(slot, _)| **slot != me)
            .filter_map(|(_, info)| serde_json::from_value::<Member>(info.clone()).ok()?.n2)
            .collect()
    }

    /// The worker that serves the UE with this AMF UE NGAP ID, if another.
    pub(crate) fn serves_id_elsewhere(&self, amf_ue_ngap_id: u64) -> Option<u16> {
        let slot = u16::try_from(amf_ue_ngap_id >> ID_SHIFT).ok()?;
        self.live_elsewhere(slot).then_some(slot)
    }

    /// Hand an NGAP PDU from the gNB at `gnb` to the worker in `slot`.
    pub(crate) async fn forward_n2(&self, slot: u16, gnb: &str, pdu: &[u8]) -> bool {
        let (Some(w), Some(gnb)) = (self.workers.get(), peer_ip(gnb)) else {
            return false;
        };
        let mail = Mail::N2 {
            gnb,
            pdu: base64::engine::general_purpose::STANDARD.encode(pdu),
        };
        let body = serde_json::to_vec(&mail).expect("JSON serializes");
        match w.peers.send(slot, &body).await {
            Ok(()) => {
                tracing::debug!(slot, %gnb, "NGAP forwarded to the UE's worker");
                true
            }
            Err(e) => {
                tracing::warn!(slot, error = %e, "forwarding NGAP to the UE's worker failed");
                false
            }
        }
    }

    fn received(&self, mail: &[u8]) {
        match serde_json::from_slice::<Mail>(mail) {
            Ok(Mail::N2 { gnb, pdu }) => {
                let Ok(pdu) = base64::engine::general_purpose::STANDARD.decode(pdu) else {
                    return;
                };
                match self.gnb_injector(gnb) {
                    Some(inject) => {
                        if inject.try_send(pdu).is_err() {
                            tracing::warn!(%gnb, "forwarded NGAP dropped: the association is busy");
                        }
                    }
                    None => tracing::warn!(%gnb, "forwarded NGAP for a gNB this worker has no association with"),
                }
            }
            Err(e) => tracing::warn!(error = %e, "unreadable mail from another worker"),
        }
    }

    /// A 307 to the worker in `slot`, for an SBI request about a UE it
    /// serves (TS 29.500 §6.10.9).
    pub(crate) fn redirect(&self, slot: u16, uri: &http::Uri) -> Option<Response> {
        let root = self.member(slot)?.sbi?;
        let path = uri.path_and_query().map_or(uri.path(), |p| p.as_str());
        let location = format!("{}{path}", root.trim_end_matches('/'));
        tracing::debug!(slot, %location, "SBI request redirected to the UE's worker");
        Some(
            (
                http::StatusCode::TEMPORARY_REDIRECT,
                [(http::header::LOCATION, location)],
            )
                .into_response(),
        )
    }

    /// Record a gNB that made NG Setup with this worker, for the others.
    pub(crate) async fn record_gnb(&self, peer: &str, info: &crate::GnbInfo) {
        let (Some(w), Some(ip)) = (self.workers.get(), peer_ip(peer)) else {
            return;
        };
        let record = serde_json::json!({
            "ranNodeKey": info.key.as_ref().map(hex::encode),
            "tacs": info.tacs,
            "defaultPagingDrx": info.paging_drx,
        });
        if let Err(e) = w.peers.put(GNB, &ip.to_string(), &record).await {
            tracing::warn!(%ip, error = %e, "recording the gNB for the other workers failed");
        }
    }

    /// A gNB another worker set up: what it recorded of it.
    pub(crate) async fn recorded_gnb(&self, peer: &str) -> Option<crate::GnbInfo> {
        let (w, ip) = (self.workers.get()?, peer_ip(peer)?);
        let record = match w.peers.get(GNB, &ip.to_string()).await {
            Ok(r) => r?,
            Err(e) => {
                tracing::warn!(%ip, error = %e, "reading the other workers' gNBs failed");
                return None;
            }
        };
        Some(crate::GnbInfo {
            key: record["ranNodeKey"].as_str().and_then(|k| hex::decode(k).ok()),
            tacs: serde_json::from_value(record["tacs"].clone()).ok(),
            paging_drx: record["defaultPagingDrx"].as_u64().and_then(|d| u8::try_from(d).ok()),
        })
    }
}

/// When the workers change.
pub(crate) async fn changed(members: &mut Option<watch::Receiver<Members>>) -> Members {
    match members {
        Some(m) => {
            if m.changed().await.is_err() {
                *members = None;
                return std::future::pending().await;
            }
            m.borrow_and_update().clone()
        }
        None => std::future::pending().await,
    }
}

/// The value of a member's published details, for tests.
pub fn member_info(member: &Member) -> Value {
    serde_json::to_value(member).expect("JSON serializes")
}

/// A sender of PDUs into an association's handling, as if the gNB sent
/// them on it.
pub(crate) type Injector = mpsc::Sender<Vec<u8>>;
