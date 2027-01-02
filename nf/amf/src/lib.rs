//! Access and Mobility Management Function (TS 23.501 §6.2.1).
//!
//! Implemented so far: N2 with NG Setup ([`gnb`]); UE registration with
//! 5G-AKA through the AUSF, NAS security mode control and initial context
//! setup; UE-initiated deregistration ([`ue`]). Session management, paging,
//! service requests, mobility and the AMF's SBI services are still to come.
//!
//! Registered UEs' contexts are kept in the UDSF, so that they outlive the
//! AMF instance serving them, and another AMF of the set can take the UE
//! over ([`ue::context`]; ADR 0006 §6).
//!
//! The core works on [`Association`]s: NGAP PDUs in and out over channels.
//! On Linux, [`run`] makes them from SCTP connections ([`sctp`]); tests make
//! them in memory.

mod callback;
mod comm;
pub mod config;
mod events;
mod gnb;
mod location;
pub mod managed;
mod mt;
pub mod ngap;
mod positioning;
#[cfg(target_os = "linux")]
pub mod sctp;
mod udsf;
pub mod ue;

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use corus_nas::types::SNssai;
use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::features::Features;
use corus_sbi::nrf::{NrfClient, Registration, Service, advertised, nf_profile};
use serde_json::{Value, json};
use tokio::sync::mpsc;

pub use config::Config;

/// The features of Nudm_SDM the AMF supports (TS 29.503 §6.1.8): `Nssaa`
/// (4), without which the UDM leaves out the slices subject to slice-specific
/// authentication.
const SDM_FEATURES: Features = Features::of(&[4]);

/// The services this AMF offers.
pub const SERVICES: &[Service] = &[
    Service {
        name: "namf-comm",
        api_version_in_uri: "v1",
        api_full_version: "1.4.3",
    },
    Service {
        name: "namf-evts",
        api_version_in_uri: "v1",
        api_full_version: "1.4.2",
    },
    Service {
        name: "namf-mt",
        api_version_in_uri: "v1",
        api_full_version: "1.4.1",
    },
    Service {
        name: "namf-loc",
        api_version_in_uri: "v1",
        api_full_version: "1.4.2",
    },
];
use ue::UeEvent;
use ue::security::Algorithms;

/// An NGAP PDU to send to a gNB, with the SCTP stream to send it on.
#[derive(Debug)]
pub struct N2Out {
    /// 0 for non-UE-associated signalling, another stream for UE-associated
    /// signalling (TS 38.412 §7).
    pub stream: u16,
    pub pdu: Vec<u8>,
}

impl N2Out {
    pub(crate) fn ue(pdu: Vec<u8>) -> Self {
        N2Out { stream: 1, pdu }
    }

    pub(crate) fn non_ue(pdu: &corus_ngap::NGAP_PDU) -> Option<Self> {
        match corus_ngap::encode(pdu) {
            Ok(pdu) => Some(N2Out { stream: 0, pdu }),
            Err(e) => {
                tracing::error!(error = %e, "encoding NGAP failed");
                None
            }
        }
    }
}

/// An N2 association with a gNB: the NGAP PDUs it sends, and a sender for
/// those to it.
#[derive(Debug)]
pub struct Association {
    /// The gNB, for logs.
    pub peer: String,
    pub rx: mpsc::Receiver<Vec<u8>>,
    pub tx: mpsc::Sender<N2Out>,
}

/// What the AMF knows of a gNB from NG Setup and RAN Configuration Update
/// (TS 38.413 §8.7.1, §8.7.2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct GnbInfo {
    /// Its encoded Global RAN Node ID, if it gave one.
    pub key: Option<Vec<u8>>,
    /// The TACs it broadcasts in this AMF's PLMN; `None` if not known (a
    /// gNB recorded before the AMF kept them), when it is paged for any.
    pub tacs: Option<Vec<u32>>,
    /// Its Default Paging DRX (TS 38.413 §9.3.1.90).
    pub paging_drx: Option<u8>,
}

/// A subscription to N1 messages or N2 information of a class.
#[derive(Debug, Clone)]
pub(crate) struct N1n2Subscription {
    pub id: String,
    /// The N1 message class or N2 information class.
    pub class: String,
    /// The subscribing NF's instance ID, if it gave it.
    pub nf_id: Option<String>,
    pub uri: String,
}

/// A gNB set up with this AMF.
#[derive(Debug)]
struct Gnb {
    info: GnbInfo,
    /// Its association with this AMF.
    tx: mpsc::Sender<N2Out>,
}

/// The AMF's shared state.
#[derive(Debug)]
pub struct Amf {
    pub config: Config,
    /// This AMF's NF instance ID (the SMF's `servingNfId`).
    pub nf_instance_id: uuid::Uuid,
    slices: Vec<SNssai>,
    algorithms: Algorithms,
    client: SbiClient,
    nrf: Option<NrfClient>,
    next_amf_ue_ngap_id: AtomicU64,
    ues: Mutex<HashMap<u64, mpsc::Sender<UeEvent>>>,
    /// Registered UEs by SUPI, for N1N2 message transfers.
    supis: Mutex<HashMap<String, mpsc::Sender<UeEvent>>>,
    /// The gNBs set up with this AMF, by peer: their Global RAN Node ID
    /// (encoded, see [`ngap::ran_node_key`]), for handover, and their
    /// association, for paging.
    gnbs: Mutex<HashMap<String, Gnb>>,
    /// Overloaded (TS 23.501 §5.19.5): the gNBs were told OVERLOAD START.
    overloaded: AtomicBool,
    /// The LMF serving each deferred location request, by its LDR
    /// reference, for CancelLocation (TS 29.518 §5.5.2.4).
    pub(crate) deferred_locations: Mutex<HashMap<String, String>>,
    /// UE tasks by the 5G-TMSI of their 5G-GUTI, to find a UE that comes
    /// back from CM-IDLE.
    tmsis: Mutex<HashMap<u32, mpsc::Sender<UeEvent>>>,
    /// The address the SBI is served on (as advertised), once it is.
    sbi_addr: std::sync::OnceLock<corus_sbi::nrf::Endpoint>,
    /// Subscriptions to a UE's N1 messages (UPDP, LPP) or N2 information
    /// (NRPPa), by UE context ID and class (TS 29.518 §5.2.2.3.3).
    n1_subscriptions: Mutex<HashMap<(String, String), N1n2Subscription>>,
    /// Subscriptions to non-UE N2 information (NRPPa), by subscription ID
    /// (TS 29.518 §5.2.2.4.2).
    pub(crate) non_ue_n2_subscriptions: Mutex<HashMap<String, N1n2Subscription>>,
    /// Event exposure: subscriptions and the status they report.
    events: events::Events,
    /// The UDSF that keeps UE contexts, as last discovered.
    udsf_root: udsf::UdsfRoot,
    /// Held while a UE is looked up in the UDSF and restored, so that it is
    /// restored once.
    restoring: tokio::sync::Mutex<()>,
}

/// The H-SMF of a home-routed session ([`Amf::home_smf`]).
pub(crate) struct HomeSmf {
    pub(crate) api_root: String,
    pub(crate) nf_instance_id: Option<String>,
}

/// An authentication started at the AUSF (TS 29.509 §5.2.2.2.2).
#[derive(Debug)]
pub(crate) enum AuthContext {
    FiveGAka(FiveGAka),
    /// EAP-AKA': the AUSF's first EAP packet, and its eap-session URI.
    EapAkaPrime {
        payload: Vec<u8>,
        session: String,
    },
}

/// A 5G SE AV.
#[derive(Debug)]
pub(crate) struct FiveGAka {
    pub rand: [u8; 16],
    pub autn: [u8; 16],
    pub hxres_star: [u8; 16],
    /// The 5g-aka-confirmation URI.
    pub confirmation: String,
}

/// Why Nudm_UECM_Registration did not succeed.
#[derive(Debug)]
pub(crate) enum UecmFailure {
    /// No UDM is configured or discoverable: the AMF works without one.
    NoUdm(anyhow::Error),
    /// The UDM refused: its status and application error.
    Refused {
        status: http::StatusCode,
        cause: Option<String>,
    },
    /// The UDM could not be reached, or failed.
    Failed(anyhow::Error),
}

/// The AUSF does not let this network serve the UE (TS 33.501 §6.1.2).
#[derive(Debug)]
pub(crate) struct ServingNetworkNotAuthorized;

impl std::fmt::Display for ServingNetworkNotAuthorized {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the home network does not authorize this serving network")
    }
}

impl std::error::Error for ServingNetworkNotAuthorized {}

/// The home network knows no such subscriber.
#[derive(Debug)]
pub(crate) struct NoSubscription;

impl std::fmt::Display for NoSubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("404 Not Found USER_NOT_FOUND")
    }
}

impl std::error::Error for NoSubscription {}

/// The AUSF's answer to an EAP packet from the UE.
pub(crate) enum EapAnswer {
    /// Another EAP request for the UE.
    Ongoing(Vec<u8>),
    /// EAP-Success, with the SUPI and K_SEAF.
    Success {
        payload: Vec<u8>,
        supi: String,
        kseaf: [u8; 32],
    },
    /// EAP-Failure.
    Failure(Vec<u8>),
}

fn eap_payload(v: &Value) -> anyhow::Result<Vec<u8>> {
    use base64::Engine;
    let b64 = v.as_str().context("no EAP payload")?;
    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .context("EAP payload not base64")
}

impl Amf {
    pub fn new(config: Config) -> anyhow::Result<Arc<Self>> {
        let ladns = config.ladns.clone();
        config.validate()?;
        let slices = config
            .slices
            .iter()
            .map(|s| s.s_nssai())
            .collect::<anyhow::Result<_>>()?;
        let algorithms = ue::security::algorithms(&config.security)?;
        let client = SbiClient::for_nf("AMF", config.nrf.as_ref())?;
        let nrf = config.nrf.as_ref().map(|n| NrfClient::new(client.clone(), &n.api_root));
        anyhow::ensure!(
            config.ausf.api_root.is_some() || nrf.is_some(),
            "configure [ausf] api-root or an [nrf] to discover the AUSF through"
        );
        let nf_instance_id = config
            .nrf
            .as_ref()
            .and_then(|n| n.nf_instance_id)
            .unwrap_or_else(uuid::Uuid::new_v4);
        Ok(Arc::new(Amf {
            nf_instance_id,
            config,
            slices,
            algorithms,
            client,
            nrf,
            next_amf_ue_ngap_id: AtomicU64::new(1),
            ues: Mutex::default(),
            supis: Mutex::default(),
            tmsis: Mutex::default(),
            sbi_addr: std::sync::OnceLock::new(),
            n1_subscriptions: Mutex::default(),
            non_ue_n2_subscriptions: Mutex::default(),
            events: events::Events::new(ladns),
            gnbs: Mutex::default(),
            overloaded: AtomicBool::new(false),
            deferred_locations: Mutex::default(),
            udsf_root: udsf::UdsfRoot::default(),
            restoring: tokio::sync::Mutex::new(()),
        }))
    }

    /// `5G:mnc<MNC>.mcc<MCC>.3gppnetwork.org` for the GUAMI's PLMN, with
    /// `:<NID>` for an SNPN.
    pub fn serving_network_name(&self) -> String {
        let g = &self.config.guami;
        corus_crypto::kdf::serving_network_name(&g.mcc, &g.mnc, g.nid.as_deref())
    }

    fn t3550(&self) -> Duration {
        Duration::from_secs(self.config.timers.t3550)
    }

    fn t3560(&self) -> Duration {
        Duration::from_secs(self.config.timers.t3560)
    }

    fn add_gnb(&self, peer: &str, info: GnbInfo, tx: mpsc::Sender<N2Out>) {
        self.gnbs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(peer.to_string(), Gnb { info, tx });
    }

    /// What this AMF knows of the gNB at `peer`.
    fn gnb_info(&self, peer: &str) -> Option<GnbInfo> {
        self.gnbs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(peer)
            .map(|g| g.info.clone())
    }

    /// The association of the gNB with this Global RAN Node ID (encoded).
    fn gnb_by_id(&self, id: &[u8]) -> Option<mpsc::Sender<N2Out>> {
        self.gnbs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .find(|g| g.info.key.as_deref() == Some(id))
            .map(|g| g.tx.clone())
    }

    fn remove_gnb(&self, peer: &str) {
        self.gnbs.lock().unwrap_or_else(|e| e.into_inner()).remove(peer);
    }

    /// Page the UE in its registration area (TACs), through the gNBs that
    /// serve a TA of it (TS 23.502 §4.2.3.3, TS 38.413 §8.5.1). Returns how
    /// many gNBs it went to.
    fn page(&self, paging: ngap::PagingRequest<'_>) -> usize {
        let area = paging.area;
        let Some(out) = N2Out::non_ue(&ngap::paging(&self.config, paging)) else {
            return 0;
        };
        let gnbs: Vec<_> = self
            .gnbs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|g| {
                g.info
                    .tacs
                    .as_ref()
                    .is_none_or(|tacs| tacs.iter().any(|t| area.contains(t)))
            })
            .map(|g| g.tx.clone())
            .collect();
        for gnb in &gnbs {
            let _ = gnb.try_send(N2Out {
                stream: out.stream,
                pdu: out.pdu.clone(),
            });
        }
        gnbs.len()
    }

    /// An AMF UE NGAP ID no UE has: a count, within the IE's 40 bits (TS
    /// 38.413 §9.3.3.1).
    fn next_id(&self) -> u64 {
        self.next_amf_ue_ngap_id.fetch_add(1, Ordering::Relaxed) & ((1 << 40) - 1)
    }

    fn add_ue(&self, events: mpsc::Sender<UeEvent>) -> u64 {
        let id = self.next_id();
        self.ues.lock().unwrap_or_else(|e| e.into_inner()).insert(id, events);
        id
    }

    fn ue(&self, id: u64) -> Option<mpsc::Sender<UeEvent>> {
        self.ues.lock().unwrap_or_else(|e| e.into_inner()).get(&id).cloned()
    }

    fn remove_ue(&self, id: u64) {
        self.ues.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
    }

    /// Route `supi` to this task. A task already serving the SUPI (the UE
    /// registered afresh, as from CM-IDLE with a new registration) is told
    /// to end.
    fn add_supi(&self, supi: &str, events: mpsc::Sender<UeEvent>) {
        let old = self
            .supis
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(supi.to_string(), events.clone());
        if let Some(old) = old.filter(|old| !old.same_channel(&events)) {
            let _ = old.try_send(UeEvent::Superseded);
        }
        self.check_load();
    }

    /// Stop routing `supi` to this task (unless another task took it over).
    fn remove_supi(&self, supi: &str, events: &mpsc::Sender<UeEvent>) {
        {
            let mut supis = self.supis.lock().unwrap_or_else(|e| e.into_inner());
            if supis.get(supi).is_some_and(|s| s.same_channel(events)) {
                supis.remove(supi);
            }
        }
        self.check_load();
    }

    /// Whether this AMF is overloaded (TS 23.501 §5.19.5.2).
    pub(crate) fn overloaded(&self) -> bool {
        self.overloaded.load(Ordering::Relaxed)
    }

    /// OVERLOAD START as configured.
    fn overload_start(&self) -> corus_ngap::NGAP_PDU {
        let o = &self.config.overload;
        ngap::overload_start(o.action, o.traffic_load_reduction)
    }

    /// Start or end overload by the registered UEs against the limit, and
    /// tell the gNBs (TS 38.413 §8.7.6, §8.7.7).
    fn check_load(&self) {
        let Some(limit) = self.config.overload.ue_limit else {
            return;
        };
        let load = self.registered_count();
        let stop = limit * usize::from(self.config.overload.stop_percent) / 100;
        if load >= limit && !self.overloaded.swap(true, Ordering::Relaxed) {
            tracing::warn!(load, limit, "AMF overloaded");
            self.broadcast(&self.overload_start());
        } else if load < stop && self.overloaded.swap(false, Ordering::Relaxed) {
            tracing::info!(load, limit, "AMF no longer overloaded");
            self.broadcast(&ngap::overload_stop());
        }
    }

    /// Send a non-UE-associated message to every gNB set up with this AMF.
    /// Returns how many it went to.
    fn broadcast(&self, pdu: &corus_ngap::NGAP_PDU) -> usize {
        let Some(out) = N2Out::non_ue(pdu) else { return 0 };
        let gnbs: Vec<_> = self
            .gnbs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|g| g.tx.clone())
            .collect();
        for gnb in &gnbs {
            let _ = gnb.try_send(N2Out {
                stream: out.stream,
                pdu: out.pdu.clone(),
            });
        }
        gnbs.len()
    }

    /// Subscribe to the UE's N1 messages or N2 information of each class
    /// given (with where to notify); the subscription ID. A new
    /// subscription to a class replaces the UE's previous one.
    fn subscribe_n1(&self, ue_context_id: &str, classes: &[(&str, &str)], nf_id: Option<&str>) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        let mut subscriptions = self.n1_subscriptions.lock().unwrap_or_else(|e| e.into_inner());
        for (class, uri) in classes {
            let subscription = N1n2Subscription {
                id: id.clone(),
                class: class.to_string(),
                nf_id: nf_id.map(str::to_string),
                uri: uri.to_string(),
            };
            subscriptions.insert((ue_context_id.to_string(), class.to_string()), subscription);
        }
        id
    }

    /// End a UE's N1N2 message subscription; whether there was one.
    fn unsubscribe_n1(&self, ue_context_id: &str, id: &str) -> bool {
        let mut subscriptions = self.n1_subscriptions.lock().unwrap_or_else(|e| e.into_inner());
        let before = subscriptions.len();
        subscriptions.retain(|(ue, _), s| ue != ue_context_id || s.id != id);
        subscriptions.len() < before
    }

    /// The UE's subscription to its N1 messages or N2 information of a
    /// class.
    fn n1_subscription(&self, ue_context_id: &str, class: &str) -> Option<N1n2Subscription> {
        self.n1_subscriptions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(ue_context_id.to_string(), class.to_string()))
            .cloned()
    }

    /// Event subscriptions for the UE's location changed: its task starts
    /// or stops the gNB's location reporting.
    pub(crate) fn location_wanted(&self, supi: &str) {
        if let Some(ue) = self.ue_by_supi(supi) {
            let _ = ue.try_send(UeEvent::LocationWanted);
        }
    }

    fn ue_by_supi(&self, supi: &str) -> Option<mpsc::Sender<UeEvent>> {
        self.supis.lock().unwrap_or_else(|e| e.into_inner()).get(supi).cloned()
    }

    /// The number of UE contexts.
    pub fn ue_count(&self) -> usize {
        self.ues.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// The number of UEs this AMF has a task for, by SUPI.
    pub fn registered_count(&self) -> usize {
        self.supis.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// A 5G-TMSI no other UE has, routed to `events`.
    fn allocate_tmsi(&self, events: mpsc::Sender<UeEvent>) -> u32 {
        let mut tmsis = self.tmsis.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let mut octets = [0u8; 4];
            getrandom::fill(&mut octets).expect("randomness");
            let tmsi = u32::from_be_bytes(octets);
            // All ones is reserved (TS 23.003 §2.4).
            if tmsi != u32::MAX && !tmsis.contains_key(&tmsi) {
                tmsis.insert(tmsi, events);
                return tmsi;
            }
        }
    }

    /// Route `tmsi`, a restored UE's, to its task.
    fn claim_tmsi(&self, tmsi: u32, events: mpsc::Sender<UeEvent>) {
        self.tmsis
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tmsi, events);
    }

    /// Route a restored UE's 5G-GUTI to its task, if this AMF assigned it:
    /// one another AMF of the set did may have a 5G-TMSI of this AMF's.
    pub(crate) fn claim_guti(&self, guti: &corus_nas::types::Guti, events: mpsc::Sender<UeEvent>) {
        if guti.amf_pointer == self.config.guami.pointer {
            self.claim_tmsi(guti.tmsi, events);
        }
    }

    /// Stop routing a UE's 5G-GUTI, if this AMF assigned it.
    pub(crate) fn free_guti(&self, guti: &corus_nas::types::Guti) {
        if guti.amf_pointer == self.config.guami.pointer {
            self.free_tmsi(guti.tmsi);
        }
    }

    fn ue_by_tmsi(&self, tmsi: u32) -> Option<mpsc::Sender<UeEvent>> {
        self.tmsis.lock().unwrap_or_else(|e| e.into_inner()).get(&tmsi).cloned()
    }

    fn free_tmsi(&self, tmsi: u32) {
        self.tmsis.lock().unwrap_or_else(|e| e.into_inner()).remove(&tmsi);
    }

    /// The SMF for a PDU session (TS 23.501 §6.3.2): configured, or else
    /// discovered through the NRF as one that serves the session's S-NSSAI
    /// and DNN, in the serving network, where the UE is (TS 29.510
    /// §6.2.3.2.3.1: `snssais`, `dnn`, `target-plmn-list` or `target-snpn`,
    /// `tai`).
    async fn smf_api_root(
        &self,
        s_nssai: &SNssai,
        dnn: Option<&str>,
        tai: Option<&ue::Location>,
    ) -> anyhow::Result<String> {
        if let Some(root) = &self.config.smf.api_root {
            return Ok(root.trim_end_matches('/').to_string());
        }
        let nrf = self.nrf.as_ref().context("no NRF")?;
        let network = self.config.guami.network();
        let mut params = vec![
            ("snssais", json!([ue::snssai_json(s_nssai)]).to_string()),
            match &self.config.guami.nid {
                Some(_) => ("target-snpn", network.to_string()),
                None => ("target-plmn-list", json!([network]).to_string()),
            },
        ];
        if let Some(dnn) = dnn {
            params.push(("dnn", dnn.to_string()));
        }
        if let Some(location) = tai {
            params.push(("tai", location.tai_json().to_string()));
        }
        nrf.discover_api_root_with("SMF", "AMF", "nsmf-pdusession", &params)
            .await?
            .with_context(|| format!("no SMF found through the NRF for {s_nssai:?} and DNN {dnn:?}"))
    }

    /// The H-SMF of a session of `supi` that does not break out here: the
    /// one configured for its home PLMN, or, for a UE of a PLMN that a SEPP
    /// reaches, one discovered there that serves the DNN in the slice (TS
    /// 23.502 §4.3.2.2.3.3). `None` for the network's own subscribers, and
    /// for all in an SNPN, where a credentials holder's UE does not roam
    /// (TS 23.501 §5.30.2.9.3).
    async fn home_smf(&self, supi: &str, s_nssai: &SNssai, dnn: Option<&str>) -> anyhow::Result<Option<HomeSmf>> {
        if self.config.guami.nid.is_some() {
            return Ok(None);
        }
        if let (Some(home), Some(_)) = (self.config.smf.home_smf(supi), dnn) {
            return Ok(Some(HomeSmf {
                api_root: home.api_root.trim_end_matches('/').to_string(),
                nf_instance_id: home.nf_instance_id.clone(),
            }));
        }
        let Some(plmn) = self.client.home_plmn(supi).await else {
            return Ok(None);
        };
        let dnn = dnn.with_context(|| format!("no DNN for a session in {plmn}"))?;
        let nrf = self.nrf.as_ref().context("no NRF")?;
        let params = [
            corus_sbi::nrf::in_plmn(&plmn),
            ("snssais", json!([ue::snssai_json(s_nssai)]).to_string()),
            ("dnn", dnn.to_string()),
        ];
        let (id, api_root) = nrf
            .discover_instance_with("SMF", "AMF", "nsmf-pdusession", &params)
            .await?
            .with_context(|| format!("no SMF found in {plmn} for {s_nssai:?} and DNN {dnn}"))?;
        Ok(Some(HomeSmf {
            api_root,
            nf_instance_id: Some(id),
        }))
    }

    /// The PCF to use for `service`: configured, or else discovered through
    /// the NRF. `None` if there is none.
    async fn pcf_api_root(&self, service: &str) -> Option<String> {
        if let Some(root) = &self.config.pcf.api_root {
            return Some(root.trim_end_matches('/').to_string());
        }
        match self.nrf.as_ref()?.discover_api_root("PCF", "AMF", service).await {
            Ok(root) => root,
            Err(e) => {
                tracing::warn!(error = %e, "PCF discovery failed");
                None
            }
        }
    }

    /// The SMSF: configured, or else discovered through the NRF. `None` if
    /// there is none.
    async fn smsf_api_root(&self) -> Option<String> {
        if let Some(root) = &self.config.smsf.api_root {
            return Some(root.trim_end_matches('/').to_string());
        }
        match self.nrf.as_ref()?.discover_api_root("SMSF", "AMF", "nsmsf-sms").await {
            Ok(root) => root,
            Err(e) => {
                tracing::warn!(error = %e, "SMSF discovery failed");
                None
            }
        }
    }

    /// The 5G-EIR: configured, or else discovered through the NRF. `None`
    /// if there is none.
    async fn eir_api_root(&self) -> Option<String> {
        if let Some(root) = &self.config.eir.api_root {
            return Some(root.trim_end_matches('/').to_string());
        }
        match self
            .nrf
            .as_ref()?
            .discover_api_root("5G_EIR", "AMF", "n5g-eir-eic")
            .await
        {
            Ok(root) => root,
            Err(e) => {
                tracing::warn!(error = %e, "5G-EIR discovery failed");
                None
            }
        }
    }

    /// The NSSF for `service`: configured, or else discovered through the
    /// NRF. `None` if there is none.
    async fn nssf_api_root(&self, service: &str) -> Option<String> {
        if let Some(root) = &self.config.nssf.api_root {
            return Some(root.trim_end_matches('/').to_string());
        }
        match self.nrf.as_ref()?.discover_api_root("NSSF", "AMF", service).await {
            Ok(root) => root,
            Err(e) => {
                tracing::warn!(error = %e, "NSSF discovery failed");
                None
            }
        }
    }

    /// The NSSAAF's apiRoot (Nnssaaf_NSSAA, TS 29.526): configured, or
    /// discovered.
    pub(crate) async fn nssaaf_api_root(&self) -> Option<String> {
        if let Some(root) = &self.config.nssaaf.api_root {
            return Some(root.trim_end_matches('/').to_string());
        }
        match self
            .nrf
            .as_ref()?
            .discover_api_root("NSSAAF", "AMF", "nnssaaf-nssaa")
            .await
        {
            Ok(root) => root,
            Err(e) => {
                tracing::warn!(error = %e, "NSSAAF discovery failed");
                None
            }
        }
    }

    /// An LMF's apiRoot (Nlmf_Location, TS 29.572): configured, or
    /// discovered.
    pub(crate) async fn lmf_api_root(&self) -> Option<String> {
        if let Some(root) = &self.config.lmf.api_root {
            return Some(root.trim_end_matches('/').to_string());
        }
        match self.nrf.as_ref()?.discover_api_root("LMF", "AMF", "nlmf-loc").await {
            Ok(root) => root,
            Err(e) => {
                tracing::warn!(error = %e, "LMF discovery failed");
                None
            }
        }
    }

    /// Tell the NSSF which slices this AMF supports in each of its TAs
    /// (Nnssf_NSSAIAvailability Update, TS 29.531 §5.3.2.2.2), trying for
    /// a while if it is not there yet.
    async fn report_nssai_availability(&self) {
        let g = &self.config.guami;
        let slices: Vec<serde_json::Value> = self.slices.iter().map(ue::snssai_json).collect();
        let data: Vec<serde_json::Value> = self
            .config
            .tacs
            .iter()
            .map(|tac| {
                serde_json::json!({
                    "tai": g.tai(*tac),
                    "supportedSnssaiList": slices,
                })
            })
            .collect();
        let body = serde_json::json!({ "supportedNssaiAvailabilityData": data });
        for _ in 0..30 {
            if let Some(root) = self.nssf_api_root("nnssf-nssaiavailability").await {
                let url = format!(
                    "{root}/nnssf-nssaiavailability/v1/nssai-availability/{}",
                    self.nf_instance_id
                );
                match self.client.put::<_, serde_json::Value>(&url, &body).await {
                    Ok(_) => {
                        tracing::info!(tacs = data.len(), "NSSAI availability reported to the NSSF");
                        return;
                    }
                    Err(e) => tracing::warn!(error = %e, "reporting NSSAI availability failed"),
                }
            } else if self.config.nssf.api_root.is_none() && self.nrf.is_none() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    }

    /// This AMF's own SBI apiRoot, for callbacks: where it serves (by its
    /// FQDN over "https"), or else the configured address.
    pub fn sbi_api_root(&self) -> String {
        let mut at = self
            .sbi_addr
            .get()
            .cloned()
            .unwrap_or_else(|| self.config.sbi.bind.into());
        if at.addr.ip().is_unspecified() {
            at.addr.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        }
        at.api_root()
    }

    /// The UDM of a subscriber: for a roaming UE, in its home PLMN (TS
    /// 23.501 §6.3.8), found through the NRFs; else configured, or
    /// discovered.
    async fn udm_api_root(&self, supi: &str) -> anyhow::Result<String> {
        self.find_udm(supi, "nudm-sdm")
            .await?
            .context("no UDM found through the NRF")
    }

    /// [`Self::udm_api_root`], for `service`; `None` if there is no UDM.
    async fn find_udm(&self, supi: &str, service: &str) -> anyhow::Result<Option<String>> {
        let home = self.client.home_plmn(supi).await;
        if let (None, Some(root)) = (&home, &self.config.udm.api_root) {
            return Ok(Some(root.trim_end_matches('/').to_string()));
        }
        let Some(nrf) = self.nrf.as_ref() else {
            return Ok(None);
        };
        let params = match &home {
            Some(plmn) => vec![corus_sbi::nrf::in_plmn(plmn), ("supi", supi.to_string())],
            None => Vec::new(),
        };
        Ok(nrf.discover_api_root_with("UDM", "AMF", service, &params).await?)
    }

    /// Pass the UE's acknowledgement of steering of roaming information or
    /// a UE parameters update to the UDM (Nudm_SDM_Info, TS 29.503
    /// §5.2.2.6.2, §5.2.2.6.3): `resource` `sor-ack` or `upu-ack`.
    pub(crate) async fn udm_acknowledge(&self, supi: &str, resource: &str, body: &Value) -> anyhow::Result<()> {
        let root = self.udm_api_root(supi).await?;
        self.client
            .put::<_, Value>(&format!("{root}/nudm-sdm/v2/{supi}/am-data/{resource}"), body)
            .await
            .map_err(describe)?;
        Ok(())
    }

    /// Register as the UE's AMF for 3GPP access at the UDM (Nudm_UECM,
    /// TS 29.503 §5.3.2.2.2), so that the UDM finds this AMF, as for event
    /// exposure.
    pub(crate) async fn register_at_udm(
        &self,
        supi: &str,
        pei: Option<&str>,
        initial: bool,
    ) -> Result<(), UecmFailure> {
        let root = self
            .find_udm(supi, "nudm-uecm")
            .await
            .map_err(UecmFailure::Failed)?
            .ok_or_else(|| UecmFailure::NoUdm(anyhow::anyhow!("no UDM configured, or found through an NRF")))?;
        let mut registration = json!({
            "amfInstanceId": self.nf_instance_id.to_string(),
            "deregCallbackUri": format!("{}/namf-callback/v1/{supi}/dereg-notify", self.sbi_api_root()),
            "guami": self.guami_json(),
            "ratType": "NR",
            "initialRegistrationInd": initial,
            // The UE's event subscriptions at the UDM come to an AMF from
            // the UDM, never with the UE's context from another AMF.
            "noEeSubscriptionInd": true,
        });
        if let Some(pei) = pei {
            registration["pei"] = json!(pei);
        }
        // Its deregistration notifications to the set (TS 29.500 §6.12.4).
        self.bound(&[corus_sbi::binding::CALLBACK])
            .put::<_, Value>(
                &format!("{root}/nudm-uecm/v1/{supi}/registrations/amf-3gpp-access"),
                &registration,
            )
            .await
            .map_err(|e| match e {
                ClientError::Problem(p) => UecmFailure::Refused {
                    status: p.status,
                    cause: p.cause().map(|c| c.to_string()),
                },
                other => UecmFailure::Failed(anyhow::anyhow!(other)),
            })?;
        Ok(())
    }

    /// The client for a request that binds its peer to this AMF and its
    /// AMF Set (TS 29.500 §6.12; ADR 0024): a `3gpp-Sbi-Binding` for
    /// `scopes` (callbacks, the AMF's other services), this AMF preferred
    /// and any of its set able to serve, with the set's recovery time once
    /// known.
    pub(crate) fn bound(&self, scopes: &[&str]) -> SbiClient {
        use corus_sbi::binding::{BINDING, Binding};
        let set = self.nf_set_id();
        let mut binding = Binding::instance_in_set(self.nf_instance_id, &set);
        for scope in scopes {
            binding = binding.with("scope", *scope);
        }
        if let Some(at) = corus_sbi::sets::recovery_time(&set) {
            binding = binding.with_recovery_time(at);
        }
        self.client
            .with_header(http::HeaderName::from_static(BINDING), binding.to_header())
    }

    pub(crate) fn guami_json(&self) -> Value {
        guami_json(&self.config)
    }

    /// Purge the UE's context at the UDM (TS 23.502 §4.5.3): set
    /// `purgeFlag` in this AMF's registration (TS 29.503 §5.3.2.4.2), so
    /// that the UDM no longer takes this AMF to serve the UE.
    pub(crate) async fn purge_at_udm(&self, supi: &str) -> anyhow::Result<()> {
        let root = self.udm_api_root(supi).await?;
        let patch = json!({ "guami": self.guami_json(), "purgeFlag": true });
        self.client
            .merge_patch::<_, Value>(
                &format!("{root}/nudm-uecm/v1/{supi}/registrations/amf-3gpp-access"),
                &patch,
            )
            .await
            .map_err(describe)?;
        Ok(())
    }

    /// The UDM notified that another AMF registered for the UE: what to do
    /// about it, by the registration the UDM has now (Nudm_UECM_Get, TS
    /// 29.503 §5.3.2.5.2). `None` if that is this AMF's: the notification
    /// was for another AMF of the set, or the UE has come back since. Also
    /// if the UDM does not say: the UE is then left to its mobile reachable
    /// timer, rather than dropped by the AMF that serves it.
    pub(crate) async fn ue_registered_elsewhere(&self, supi: &str, initial: bool) -> Option<ue::Deregistration> {
        let registration = async {
            let root = self.udm_api_root(supi).await?;
            let url = format!("{root}/nudm-uecm/v1/{supi}/registrations/amf-3gpp-access");
            match self.client.get::<Value>(&url).await {
                Ok(r) => Ok(r.body.unwrap_or_default()),
                // Gone from the new AMF too.
                Err(ClientError::Problem(p)) if p.status == http::StatusCode::NOT_FOUND => Ok(Value::Null),
                Err(e) => Err(describe(e)),
            }
        };
        let registration = match registration.await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(%supi, error = %e, "the UDM does not say which AMF serves the UE; the UE is kept");
                return None;
            }
        };
        let own = self.nf_instance_id.to_string();
        if registration["amfInstanceId"]
            .as_str()
            .is_some_and(|id| id.eq_ignore_ascii_case(&own))
        {
            tracing::info!(%supi, "the UE is registered with this AMF; it is kept");
            return None;
        }
        // The AMF Region and Set of an AMF ID, without the AMF Pointer.
        let set = |guami: &Value| {
            let id = u32::from_str_radix(guami["amfId"].as_str()?, 16).ok()?;
            Some((guami["plmnId"].clone(), id >> 6))
        };
        let same_set = set(&registration["guami"]).is_some_and(|s| Some(s) == set(&self.guami_json()));
        Some(ue::Deregistration::ToAmf { initial, same_set })
    }

    /// Tell the AUSF the UE is deregistered (Nausf_UEAuthentication_Deregister,
    /// TS 29.509), so that it drops the UE's K_AUSF. An AUSF that kept
    /// nothing for the UE (404) is not a failure.
    pub(crate) async fn ausf_deregister(&self, supi: &str) -> anyhow::Result<()> {
        let root = self.ausf_api_root(supi).await?;
        match self
            .client
            .post::<_, Value>(
                &format!("{root}/nausf-auth/v1/ue-authentications/deregister"),
                &json!({ "supi": supi }),
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(ClientError::Problem(p)) if p.status == http::StatusCode::NOT_FOUND => Ok(()),
            Err(e) => Err(describe(e)),
        }
    }

    /// Subscribe to changes of the UE's access and mobility and SMF
    /// selection data (Nudm_SDM_Subscribe, TS 29.503 §5.2.2.3): the
    /// subscription's URI.
    pub(crate) async fn sdm_subscribe(&self, supi: &str) -> anyhow::Result<String> {
        let root = self.udm_api_root(supi).await?;
        let g = &self.config.guami;
        let resource = |data: &str| format!("{root}/nudm-sdm/v2/{supi}/{data}");
        let body = json!({
            "nfInstanceId": self.nf_instance_id.to_string(),
            "callbackReference": format!("{}/namf-callback/v1/{supi}/sdm-change", self.sbi_api_root()),
            "monitoredResourceUris": [resource("am-data"), resource("smf-select-data")],
            "supportedFeatures": SDM_FEATURES,
            "plmnId": { "mcc": g.mcc, "mnc": g.mnc },
        });
        // Its change notifications to the set (TS 29.500 §6.12.4).
        let response = self
            .bound(&[corus_sbi::binding::CALLBACK])
            .post::<_, Value>(&format!("{root}/nudm-sdm/v2/{supi}/sdm-subscriptions"), &body)
            .await
            .map_err(describe)?;
        let location = response
            .headers
            .get(http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let id = response
            .body
            .as_ref()
            .and_then(|b| b["subscriptionId"].as_str())
            .map(|id| format!("{root}/nudm-sdm/v2/{supi}/sdm-subscriptions/{id}"));
        location.or(id).context("no SDM subscription URI")
    }

    /// Nudm_SDM_Unsubscribe.
    pub(crate) async fn sdm_unsubscribe(&self, uri: &str) -> anyhow::Result<()> {
        self.client.delete::<Value>(uri).await.map_err(describe)?;
        Ok(())
    }

    /// The UE's subscription (Nudm_SDM, TS 29.503 §5.2.2.2): `None` if the UDM
    /// has no access and mobility data for it.
    pub(crate) async fn subscription(&self, supi: &str) -> anyhow::Result<Option<ue::subscription::Subscription>> {
        let root = self.udm_api_root(supi).await?;
        let g = &self.config.guami;
        let plmn: String = g
            .network()
            .to_string()
            .bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => (b as char).to_string(),
                _ => format!("%{b:02X}"),
            })
            .collect();
        let get =
            |data: &str| format!("{root}/nudm-sdm/v2/{supi}/{data}?plmn-id={plmn}&supported-features={SDM_FEATURES}");
        let am: Value = match self.client.get(&get("am-data")).await {
            Ok(r) => r.body.context("empty access and mobility data")?,
            Err(ClientError::Problem(p)) if p.status == http::StatusCode::NOT_FOUND => return Ok(None),
            Err(e) => return Err(describe(e)),
        };
        let selection: Option<Value> = match self.client.get(&get("smf-select-data")).await {
            Ok(r) => r.body,
            Err(ClientError::Problem(p)) if p.status == http::StatusCode::NOT_FOUND => None,
            Err(e) => return Err(describe(e)),
        };
        Ok(Some(ue::subscription::Subscription::from_json(&am, selection.as_ref())))
    }

    /// The AUSF for a subscriber (TS 23.501 §6.3.4): for a roaming UE, in
    /// its home PLMN; else configured, or else discovered. It is discovered
    /// by the SUCI's routing indicator or the SUPI.
    async fn ausf_api_root(&self, supi_or_suci: &str) -> anyhow::Result<String> {
        let home = self.client.home_plmn(supi_or_suci).await;
        if let (None, Some(root)) = (&home, &self.config.ausf.api_root) {
            return Ok(root.trim_end_matches('/').to_string());
        }
        let nrf = self.nrf.as_ref().context("no NRF")?;
        let mut params = corus_sbi::nrf::subscriber_params(supi_or_suci, None, None);
        params.extend(home.as_ref().map(corus_sbi::nrf::in_plmn));
        nrf.discover_api_root_with("AUSF", "AMF", "nausf-auth", &params)
            .await?
            .context("no AUSF found through the NRF")
    }

    /// Start 5G-AKA at the AUSF (TS 29.509 §5.2.2.2.2).
    pub(crate) async fn ausf_authenticate(
        &self,
        suci: &str,
        serving_network_name: &str,
        resynchronization_info: Option<Value>,
    ) -> anyhow::Result<AuthContext> {
        let root = self.ausf_api_root(suci).await?;
        let mut info = json!({ "supiOrSuci": suci, "servingNetworkName": serving_network_name });
        if let Some(resync) = resynchronization_info {
            info["resynchronizationInfo"] = resync;
        }
        let ctx: Value = self
            .client
            .post(&format!("{root}/nausf-auth/v1/ue-authentications"), &info)
            .await
            .map_err(|e| match e {
                ClientError::Problem(p) if p.cause() == Some("SERVING_NETWORK_NOT_AUTHORIZED") => {
                    ServingNetworkNotAuthorized.into()
                }
                ClientError::Problem(p) if p.cause() == Some("USER_NOT_FOUND") => NoSubscription.into(),
                e => describe(e),
            })?
            .body
            .context("empty authentication context")?;
        if ctx["authType"] == "EAP_AKA_PRIME" {
            return Ok(AuthContext::EapAkaPrime {
                payload: eap_payload(&ctx["5gAuthData"])?,
                session: ctx["_links"]["eap-session"]["href"]
                    .as_str()
                    .context("no eap-session link")?
                    .to_string(),
            });
        }
        let field = |name: &str| -> anyhow::Result<[u8; 16]> {
            let hex_value = ctx["5gAuthData"][name].as_str().with_context(|| format!("no {name}"))?;
            hex::decode(hex_value)
                .ok()
                .and_then(|v| v.try_into().ok())
                .with_context(|| format!("invalid {name}"))
        };
        Ok(AuthContext::FiveGAka(FiveGAka {
            rand: field("rand")?,
            autn: field("autn")?,
            hxres_star: field("hxresStar")?,
            confirmation: ctx["_links"]["5g-aka"]["href"]
                .as_str()
                .context("no 5g-aka link")?
                .to_string(),
        }))
    }

    /// Relay the UE's EAP packet to the AUSF's eap-session (TS 29.509
    /// §5.2.2.2.3).
    pub(crate) async fn ausf_eap(&self, session: &str, payload: &[u8]) -> anyhow::Result<EapAnswer> {
        use base64::Engine;
        let body = json!({ "eapPayload": base64::engine::general_purpose::STANDARD.encode(payload) });
        let result: Value = self
            .client
            .post(session, &body)
            .await
            .map_err(describe)?
            .body
            .context("empty EAP session")?;
        let payload = eap_payload(&result["eapPayload"])?;
        Ok(match result["authResult"].as_str() {
            Some("AUTHENTICATION_SUCCESS") => EapAnswer::Success {
                payload,
                supi: result["supi"].as_str().context("no SUPI")?.to_string(),
                kseaf: result["kSeaf"]
                    .as_str()
                    .and_then(|k| hex::decode(k).ok())
                    .and_then(|k| k.try_into().ok())
                    .context("no K_SEAF")?,
            },
            Some("AUTHENTICATION_FAILURE") => EapAnswer::Failure(payload),
            _ => EapAnswer::Ongoing(payload),
        })
    }

    /// Confirm 5G-AKA at the AUSF (TS 29.509 §5.2.2.2.2): the SUPI and K_SEAF.
    pub(crate) async fn ausf_confirm(
        &self,
        confirmation: &str,
        res_star: &[u8; 16],
    ) -> anyhow::Result<(String, [u8; 32])> {
        let result: Value = self
            .client
            .put(confirmation, &json!({ "resStar": hex::encode(res_star) }))
            .await
            .map_err(describe)?
            .body
            .context("empty confirmation result")?;
        anyhow::ensure!(
            result["authResult"] == "AUTHENTICATION_SUCCESS",
            "authentication result {}",
            result["authResult"]
        );
        let supi = result["supi"].as_str().context("no SUPI")?.to_string();
        let kseaf = result["kseaf"]
            .as_str()
            .and_then(|k| hex::decode(k).ok())
            .and_then(|k| k.try_into().ok())
            .context("no K_SEAF")?;
        Ok((supi, kseaf))
    }
}

fn describe(e: ClientError) -> anyhow::Error {
    match e {
        ClientError::Problem(p) => anyhow::anyhow!("{} {}", p.status, p.cause().unwrap_or_default()),
        other => anyhow::anyhow!(other),
    }
}

/// Handle associations as they come, until `shutdown` completes.
pub async fn serve<F>(amf: Arc<Amf>, mut associations: mpsc::Receiver<Association>, shutdown: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        tokio::select! {
            association = associations.recv() => match association {
                Some(association) => {
                    tokio::spawn(gnb::run(amf.clone(), association));
                }
                None => break,
            },
            () = &mut shutdown => break,
        }
    }
    // Going: its GUAMI is no longer served (TS 38.413 §8.7.5), and the gNBs
    // select another AMF of the set for its UEs.
    if amf.broadcast(&ngap::amf_status_indication(&amf.config)) > 0 {
        tracing::info!("telling the gNBs the AMF's GUAMI is unavailable");
        // For the gNBs' associations to send it.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// This AMF's GUAMI as a `Guami` (TS 29.571 §5.4.4.3).
fn guami_json(config: &Config) -> Value {
    let g = &config.guami;
    json!({
        "plmnId": g.network(),
        "amfId": format!("{:02x}{:04x}", g.region_id, (g.set_id << 6) | u16::from(g.pointer)),
    })
}

/// The AMF's `AmfInfo` for its NF profile (TS 29.510 §6.1.6.2.11), by
/// which NFs and other AMFs find it: its AMF Set and Region, its GUAMI,
/// the TAIs it serves, the events it reports and, if bound to one, its N2
/// address.
fn amf_info(config: &Config) -> corus_sbi_models::NnrfNfManagementAmfInfo {
    let g = &config.guami;
    let mut info = json!({
        "amfSetId": format!("{:03x}", g.set_id),
        "amfRegionId": format!("{:02x}", g.region_id),
        "guamiList": [guami_json(config)],
        "amfEvents": events::EVENTS,
    });
    if !config.tacs.is_empty() {
        info["taiList"] = config.tacs.iter().map(|tac| g.tai(*tac)).collect();
    }
    // With an address only: one is required (bound to any, there is none
    // to give).
    let n2 = match config.n2.bind.ip() {
        ip if ip.is_unspecified() => None,
        std::net::IpAddr::V4(ip) => Some(json!({ "ipv4EndpointAddress": [ip] })),
        std::net::IpAddr::V6(ip) => Some(json!({ "ipv6EndpointAddress": [ip] })),
    };
    // `amfName` is left out: the model wants an FQDN, the configured name
    // need not be one.
    if let Some(n2) = n2 {
        info["n2InterfaceAmfInfo"] = n2;
    }
    serde_json::from_value(info).expect("the AMF information fits its model")
}

/// Serve the AMF's SBI services (Namf_Communication) on `listener` until
/// `shutdown` completes, registered with the NRF if one is configured.
pub async fn serve_sbi<F>(amf: Arc<Amf>, listener: tokio::net::TcpListener, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let local = listener.local_addr()?;
    let _ = amf.sbi_addr.set(match &amf.config.nrf {
        Some(nrf_config) => advertised(nrf_config, local),
        None => local.into(),
    });
    events::Events::start(&amf);
    let reporter = amf.clone();
    let report = tokio::spawn(async move { reporter.report_nssai_availability().await });
    let learner = amf.clone();
    let set_recovery = tokio::spawn(async move { learner.learn_set_recovery_time().await });
    let registration = amf.config.nrf.as_ref().zip(amf.nrf.clone()).map(|(nrf_config, nrf)| {
        let mut profile = nf_profile(amf.nf_instance_id, "AMF", advertised(nrf_config, local), SERVICES);
        profile.amf_info = Some(amf_info(&amf.config));
        // Its AMF Set (TS 23.501 §5.21.3; ADR 0024), which consumers bind
        // to and discover by.
        let mut doc = serde_json::to_value(&profile).expect("a profile serializes");
        doc["nfSetIdList"] = json!([amf.nf_set_id()]);
        Registration::start(nrf, serde_json::from_value(doc).expect("the profile fits its model"))
    });
    tracing::info!(addr = %local, nf_instance_id = %amf.nf_instance_id, "AMF serving SBI");
    // Deregistered as soon as it is told to stop, before its connections
    // drain (TS 23.501 §5.21.2.2.1): peers stop selecting it while the
    // drain may outlast the pod's grace period.
    let shutdown = async move {
        shutdown.await;
        if let Some(registration) = registration {
            registration.stop().await;
        }
    };
    let result = corus_sbi::server::serve(
        listener,
        comm::router(amf.clone())
            .merge(events::router(amf.clone()))
            .merge(mt::router(amf.clone()))
            .merge(location::router(amf.clone()))
            .merge(callback::router(amf)),
        shutdown,
    )
    .await;
    report.abort();
    set_recovery.abort();
    result.context("serving SBI")
}

/// Run the AMF: N2 over SCTP and the SBI on the configured addresses, until
/// `shutdown` completes. SCTP needs Linux.
pub async fn run<F>(config: Config, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let amf = Amf::new(config)?;
    #[cfg(target_os = "linux")]
    {
        let (close_n2, close) = tokio::sync::watch::channel(false);
        let (addr, associations) = sctp::listen_until(amf.config.n2.bind, close).await?;
        tracing::info!(%addr, "AMF serving N2");
        let sbi = tokio::net::TcpListener::bind(amf.config.sbi.bind)
            .await
            .with_context(|| format!("binding {}", amf.config.sbi.bind))?;
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let sbi_task = tokio::spawn(serve_sbi(amf.clone(), sbi, async move {
            let mut rx = stop_rx;
            let _ = rx.wait_for(|stop| *stop).await;
        }));
        serve(amf, associations, shutdown).await;
        // Its gNBs told its GUAMI is unavailable, its associations close: a
        // gNB that does not act on AMF STATUS INDICATION still stops
        // sending it UEs.
        let _ = close_n2.send(true);
        close_n2.closed().await;
        // Only then does it leave the NRF: NFs that find it gone turn to
        // another AMF of its set, which pages its UEs, and a gNB still
        // associated with this one would send it their answers.
        let _ = stop_tx.send(true);
        sbi_task.await??;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (amf, shutdown);
        anyhow::bail!("N2 needs SCTP, which corus supports on Linux only")
    }
}
