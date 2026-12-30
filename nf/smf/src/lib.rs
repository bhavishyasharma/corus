//! Session Management Function (TS 23.501 §6.2.2).
//!
//! Implemented so far: IPv4 PDU sessions through the AMF
//! ([`pdu_session`]): UE address allocation, the PFCP session on the UPF
//! ([`session`], over [`n4`]), the PDU SESSION ESTABLISHMENT ACCEPT and the
//! N2 setup transfer for the gNB, the gNB's tunnel, and release by the UE or
//! the AMF. One UPF and configured DNNs. Session subscription data from the
//! UDM, policy from the PCF (when there is one, [`policy`]): a default QoS
//! flow, and a QoS flow for each PCC rule ([`qos`]), which policy updates
//! add and remove by network-requested PDU session modification.

pub mod charging;
pub mod config;
pub mod dhcpv6;
pub mod events;
pub mod gsm;
pub mod home;
pub mod kept;
pub mod ladn;
pub mod managed;
pub mod monitoring;
pub mod n2;
pub mod n4;
pub mod pcscf;
pub mod pdu_session;
pub mod policy;
pub mod pool;
pub mod qos;
pub mod ra;
pub mod radius;
pub mod secondary;
pub mod security;
pub mod session;
pub mod ssc;
pub mod subscription;
pub mod udm;
pub mod ue_qos;
pub mod upf;
pub mod visited;

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::Context;
use corus_nas::types::SNssai;
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::{NrfClient, Registration, Service, advertised, nf_profile};
use tokio::net::TcpListener;

pub use config::Config;
use config::DnnConfig;
use n4::N4;
use pool::Pool;
use session::SmContext;

/// The services this SMF offers.
pub const SERVICES: &[Service] = &[
    Service {
        name: "nsmf-pdusession",
        api_version_in_uri: "v1",
        api_full_version: "1.4.2",
    },
    Service {
        name: "nsmf-event-exposure",
        api_version_in_uri: "v1",
        api_full_version: "1.4.2",
    },
];

/// A data network in a slice, with its address pools: IPv4, IPv6, or
/// both (each shared by the DNN's entries in other slices with the same
/// pool).
#[derive(Debug)]
pub struct Dnn {
    pub config: DnnConfig,
    pub s_nssai: SNssai,
    pub pool: Option<Arc<Pool>>,
    pub pool6: Option<Arc<pool::Pool6>>,
    /// Prefixes to delegate over DHCPv6 (F1b).
    pub delegation: Option<Arc<pool::Pool6>>,
}

/// The SMF's shared state.
#[derive(Debug)]
pub struct Smf {
    pub config: Config,
    pub dnns: Vec<Dnn>,
    /// The UPFs, by index (a session's `upf`).
    pub upfs: Vec<upf::Upf>,
    /// Where SM contexts are kept, if they are ([`kept`]).
    udsf: Option<kept::Udsf>,
    keeper: kept::Keeper,
    /// Event subscriptions (Nsmf_EventExposure).
    events: events::Events,
    client: SbiClient,
    nrf: Option<NrfClient>,
    /// This SMF's NF instance ID.
    pub nf_instance_id: uuid::Uuid,
    contexts: Mutex<HashMap<String, SmContext>>,
    /// Sessions being authenticated by their DN-AAA, by SM context
    /// reference ([`secondary`]).
    authenticating: Mutex<HashMap<String, secondary::Authenticating>>,
    /// Visited sessions whose H-SMF waits for the UE's answer to a
    /// command, by SM context reference ([`visited`]).
    vsmf_waiting: Mutex<HashMap<String, tokio::sync::oneshot::Sender<Vec<u8>>>>,
    /// Early UP path change notifications waiting for an AF's
    /// acknowledgement (`AckOfNotify`), by the ID in their `ackUri`.
    up_path_acks: Mutex<HashMap<String, tokio::sync::oneshot::Sender<serde_json::Value>>>,
    next_seid: AtomicU64,
    /// Identifies each network command sent to a UE.
    next_command: AtomicU64,
    /// The next Charging ID (TS 32.255): unique among the SMF's sessions.
    next_charging_id: std::sync::atomic::AtomicU32,
    /// GTP-U with the UPF (CP to UP data forwarding: Router
    /// Advertisements; UP to CP: Router Solicitations), on the N4 address.
    gtpu: Option<Arc<tokio::net::UdpSocket>>,
}

impl Smf {
    /// The SMF's GTP-U tunnel for a session's packets from the UPF: its
    /// address and a TEID of the session's (its SEID's low 32 bits).
    pub fn gtpu_tunnel(&self, local_seid: u64) -> Option<(std::net::Ipv4Addr, u32)> {
        match self.gtpu.as_ref()?.local_addr().ok()?.ip() {
            std::net::IpAddr::V4(a) => Some((a, local_seid as u32)),
            std::net::IpAddr::V6(_) => None,
        }
    }

    /// Where the SMF receives GTP-U.
    pub fn gtpu_address(&self) -> Option<std::net::SocketAddr> {
        self.gtpu.as_ref()?.local_addr().ok()
    }

    /// A G-PDU from the UPF (UP to CP data forwarding, ADR 0007): a UE's
    /// Router Solicitation is answered with a Router Advertisement, and its
    /// DHCPv6 messages by the SMF's DHCPv6 server (F1b).
    async fn g_pdu_from_upf(self: &Arc<Self>, message: &[u8]) {
        let Some(pdu) = corus_gtpu::parse_g_pdu(message) else {
            return;
        };
        let p = pdu.payload;
        let found = self
            .contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|(_, c)| c.local_seid as u32 == pdu.teid && c.ue_ipv6.is_some())
            .map(|(r, c)| (r.clone(), c.clone()));
        let Some((reference, context)) = found else { return };
        let solicitation = p.first().is_some_and(|v| v >> 4 == 6) && p.get(6) == Some(&58) && p.get(40) == Some(&133);
        if solicitation {
            tracing::debug!(supi = %context.supi, "router solicitation; advertising");
            self.router_advertisement(&context).await;
        } else if let Some(request) = dhcpv6::parse(p) {
            let smf = self.clone();
            tokio::spawn(async move { smf.dhcpv6(&reference, request).await });
        }
    }

    /// A Router Advertisement to the UE of an IPv6 session with its user
    /// plane up (ADR 0007): through the UPF, which sends it down the UE's
    /// tunnel.
    pub async fn router_advertisement(&self, context: &SmContext) {
        let (Some(prefix), Some((upf, teid)), Some(gtpu)) = (context.ue_ipv6, context.upf_cp, self.gtpu.as_ref())
        else {
            return;
        };
        let ra = ra::router_advertisement(prefix, u32::from(gsm::UE_IPV4_LINK_MTU));
        let pdu = corus_gtpu::downlink_g_pdu(teid, gsm::DEFAULT_QFI, &ra);
        match gtpu.send_to(&pdu, (upf, corus_gtpu::PORT)).await {
            Ok(_) => tracing::debug!(supi = %context.supi, %prefix, "router advertisement sent"),
            Err(e) => tracing::warn!(supi = %context.supi, error = %e, "sending a router advertisement failed"),
        }
    }

    /// An IPv6 packet from the SMF to the UE of a session with its user
    /// plane up, as a Router Advertisement goes.
    pub(crate) async fn to_ue(&self, context: &SmContext, packet: &[u8]) {
        let (Some((upf, teid)), Some(gtpu)) = (context.upf_cp, self.gtpu.as_ref()) else {
            return;
        };
        let pdu = corus_gtpu::downlink_g_pdu(teid, gsm::DEFAULT_QFI, packet);
        if let Err(e) = gtpu.send_to(&pdu, (upf, corus_gtpu::PORT)).await {
            tracing::warn!(supi = %context.supi, error = %e, "sending to the UE through the UPF failed");
        }
    }
}

impl Smf {
    /// The DNN `name` as served in `slice` (DNNs compare
    /// case-insensitively).
    fn dnn(&self, name: &str, slice: &SNssai) -> Option<&Dnn> {
        self.dnns
            .iter()
            .find(|d| d.config.dnn.eq_ignore_ascii_case(name) && d.s_nssai == *slice)
    }

    /// The emergency DNN for a session: `name` in `slice` if that is one,
    /// else the first in `slice`, else the first.
    fn emergency_dnn(&self, name: Option<&str>, slice: Option<SNssai>) -> Option<&Dnn> {
        let emergency = || self.dnns.iter().filter(|d| d.config.emergency);
        emergency()
            .find(|d| name.is_some_and(|n| d.config.dnn.eq_ignore_ascii_case(n)) && Some(d.s_nssai) == slice)
            .or_else(|| emergency().find(|d| Some(d.s_nssai) == slice))
            .or_else(|| emergency().next())
    }

    /// Whether the DNN `name` is served in any slice.
    fn serves_dnn(&self, name: &str) -> bool {
        self.dnns.iter().any(|d| d.config.dnn.eq_ignore_ascii_case(name))
    }

    fn next_seid(&self) -> u64 {
        self.next_seid.fetch_add(1, Ordering::Relaxed)
    }

    /// The association with UPF `upf` (a session's).
    pub fn n4(&self, upf: usize) -> &N4 {
        &self.upfs[upf].n4
    }

    /// Whether the SMF is associated with all its UPFs.
    pub fn all_associated(&self) -> bool {
        self.upfs.iter().all(|u| u.n4.is_associated())
    }

    /// The number of PDU sessions on UPF `upf`.
    pub fn sessions_on(&self, upf: usize) -> usize {
        self.contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|c| c.uses_upf(upf))
            .count()
    }

    /// The IPv4 pool the UE's address in `dnn` comes from on UPF `upf`:
    /// the UPF's own for the DNN, or the DNN's, if it has one.
    pub(crate) fn pool(&self, upf: usize, dnn: &Dnn) -> Option<Arc<Pool>> {
        self.upfs
            .get(upf)
            .and_then(|u| u.pools.get(&dnn.config.dnn.to_ascii_lowercase()))
            .or(dnn.pool.as_ref())
            .cloned()
    }

    /// The number of PDU sessions.
    pub fn session_count(&self) -> usize {
        self.contexts.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// How many sessions the SMF hears of subscription changes of from the
    /// UDM.
    pub fn sessions_subscribed(&self) -> usize {
        self.contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|c| c.sdm_subscription.is_some())
            .count()
    }

    /// The tracking areas the SMF last heard its sessions' UEs are in.
    pub fn session_tacs(&self) -> Vec<Option<String>> {
        self.contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|c| c.tac.clone())
            .collect()
    }

    /// The AMFs that serve its sessions' UEs: their NF instance IDs.
    pub fn session_amfs(&self) -> Vec<String> {
        self.contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|c| c.amf_instance_id.clone())
            .collect()
    }

    /// The number of sessions whose LADN area the SMF watches at the AMF.
    pub fn ladn_watch_count(&self) -> usize {
        self.contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|c| c.ladn_subscription.is_some())
            .count()
    }

    /// The number of event subscriptions (Nsmf_EventExposure).
    pub fn event_subscription_count(&self) -> usize {
        self.events.count()
    }

    /// The number of PDU sessions whose subscription data the SMF follows
    /// (Nudm_SDM subscriptions).
    pub fn sdm_subscription_count(&self) -> usize {
        self.contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|c| c.sdm_subscription.is_some())
            .count()
    }
}

/// The slices and DNNs this SMF serves, for its NF profile (`SmfInfo`, TS
/// 29.510), by which AMFs select it.
fn smf_info(dnns: &[Dnn]) -> corus_sbi_models::NnrfNfManagementSmfInfo {
    let mut slices: Vec<(SNssai, Vec<serde_json::Value>)> = Vec::new();
    for d in dnns {
        let dnn = serde_json::json!({ "dnn": d.config.dnn });
        match slices.iter_mut().find(|(s, _)| *s == d.s_nssai) {
            Some((_, list)) => list.push(dnn),
            None => slices.push((d.s_nssai, vec![dnn])),
        }
    }
    let list: Vec<serde_json::Value> = slices
        .into_iter()
        .map(|(s, dnns)| {
            let mut snssai = serde_json::json!({ "sst": s.sst });
            if let Some(sd) = s.sd {
                snssai["sd"] = serde_json::json!(hex::encode(sd));
            }
            serde_json::json!({ "sNssai": snssai, "dnnSmfInfoList": dnns })
        })
        .collect();
    serde_json::from_value(serde_json::json!({ "sNssaiSmfInfoList": list, "accessType": ["3GPP_ACCESS"] }))
        .expect("the SMF information fits its model")
}

/// Bind the configured addresses and serve until `shutdown` completes.
pub async fn run<F>(config: Config, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind(config.sbi.bind)
        .await
        .with_context(|| format!("binding {}", config.sbi.bind))?;
    let (smf, serving) = start(listener, config).await?;
    serving.serve(smf, shutdown).await
}

/// A started SMF, ready to serve SBI.
#[derive(Debug)]
pub struct Serving {
    listener: TcpListener,
    registration: Option<Registration>,
}

/// Start N4 and the NRF registration on an already bound SBI listener.
pub async fn start(listener: TcpListener, config: Config) -> anyhow::Result<(Arc<Smf>, Serving)> {
    let local = listener.local_addr()?;
    // Pools shared by the DNN's entries in several slices.
    let mut pools: HashMap<String, Arc<Pool>> = HashMap::new();
    let mut pools6: HashMap<String, Arc<pool::Pool6>> = HashMap::new();
    let dnns = config
        .dnns
        .iter()
        .map(|d| {
            let sd = match &d.sd {
                Some(sd) => Some(
                    hex::decode(sd)
                        .ok()
                        .and_then(|v| <[u8; 3]>::try_from(v).ok())
                        .with_context(|| format!("slice differentiator {sd:?}"))?,
                ),
                None => None,
            };
            let pool = match (d.pool.is_empty(), pools.get(&d.pool)) {
                (true, _) => None,
                (false, Some(p)) => Some(p.clone()),
                (false, None) => {
                    let p = Arc::new(Pool::parse(&d.pool)?);
                    pools.insert(d.pool.clone(), p.clone());
                    Some(p)
                }
            };
            let pool6 = match d.ipv6_pool.as_deref() {
                None => None,
                Some(text) => match pools6.get(text) {
                    Some(p) => Some(p.clone()),
                    None => {
                        let p = Arc::new(pool::Pool6::parse(text)?);
                        pools6.insert(text.to_string(), p.clone());
                        Some(p)
                    }
                },
            };
            let delegation = match d.ipv6_delegation_pool.as_deref() {
                None => None,
                Some(text) => {
                    anyhow::ensure!(pool6.is_some(), "DNN {}: prefix delegation needs an ipv6-pool", d.dnn);
                    let key = format!("{text} {}", d.ipv6_delegated_length);
                    match pools6.get(&key) {
                        Some(p) => Some(p.clone()),
                        None => {
                            let p = Arc::new(pool::Pool6::of_length(text, d.ipv6_delegated_length)?);
                            pools6.insert(key, p.clone());
                            Some(p)
                        }
                    }
                }
            };
            anyhow::ensure!(
                pool.is_some() || pool6.is_some(),
                "DNN {}: an IPv4 or IPv6 pool is needed",
                d.dnn
            );
            anyhow::ensure!(
                !d.unstructured || (pool6.is_some() && d.unstructured_server.is_some()),
                "DNN {}: Unstructured sessions need an ipv6-pool and an unstructured-server",
                d.dnn
            );
            Ok(Dnn {
                config: d.clone(),
                s_nssai: SNssai::new(d.sst, sd),
                pool,
                pool6,
                delegation,
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    anyhow::ensure!(!dnns.is_empty(), "configure at least one DNN");
    let client = SbiClient::for_nf("SMF", config.nrf.as_ref())?;
    let nrf = config.nrf.as_ref().map(|n| NrfClient::new(client.clone(), &n.api_root));
    let nf_instance_id = config
        .nrf
        .as_ref()
        .and_then(|n| n.nf_instance_id)
        .unwrap_or_else(uuid::Uuid::new_v4);
    // SM contexts kept by an earlier run of this SMF instance.
    let udsf = config
        .nrf
        .as_ref()
        .and_then(|n| n.nf_instance_id)
        .filter(|_| config.udsf_api_root.is_some() || nrf.is_some())
        .map(|id| kept::Udsf {
            client: client.clone(),
            api_root: config.udsf_api_root.clone(),
            nrf: nrf.clone(),
            nf_instance_id: id,
        });
    let restored = match &udsf {
        Some(u) => u.read_all().await.unwrap_or_else(|e| {
            tracing::warn!(error = %e, "reading kept SM contexts failed; none restored");
            Vec::new()
        }),
        None => Vec::new(),
    };
    anyhow::ensure!(!config.upfs.is_empty(), "configure at least one UPF");
    let peers: Vec<n4::Peer> = config
        .upfs
        .iter()
        .enumerate()
        .map(|(i, u)| n4::Peer {
            n4: u.n4,
            n3: u.n3,
            retain: restored
                .iter()
                .any(|(_, c)| (c.upf == i && !c.pfcp_released) || c.edges().any(|e| e.upf == i)),
        })
        .collect();
    let heartbeat = std::time::Duration::from_secs(config.n4.heartbeat_interval.max(1).into());
    let upfs = N4::start_all(config.n4.bind, config.n4.address, heartbeat, &peers)
        .await?
        .into_iter()
        .zip(&config.upfs)
        .map(|(n4, c)| upf::Upf::new(n4, c.clone()))
        .collect::<anyhow::Result<Vec<_>>>()?;
    // Its GTP-U endpoint, on the N4 address (ADR 0007).
    let gtpu = match upfs.first().map(|u| u.n4.local_addr()) {
        Some(Ok(a)) => {
            let at = std::net::SocketAddr::new(a.ip(), config.n4.gtpu_port);
            match tokio::net::UdpSocket::bind(at).await {
                Ok(s) => Some(Arc::new(s)),
                Err(e) => {
                    tracing::warn!(%at, error = %e, "no GTP-U endpoint: no Router Advertisements");
                    None
                }
            }
        }
        _ => None,
    };
    let registration = config.nrf.as_ref().zip(nrf.clone()).map(|(nrf_config, nrf)| {
        let mut profile = nf_profile(nf_instance_id, "SMF", advertised(nrf_config, local), SERVICES);
        profile.smf_info = Some(smf_info(&dnns));
        Registration::start(nrf, profile)
    });
    let mut seid = [0u8; 4];
    getrandom::fill(&mut seid).expect("randomness");
    let smf = Arc::new(Smf {
        config,
        dnns,
        upfs,
        udsf,
        keeper: kept::Keeper::default(),
        events: events::Events::default(),
        client,
        nrf,
        nf_instance_id,
        contexts: Mutex::default(),
        authenticating: Mutex::default(),
        vsmf_waiting: Mutex::default(),
        up_path_acks: Mutex::default(),
        next_seid: AtomicU64::new(u64::from(u32::from_be_bytes(seid)) << 16 | 1),
        next_command: AtomicU64::new(1),
        next_charging_id: std::sync::atomic::AtomicU32::new(u32::from_be_bytes(seid) | 1),
        gtpu,
    });
    events::Events::start(&smf);
    // Disconnect-Requests from the DN-AAAs.
    if let Some(bind) = smf.config.radius_disconnect {
        let socket = tokio::net::UdpSocket::bind(bind)
            .await
            .with_context(|| format!("RADIUS Disconnect address {bind}"))?;
        tracing::info!(addr = %socket.local_addr()?, "taking RADIUS Disconnect-Requests");
        tokio::spawn(Smf::serve_disconnect(Arc::downgrade(&smf), socket));
    }
    smf.restore(restored);
    tokio::spawn(smf.clone().write_contexts());
    // G-PDUs from the UPF: Router Solicitations.
    if let Some(socket) = smf.gtpu.clone() {
        let weak = Arc::downgrade(&smf);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((n, _)) = socket.recv_from(&mut buf).await {
                let Some(smf) = weak.upgrade() else { return };
                smf.g_pdu_from_upf(&buf[..n]).await;
            }
        });
    }
    // Unsolicited Router Advertisements to active IPv6 sessions.
    {
        let weak = Arc::downgrade(&smf);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(ra::INTERVAL);
            tick.tick().await;
            loop {
                tick.tick().await;
                let Some(smf) = weak.upgrade() else { return };
                let active: Vec<session::SmContext> = smf
                    .contexts
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .values()
                    .filter(|c| c.gnb_n3.is_some() && c.ue_ipv6.is_some())
                    .cloned()
                    .collect();
                for context in &active {
                    smf.router_advertisement(context).await;
                }
            }
        });
    }
    // Reports from the UPFs: downlink data, usage, and error indications.
    for (index, upf) in smf.upfs.iter().enumerate() {
        let Some(mut reports) = upf.n4.take_reports() else {
            continue;
        };
        let weak = Arc::downgrade(&smf);
        tokio::spawn(async move {
            while let Some(report) = reports.recv().await {
                let Some(smf) = weak.upgrade() else { return };
                match report {
                    n4::Report::DownlinkData(seid, pdrs) => {
                        tokio::spawn(async move { smf.downlink_data(seid, pdrs).await });
                    }
                    n4::Report::Usage(seid, total, charged, triggers) => {
                        if let Some(total) = total {
                            smf.add_usage(seid, &total);
                        }
                        if !charged.is_empty() {
                            smf.usage_monitored(seid, &charged);
                            tokio::spawn(smf.usage_charged(seid, charged, triggers));
                        }
                    }
                    n4::Report::UpfLost => {
                        tokio::spawn(smf.upf_lost(index));
                    }
                    n4::Report::ErrorIndication(seid, teid, gnb) => {
                        tokio::spawn(async move { smf.error_indication(seid, teid, gnb).await });
                    }
                    n4::Report::QosMonitoring(seid, results) => {
                        tokio::spawn(smf.qos_measured(seid, results));
                    }
                    n4::Report::MacAddresses(seid, macs) => {
                        tokio::spawn(smf.mac_addresses(seid, macs));
                    }
                    n4::Report::TscManagement(seid, containers) => {
                        tokio::spawn(smf.tsc_report(seid, containers));
                    }
                    // Logged: what to do about the sessions on a failed
                    // path is left for later (ADR 0012).
                    n4::Report::UserPlanePaths(peers, true) => {
                        for peer in peers {
                            tracing::warn!(%peer, "the UPF reports a user plane path failure");
                        }
                    }
                    n4::Report::UserPlanePaths(peers, false) => {
                        for peer in peers {
                            tracing::info!(%peer, "the UPF reports a user plane path recovered");
                        }
                    }
                    n4::Report::PathQos(reports) => {
                        for r in reports {
                            tracing::info!(peer = %r.peer.address, trigger = r.trigger, information = ?r.information, "GTP-U path QoS report");
                        }
                    }
                }
            }
        });
    }
    Ok((smf, Serving { listener, registration }))
}

impl Serving {
    pub async fn serve<F>(self, smf: Arc<Smf>, shutdown: F) -> anyhow::Result<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        tracing::info!(addr = %self.listener.local_addr()?, "SMF serving SBI");
        let result = corus_sbi::server::serve(
            self.listener,
            pdu_session::router(smf.clone())
                .merge(home::router(smf.clone()))
                .merge(visited::router(smf.clone()))
                .merge(events::router(smf)),
            shutdown,
        )
        .await;
        if let Some(registration) = self.registration {
            registration.stop().await;
        }
        result.context("serving SBI")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smf_info_by_slice() {
        let dnn = |name: &str, slice: SNssai| Dnn {
            config: DnnConfig {
                dnn: name.into(),
                ..Default::default()
            },
            s_nssai: slice,
            pool: Some(Arc::new(Pool::parse("10.45.0.0/16").unwrap())),
            pool6: None,
            delegation: None,
        };
        let info = smf_info(&[
            dnn("internet", SNssai::new(1, None)),
            dnn("ims", SNssai::new(1, None)),
            dnn("internet", SNssai::new(2, Some([0, 0, 1]))),
        ]);
        let info = serde_json::to_value(info).unwrap();
        assert_eq!(
            info["sNssaiSmfInfoList"],
            serde_json::json!([
                { "sNssai": { "sst": 1 }, "dnnSmfInfoList": [{ "dnn": "internet" }, { "dnn": "ims" }] },
                { "sNssai": { "sst": 2, "sd": "000001" }, "dnnSmfInfoList": [{ "dnn": "internet" }] },
            ])
        );
        assert_eq!(info["accessType"], serde_json::json!(["3GPP_ACCESS"]));
    }
}
