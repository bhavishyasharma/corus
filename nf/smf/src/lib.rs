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
pub mod gsm;
pub mod managed;
pub mod n2;
pub mod n4;
pub mod pdu_session;
pub mod policy;
pub mod pool;
pub mod qos;
pub mod ra;
pub mod session;
pub mod subscription;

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
pub const SERVICES: &[Service] = &[Service {
    name: "nsmf-pdusession",
    api_version_in_uri: "v1",
    api_full_version: "1.4.2",
}];

/// A data network with its address pools: IPv4, IPv6, or both.
#[derive(Debug)]
pub struct Dnn {
    pub config: DnnConfig,
    pub s_nssai: SNssai,
    pub pool: Option<Pool>,
    pub pool6: Option<pool::Pool6>,
}

/// The SMF's shared state.
#[derive(Debug)]
pub struct Smf {
    pub config: Config,
    pub dnns: Vec<Dnn>,
    pub n4: Arc<N4>,
    client: SbiClient,
    nrf: Option<NrfClient>,
    /// This SMF's NF instance ID.
    pub nf_instance_id: uuid::Uuid,
    contexts: Mutex<HashMap<String, SmContext>>,
    next_seid: AtomicU64,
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

    /// A G-PDU from the UPF: a UE's Router Solicitation (UP to CP data
    /// forwarding, ADR 0007) is answered with a Router Advertisement.
    async fn g_pdu_from_upf(&self, message: &[u8]) {
        let Some(pdu) = corus_gtpu::parse_g_pdu(message) else {
            return;
        };
        let p = pdu.payload;
        let solicitation = p.first().is_some_and(|v| v >> 4 == 6) && p.get(6) == Some(&58) && p.get(40) == Some(&133);
        if !solicitation {
            return;
        }
        let context = self
            .contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .find(|c| c.local_seid as u32 == pdu.teid && c.ue_ipv6.is_some())
            .cloned();
        if let Some(context) = context {
            tracing::debug!(supi = %context.supi, "router solicitation; advertising");
            self.router_advertisement(&context).await;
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
}

impl Smf {
    /// The requested DNN if served (DNNs compare case-insensitively), else
    /// the first configured one when none was requested.
    fn dnn(&self, requested: Option<&str>) -> Option<&Dnn> {
        match requested {
            Some(name) => self.dnns.iter().find(|d| d.config.dnn.eq_ignore_ascii_case(name)),
            None => self.dnns.first(),
        }
    }

    fn next_seid(&self) -> u64 {
        self.next_seid.fetch_add(1, Ordering::Relaxed)
    }

    /// The number of PDU sessions.
    pub fn session_count(&self) -> usize {
        self.contexts.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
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
            let pool = (!d.pool.is_empty()).then(|| Pool::parse(&d.pool)).transpose()?;
            let pool6 = d.ipv6_pool.as_deref().map(pool::Pool6::parse).transpose()?;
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
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    anyhow::ensure!(!dnns.is_empty(), "configure at least one DNN");
    let n4 = N4::start_as(config.n4.bind, config.n4.address, config.upf.n4).await?;
    // Its GTP-U endpoint, on the N4 address.
    let gtpu = match n4.local_addr() {
        Ok(a) => {
            let at = std::net::SocketAddr::new(a.ip(), config.n4.gtpu_port);
            match tokio::net::UdpSocket::bind(at).await {
                Ok(s) => Some(Arc::new(s)),
                Err(e) => {
                    tracing::warn!(%at, error = %e, "no GTP-U endpoint: no Router Advertisements");
                    None
                }
            }
        }
        Err(_) => None,
    };
    let client = SbiClient::for_nf(config.nrf.as_ref())?;
    let nrf = config.nrf.as_ref().map(|n| NrfClient::new(client.clone(), &n.api_root));
    let nf_instance_id = config
        .nrf
        .as_ref()
        .and_then(|n| n.nf_instance_id)
        .unwrap_or_else(uuid::Uuid::new_v4);
    let registration = config.nrf.as_ref().zip(nrf.clone()).map(|(nrf_config, nrf)| {
        Registration::start(
            nrf,
            nf_profile(nf_instance_id, "SMF", advertised(nrf_config, local), SERVICES),
        )
    });
    let mut seid = [0u8; 4];
    getrandom::fill(&mut seid).expect("randomness");
    let smf = Arc::new(Smf {
        config,
        dnns,
        n4,
        client,
        nrf,
        nf_instance_id,
        contexts: Mutex::default(),
        next_seid: AtomicU64::new(u64::from(u32::from_be_bytes(seid)) << 16 | 1),
        gtpu,
    });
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
    // Reports from the UPF: downlink data, usage, and error indications.
    if let Some(mut reports) = smf.n4.take_reports() {
        let weak = Arc::downgrade(&smf);
        tokio::spawn(async move {
            while let Some(report) = reports.recv().await {
                let Some(smf) = weak.upgrade() else { return };
                match report {
                    n4::Report::DownlinkData(seid) => {
                        tokio::spawn(async move { smf.downlink_data(seid).await });
                    }
                    n4::Report::Usage(seid, usage, exhausted) => {
                        smf.add_usage(seid, &usage);
                        tokio::spawn(smf.usage_charged(seid, usage, exhausted));
                    }
                    n4::Report::ErrorIndication(seid, teid, gnb) => {
                        tokio::spawn(async move { smf.error_indication(seid, teid, gnb).await });
                    }
                    n4::Report::QosMonitoring(seid, results) => {
                        // Nothing consumes them yet (Nsmf_EventExposure, ADR 0008).
                        for (srr, qfi, m) in results {
                            tracing::info!(seid, srr, qfi, measurement = ?m, "QoS monitoring report");
                        }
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
        let result = corus_sbi::server::serve(self.listener, pdu_session::router(smf), shutdown).await;
        if let Some(registration) = self.registration {
            registration.stop().await;
        }
        result.context("serving SBI")
    }
}
