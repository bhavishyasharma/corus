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
pub mod events;
pub mod gsm;
pub mod kept;
pub mod ladn;
pub mod managed;
pub mod n2;
pub mod n4;
pub mod pdu_session;
pub mod policy;
pub mod pool;
pub mod qos;
pub mod radius;
pub mod secondary;
pub mod security;
pub mod session;
pub mod subscription;
pub mod udm;
pub mod ue_qos;
pub mod upf;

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

/// A data network in a slice, with its address pool (shared by the DNN's
/// entries in other slices with the same pool).
#[derive(Debug)]
pub struct Dnn {
    pub config: DnnConfig,
    pub s_nssai: SNssai,
    pub pool: Arc<Pool>,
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
    next_seid: AtomicU64,
    /// Identifies each network command sent to a UE.
    next_command: AtomicU64,
    /// The next Charging ID (TS 32.255): unique among the SMF's sessions.
    next_charging_id: std::sync::atomic::AtomicU32,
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
            .filter(|c| c.upf == upf)
            .count()
    }

    /// The pool the UE's address in `dnn` comes from on UPF `upf`: the UPF's
    /// own for the DNN, or the DNN's.
    pub(crate) fn pool(&self, upf: usize, dnn: &Dnn) -> Arc<Pool> {
        self.upfs
            .get(upf)
            .and_then(|u| u.pools.get(&dnn.config.dnn.to_ascii_lowercase()))
            .unwrap_or(&dnn.pool)
            .clone()
    }

    /// The number of PDU sessions.
    pub fn session_count(&self) -> usize {
        self.contexts.lock().unwrap_or_else(|e| e.into_inner()).len()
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
    let mut pools: HashMap<String, Arc<Pool>> = HashMap::new();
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
            Ok(Dnn {
                config: d.clone(),
                s_nssai: SNssai::new(d.sst, sd),
                pool: match pools.get(&d.pool) {
                    Some(p) => p.clone(),
                    None => {
                        let p = Arc::new(Pool::parse(&d.pool)?);
                        pools.insert(d.pool.clone(), p.clone());
                        p
                    }
                },
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    anyhow::ensure!(!dnns.is_empty(), "configure at least one DNN");
    let client = SbiClient::for_nf(config.nrf.as_ref())?;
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
            retain: restored.iter().any(|(_, c)| c.upf == i && !c.pfcp_released),
        })
        .collect();
    let heartbeat = std::time::Duration::from_secs(config.n4.heartbeat_interval.max(1).into());
    let upfs = N4::start_all(config.n4.bind, config.n4.address, heartbeat, &peers)
        .await?
        .into_iter()
        .zip(&config.upfs)
        .map(|(n4, c)| upf::Upf::new(n4, c.clone()))
        .collect::<anyhow::Result<Vec<_>>>()?;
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
        next_seid: AtomicU64::new(u64::from(u32::from_be_bytes(seid)) << 16 | 1),
        next_command: AtomicU64::new(1),
        next_charging_id: std::sync::atomic::AtomicU32::new(u32::from_be_bytes(seid) | 1),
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
                    n4::Report::DownlinkData(seid) => {
                        tokio::spawn(async move { smf.downlink_data(seid).await });
                    }
                    n4::Report::Usage(seid, usage, triggers) => {
                        smf.add_usage(seid, &usage);
                        tokio::spawn(smf.usage_charged(seid, usage, triggers));
                    }
                    n4::Report::UpfLost => {
                        tokio::spawn(smf.upf_lost(index));
                    }
                    n4::Report::ErrorIndication(seid, teid, gnb) => {
                        tokio::spawn(async move { smf.error_indication(seid, (gnb, teid)).await });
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
            pdu_session::router(smf.clone()).merge(events::router(smf)),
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
            pool: Arc::new(Pool::parse("10.45.0.0/16").unwrap()),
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
