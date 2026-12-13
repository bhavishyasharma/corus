//! User Plane Function (TS 23.501 §6.2.3).
//!
//! The control plane ([`n4`], [`session`]) turns the SMF's PFCP sessions
//! into forwarding rules in a [`datapath::Datapath`]. On Linux the datapath
//! is a pair of XDP programs ([`ebpf`], built from nf/upf/ebpf): on N3 they
//! remove GTP-U from uplink packets and hand them to the kernel to route to
//! N6; on N6 they put GTP-U on downlink packets to UEs and send them to the
//! gNB. For a UE in CM-IDLE they hand downlink packets to userspace, which
//! holds them ([`session`]) and sends them to the gNB once the UE is back.
//! GTP-U signalling on N3 (echo, error indication) is answered in
//! userspace ([`n3`]).
//! The programs count each UE's traffic for usage reporting (volume URRs)
//! and limit it to the session's MBR (the Session-AMBR). IPv4 PDU sessions
//! with one QoS flow.

pub mod config;
pub mod datapath;
#[cfg(target_os = "linux")]
pub mod ebpf;
pub mod lldp;
pub mod load;
pub mod managed;
pub mod n3;
pub mod n4;
pub mod networks;
pub mod nwtt;
pub mod paths;
pub mod pmf;
#[cfg(target_os = "linux")]
pub mod routing;
pub mod session;
pub mod supervision;

use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::Context;
use corus_pfcp::ies::NodeId;
use tokio::net::UdpSocket;

pub use config::Config;
use config::DatapathConfig;
use datapath::Datapath;
use session::Sessions;

/// The datapath the configuration asks for.
pub fn datapath(config: &Config) -> anyhow::Result<Arc<dyn Datapath>> {
    match &config.datapath {
        DatapathConfig::None => {
            tracing::warn!("no datapath: sessions are kept, packets are not forwarded");
            Ok(Arc::new(datapath::Memory::default()))
        }
        #[cfg(target_os = "linux")]
        DatapathConfig::Ebpf { object, skb_mode } => Ok(Arc::new(ebpf::Ebpf::load(
            object,
            &config.n3.interface,
            config.n3.address,
            config.n3.address6,
            config.n4.address.or(match config.n4.bind.ip() {
                IpAddr::V4(a) if !a.is_unspecified() => Some(a),
                _ => None,
            }),
            (
                &std::iter::once(config.n6.interface.clone())
                    .chain(config.n6_networks.iter().map(|n| n.interface.clone()))
                    .collect::<Vec<_>>(),
                &config
                    .forwarding_policies
                    .iter()
                    .map(|p| (p.interface.clone(), p.next_hop))
                    .collect::<Vec<_>>(),
                &config
                    .ethernet_networks
                    .iter()
                    .map(|e| e.interface.clone())
                    .collect::<Vec<_>>(),
            ),
            *skb_mode,
        )?)),
        #[cfg(not(target_os = "linux"))]
        DatapathConfig::Ebpf { .. } => anyhow::bail!("the eBPF datapath needs Linux"),
    }
}

/// Serve N4 on `socket` with `datapath` until `shutdown` completes.
pub async fn serve<F>(
    config: &Config,
    socket: UdpSocket,
    datapath: Arc<dyn Datapath>,
    shutdown: F,
) -> anyhow::Result<Arc<Sessions>>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_with(
        config,
        socket,
        datapath,
        Arc::new(networks::Recorded::default()),
        shutdown,
    )
    .await
}

/// [`serve`], routing UEs' uplinks to data networks other than the default
/// with `routing`.
pub async fn serve_with<F>(
    config: &Config,
    socket: UdpSocket,
    datapath: Arc<dyn Datapath>,
    routing: Arc<dyn networks::UeRouting>,
    shutdown: F,
) -> anyhow::Result<Arc<Sessions>>
where
    F: Future<Output = ()> + Send + 'static,
{
    // The Node ID and F-SEID address: where SMFs reach N4.
    let node_id = match (config.n4.address, socket.local_addr()?.ip()) {
        (Some(a), _) => NodeId::Ipv4(a),
        (None, IpAddr::V4(a)) if !a.is_unspecified() => NodeId::Ipv4(a),
        _ => anyhow::bail!("N4 is bound to the unspecified address: n4.address must say where SMFs reach it"),
    };
    let networks = config.n6_networks.iter().map(|n| n.network_instances.clone()).collect();
    let sessions = Arc::new(
        Sessions::new(node_id.clone(), config.n3.address, datapath)
            .with_n3_ipv6(config.n3.address6)
            .with_networks(networks, routing)
            .with_pools(config.ue_pools.clone())
            .with_forwarding_policies(
                config
                    .forwarding_policies
                    .iter()
                    .map(|p| p.identifiers.clone())
                    .collect(),
            )
            .with_ethernet_networks(
                config
                    .ethernet_networks
                    .iter()
                    .map(|e| e.network_instances.clone())
                    .collect(),
            )
            .with_pmf(config.pmf.clone())
            .with_tsn_bridges(
                config
                    .ethernet_networks
                    .iter()
                    .map(|e| (e.tsn.clone(), e.interface.clone()))
                    .collect(),
            ),
    );
    tracing::info!(addr = %socket.local_addr()?, n3 = %config.n3.address, "UPF serving N4");
    let events = sessions.datapath().take_events();
    let server = tokio::spawn(n4::serve(
        socket,
        node_id,
        n4::Timers::from(&config.n4),
        sessions.clone(),
        events,
    ));
    tokio::spawn(async move {
        shutdown.await;
        server.abort();
    });
    Ok(sessions)
}

/// Run the UPF until `shutdown` completes.
pub async fn run<F>(config: Config, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let datapath = datapath(&config)?;
    #[cfg(target_os = "linux")]
    let n6_route = match (&config.datapath, config.n6.gateway) {
        (DatapathConfig::Ebpf { .. }, Some(gateway)) => {
            Some(routing::N6Route::install(&config.n3.interface, &config.n6.interface, gateway).await?)
        }
        _ => None,
    };
    // Other data networks: their routing, with the eBPF datapath.
    #[cfg(target_os = "linux")]
    let networks = match &config.datapath {
        DatapathConfig::Ebpf { .. } if !config.n6_networks.is_empty() => {
            Some(routing::Networks::install(&config.n3.interface, &config.n6_networks).await?)
        }
        _ => None,
    };
    #[cfg(target_os = "linux")]
    let routing: Arc<dyn networks::UeRouting> = match &networks {
        Some(n) => Arc::new(n.clone()),
        None => Arc::new(networks::Recorded::default()),
    };
    #[cfg(not(target_os = "linux"))]
    let routing: Arc<dyn networks::UeRouting> = Arc::new(networks::Recorded::default());
    let socket = UdpSocket::bind(config.n4.bind)
        .await
        .with_context(|| format!("binding {}", config.n4.bind))?;
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let sessions = serve_with(&config, socket, datapath.clone(), routing, async {
        let _ = stop_rx.await;
    })
    .await?;
    // The NW-TTs' LLDP agents (ADR 0015), on a datapath that forwards.
    #[cfg(target_os = "linux")]
    if matches!(config.datapath, DatapathConfig::Ebpf { .. }) {
        let bridges = config
            .ethernet_networks
            .iter()
            .enumerate()
            .filter(|(_, e)| e.tsn.is_some())
            .map(|(i, e)| (i as u32 + 1, e.interface.clone()))
            .collect();
        lldp::spawn(sessions.clone(), bridges);
    }
    #[cfg(not(target_os = "linux"))]
    drop(sessions);
    shutdown.await;
    let _ = stop_tx.send(());
    #[cfg(target_os = "linux")]
    if let Some(route) = n6_route {
        route.remove().await;
    }
    #[cfg(target_os = "linux")]
    if let Some(networks) = networks {
        networks.remove().await;
    }
    let [ul, dl, dropped] = datapath.counters();
    tracing::info!(uplink = ul, downlink = dl, dropped, "UPF stopped");
    Ok(())
}
