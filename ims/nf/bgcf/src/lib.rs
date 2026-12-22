//! The Breakout Gateway Control Function (TS 23.228 §4.6.4, TS 24.229
//! §5.6).
//!
//! Requests the home network does not serve come here: a call to a
//! number that is not one of its users (the I-CSCF, the S-CSCF). The
//! BGCF chooses the next hop by its routes ([`route`]): an IBCF towards
//! another network, another network's BGCF or I-CSCF, or an MGCF. It is
//! a proxy that keeps no state about users or dialogs.
//!
//! - The Request-URI is left as it came; the next hop is a Route.
//! - A local number goes only where a route for local numbers says.
//! - `P-Served-User` goes on only to another BGCF.
//! - No Record-Route, so requests within a dialog do not come back; no
//!   Path or Service-Route, so no REGISTER (§5.6.1).
//! - A 3xx goes back upstream: the BGCF does not recurse.
//!
//! Not supported: number portability (`npdi`, `rn`), carrier selection
//! (`cic`), loopback routeing for roaming, the traffic leg (`iotl`) and
//! overlap signalling.

pub mod config;
pub mod managed;
pub mod route;

use std::future::Future;
use std::sync::Arc;

use anyhow::Context;
use corus_cscf::proxy::overloaded;
use corus_cscf::{ForwardOptions, Locator, Proxy, ProxyConfig, Target, reply};
use corus_sip::ims::P_SERVED_USER;
use corus_sip::{Endpoint, Inbound, Method, NameAddr, ServerHandle, Uri};
use tokio::sync::mpsc;

pub use config::Config;
use config::NextHop;

#[derive(Debug)]
pub struct Bgcf {
    pub config: Config,
    pub proxy: Proxy,
}

impl Bgcf {
    async fn request(self: Arc<Self>, server: ServerHandle) {
        let Some(_admission) = self.proxy.admit() else {
            server.respond(overloaded(server.request()));
            return;
        };
        if server.request().method == Method::Cancel {
            self.proxy.cancel(server);
            return;
        }
        let mut request = server.request().clone();
        if let Err(r) = self.proxy.validate(&request) {
            server.respond(r);
            return;
        }
        if self.proxy.preprocess_route(&mut request).is_err() {
            server.respond(reply(&request, 400, "Bad Request"));
            return;
        }
        // Routed through: on to the next Route.
        if request.headers.contains("Route") {
            self.proxy
                .forward(server, request, vec![Target::as_is()], &ForwardOptions::default())
                .await;
            return;
        }
        match request.method {
            Method::Register => {
                server.respond(reply(&request, 403, "Forbidden"));
                return;
            }
            Method::Options if self.proxy.is_me(&request.uri) => {
                server.respond(reply(&request, 200, "OK"));
                return;
            }
            _ => {}
        }
        let Some(route) = route::choose(&self.config.routes, &request.uri) else {
            tracing::info!(to = %request.uri, method = %request.method, "no route");
            server.respond(reply(&request, 404, "Not Found"));
            return;
        };
        let Some(next_hop) = loose_route(&route.next_hop) else {
            tracing::warn!(next_hop = route.next_hop, "a route's next hop is not a SIP URI");
            server.respond(reply(&request, 500, "Server Internal Error"));
            return;
        };
        if route.kind != NextHop::Bgcf {
            request.headers.remove_all(P_SERVED_USER);
        }
        tracing::info!(to = %request.uri, method = %request.method, next_hop = route.next_hop, kind = ?route.kind, "BGCF routed");
        self.proxy
            .forward(
                server,
                request,
                vec![Target::as_is().via_routes(vec![next_hop])],
                &ForwardOptions::default(),
            )
            .await;
    }
}

/// A next hop as a loose Route.
fn loose_route(uri: &str) -> Option<NameAddr> {
    match Uri::parse(uri).ok()? {
        Uri::Sip(mut u) => {
            u.params.set("lr", None);
            Some(NameAddr::new(Uri::Sip(u)))
        }
        _ => None,
    }
}

/// Binds the SIP endpoint and serves until `shutdown` completes.
pub async fn run<F>(config: Config, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let (endpoint, inbound) = Endpoint::bind(corus_sip::Config::new(config.sip.bind))
        .await
        .with_context(|| format!("binding SIP on {}", config.sip.bind))?;
    serve(endpoint, inbound, config, shutdown).await
}

/// Serves on a bound SIP endpoint until `shutdown` completes.
pub async fn serve<F>(
    endpoint: Endpoint,
    mut inbound: mpsc::Receiver<Inbound>,
    config: Config,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let Uri::Sip(uri) = Uri::parse(&config.name).context("the BGCF name must be a SIP URI")? else {
        anyhow::bail!("the BGCF name must be a sip: URI");
    };
    for route in &config.routes {
        loose_route(&route.next_hop).with_context(|| format!("next hop {}: not a SIP URI", route.next_hop))?;
    }
    let sip = endpoint
        .local_addr(corus_sip::Transport::Udp)
        .context("no UDP address")?;
    let mut proxy_config = ProxyConfig::new(uri);
    proxy_config.aliases = config.sip.aliases.clone();
    let locator = Arc::new(Locator::new(config.sip.hosts.clone()));
    let proxy = Proxy::new(endpoint, locator, proxy_config);
    let bgcf = Arc::new(Bgcf { config, proxy });

    let tu = bgcf.clone();
    let sip_task = tokio::spawn(async move {
        while let Some(item) = inbound.recv().await {
            let b = tu.clone();
            tokio::spawn(async move {
                match item {
                    Inbound::Request(server) => b.request(server).await,
                    Inbound::Ack(ack, _) => {
                        if let Err(e) = b.proxy.forward_ack(ack).await {
                            tracing::debug!(error = %e, "ACK not forwarded");
                        }
                    }
                    Inbound::Response(r, _) => {
                        if let Err(e) = b.proxy.forward_response(r).await {
                            tracing::debug!(error = %e, "response not forwarded");
                        }
                    }
                }
            });
        }
    });
    tracing::info!(%sip, name = bgcf.config.name, routes = bgcf.config.routes.len(), "BGCF serving");
    shutdown.await;
    sip_task.abort();
    Ok(())
}
