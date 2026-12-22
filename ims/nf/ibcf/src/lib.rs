//! The Interconnection Border Control Function (TS 23.228 §4.14, TS
//! 24.229 §5.10).
//!
//! The home network's border with other networks: SIP trunks and other
//! IMSs, its peers. A request from the home network's addresses leaves
//! through it (exit point, §5.10.2); one from a peer's comes in (entry
//! point, §5.10.3); one from anywhere else is refused.
//!
//! - Exit: an initial request goes to the peer that takes its number or
//!   domain ([`corus_cscf::routing`]), as the BGCF routed it here. The
//!   charging function addresses stay inside (step 9).
//! - Entry: an initial request goes to the I-CSCF (step 4), with `orig`
//!   if the IBCF's own Route had it. From an untrusted peer, a request
//!   whose Route has `orig` is refused 403; the charging headers and
//!   Feature-Caps are removed (§5.10.3.2); and an initial request may
//!   not name further Routes into the network.
//! - The trust domain (§4.4): what only the trust domain may assert is
//!   removed from what an untrusted peer sends, and what may not leave it
//!   from what goes to one, responses included.
//! - Screening (§5.10.6.2): headers each peer's configuration names are
//!   removed both ways.
//! - With `record-route`, the IBCF stays in the dialogs it passes, so the
//!   border applies to their later requests too.
//!
//! Not supported: REGISTER through the IBCF (roaming), topology hiding
//! (step I4), the media plane (IMS-ALG, TrGW, transcoding), invoking an
//! AS (Ms), private networks, priority and the traffic leg (`iotl`).

pub mod config;
pub mod managed;

use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::Context;
use corus_cscf::proxy::{ResponseHook, overloaded};
use corus_cscf::trust::{TrustDomain, strip_from_untrusted, strip_to_untrusted};
use corus_cscf::{ForwardOptions, Locator, Proxy, ProxyConfig, Target, reply};
use corus_sip::ims::P_CHARGING_FUNCTION_ADDRESSES;
use corus_sip::{Endpoint, Headers, Host, Inbound, Method, NameAddr, Request, ServerHandle, Uri};
use tokio::sync::mpsc;

pub use config::Config;
use config::Peer;

/// A peer, ready to use.
#[derive(Debug)]
struct PeerState {
    config: Peer,
    addresses: TrustDomain,
    /// The Route to its entry point.
    route: NameAddr,
    /// Its entry point's host, lowercase.
    host: String,
}

#[derive(Debug)]
pub struct Ibcf {
    pub config: Config,
    pub proxy: Proxy,
    home: TrustDomain,
    icscf: NameAddr,
    peers: Vec<PeerState>,
}

/// Where a request came from.
enum Side {
    Home,
    Peer(usize),
}

fn creates_dialog(method: &Method) -> bool {
    matches!(method, Method::Invite | Method::Subscribe | Method::Refer)
}

fn in_dialog(request: &Request) -> bool {
    request.to().ok().is_some_and(|t| t.tag().is_some())
}

fn screen(headers: &mut Headers, peer: Option<&Peer>) {
    for name in peer.map(|p| p.screen.as_slice()).unwrap_or_default() {
        headers.remove_all(name);
    }
}

impl Ibcf {
    fn side(&self, from: IpAddr) -> Option<Side> {
        if self.home.trusts(from) {
            return Some(Side::Home);
        }
        self.peers.iter().position(|p| p.addresses.trusts(from)).map(Side::Peer)
    }

    /// The peer a next hop belongs to: by its address, or its entry
    /// point's name and domains.
    fn peer_for(&self, uri: &Uri) -> Option<&PeerState> {
        let Uri::Sip(sip) = uri else {
            return None;
        };
        let host = sip.host.to_string().to_ascii_lowercase();
        let ip = match &sip.host {
            Host::V4(a) => Some(IpAddr::V4(*a)),
            Host::V6(a) => Some(IpAddr::V6(*a)),
            Host::Name(_) => None,
        };
        self.peers.iter().find(|p| {
            p.host == host
                || ip.is_some_and(|ip| p.addresses.trusts(ip))
                || p.config
                    .domains
                    .iter()
                    .any(|d| host == d.to_ascii_lowercase() || host.ends_with(&format!(".{}", d.to_ascii_lowercase())))
        })
    }

    fn options(&self, request: &Request, hook: ResponseHook) -> ForwardOptions {
        let record = self.config.record_route && creates_dialog(&request.method) && !in_dialog(request);
        ForwardOptions {
            record_route: record.then(|| self.proxy.record_route()),
            on_response: Some(hook),
            ..Default::default()
        }
    }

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
        let Some(side) = self.side(server.peer().addr.ip()) else {
            tracing::info!(from = %server.peer().addr, method = %request.method, "from neither the home network nor a peer");
            server.respond(reply(&request, 403, "Forbidden"));
            return;
        };
        let mine = match self.proxy.preprocess_route(&mut request) {
            Ok(mine) => mine,
            Err(_) => {
                server.respond(reply(&request, 400, "Bad Request"));
                return;
            }
        };
        if request.method == Method::Register {
            // No roaming through the IBCF yet (§5.10.2.1, §5.10.3.1).
            server.respond(reply(&request, 403, "Forbidden"));
            return;
        }
        if request.method == Method::Options && !request.headers.contains("Route") && self.proxy.is_me(&request.uri) {
            server.respond(reply(&request, 200, "OK"));
            return;
        }
        match side {
            Side::Peer(i) => self.entry(server, request, mine, i).await,
            Side::Home => self.exit(server, request).await,
        }
    }

    /// A request from a peer (§5.10.3).
    async fn entry(&self, server: ServerHandle, mut request: Request, mine: Option<NameAddr>, peer: usize) {
        let peer = &self.peers[peer].config;
        let initial = !in_dialog(&request);
        let orig = mine
            .as_ref()
            .is_some_and(|r| r.uri.as_sip().is_some_and(|u| u.params.has("orig")));
        if !peer.trusted {
            if initial && orig {
                tracing::info!(
                    peer = peer.name,
                    "originating services asked for from an untrusted peer"
                );
                server.respond(reply(&request, 403, "Forbidden"));
                return;
            }
            strip_from_untrusted(&mut request.headers);
            request.headers.remove_all("Feature-Caps");
        }
        screen(&mut request.headers, Some(peer));
        let target = if !initial || request.headers.contains("Route") {
            if initial && !peer.trusted {
                tracing::info!(
                    peer = peer.name,
                    "an untrusted peer's request names Routes into the network"
                );
                server.respond(reply(&request, 403, "Forbidden"));
                return;
            }
            Target::as_is()
        } else {
            let mut icscf = self.icscf.clone();
            if orig && let Uri::Sip(u) = &mut icscf.uri {
                u.params.set("orig", None);
            }
            Target::as_is().via_routes(vec![icscf])
        };
        if initial {
            tracing::info!(peer = peer.name, to = %request.uri, method = %request.method, "IBCF entry");
        }
        let trusted = peer.trusted;
        let screened = peer.clone();
        let hook: ResponseHook = Arc::new(move |r| {
            if !trusted {
                strip_to_untrusted(&mut r.headers);
            }
            screen(&mut r.headers, Some(&screened));
        });
        let options = self.options(&request, hook);
        self.proxy.forward(server, request, vec![target], &options).await;
    }

    /// A request from the home network (§5.10.2).
    async fn exit(&self, server: ServerHandle, mut request: Request) {
        let initial = !in_dialog(&request);
        request.headers.remove_all(P_CHARGING_FUNCTION_ADDRESSES);
        let (peer, target) = if initial && !request.headers.contains("Route") {
            let Some(peer) =
                corus_cscf::routing::choose(&self.peers, &request.uri, |p| &p.config.numbers, |p| &p.config.domains)
            else {
                tracing::info!(to = %request.uri, method = %request.method, "no peer takes it");
                server.respond(reply(&request, 404, "Not Found"));
                return;
            };
            (Some(peer), Target::as_is().via_routes(vec![peer.route.clone()]))
        } else {
            let next = match request.name_addrs("Route") {
                Ok(routes) => routes.into_iter().next().map(|r| r.uri),
                Err(_) => {
                    server.respond(reply(&request, 400, "Bad Request"));
                    return;
                }
            }
            .unwrap_or_else(|| request.uri.clone());
            (self.peer_for(&next), Target::as_is())
        };
        let peer = peer.map(|p| &p.config);
        // A next hop that is no known peer is treated as untrusted.
        let trusted = peer.is_some_and(|p| p.trusted);
        if !trusted {
            strip_to_untrusted(&mut request.headers);
        }
        screen(&mut request.headers, peer);
        if initial {
            tracing::info!(peer = peer.map(|p| p.name.as_str()), to = %request.uri, method = %request.method, "IBCF exit");
        }
        let screened = peer.cloned();
        let hook: ResponseHook = Arc::new(move |r| {
            if !trusted {
                strip_from_untrusted(&mut r.headers);
            }
            screen(&mut r.headers, screened.as_ref());
        });
        let options = self.options(&request, hook);
        self.proxy.forward(server, request, vec![target], &options).await;
    }
}

/// A SIP URI as a loose Route.
fn loose_route(uri: &str) -> anyhow::Result<NameAddr> {
    match Uri::parse(uri).with_context(|| format!("{uri}: not a URI"))? {
        Uri::Sip(mut u) => {
            u.params.set("lr", None);
            Ok(NameAddr::new(Uri::Sip(u)))
        }
        _ => anyhow::bail!("{uri}: not a SIP URI"),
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
    config.check().map_err(anyhow::Error::msg)?;
    let Uri::Sip(uri) = Uri::parse(&config.name).context("the IBCF name must be a SIP URI")? else {
        anyhow::bail!("the IBCF name must be a sip: URI");
    };
    let home = TrustDomain::parse(&config.home).map_err(anyhow::Error::msg)?;
    let icscf = loose_route(&config.icscf)?;
    let peers = config
        .peers
        .iter()
        .map(|p| {
            let route = loose_route(&p.uri)?;
            let host = route
                .uri
                .as_sip()
                .map(|u| u.host.to_string().to_ascii_lowercase())
                .unwrap_or_default();
            Ok(PeerState {
                addresses: TrustDomain::parse(&p.addresses).map_err(anyhow::Error::msg)?,
                config: p.clone(),
                route,
                host,
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let sip = endpoint
        .local_addr(corus_sip::Transport::Udp)
        .context("no UDP address")?;
    let mut proxy_config = ProxyConfig::new(uri);
    proxy_config.aliases = config.sip.aliases.clone();
    let locator = Arc::new(Locator::new(config.sip.hosts.clone()));
    let proxy = Proxy::new(endpoint, locator, proxy_config);
    let ibcf = Arc::new(Ibcf {
        config,
        proxy,
        home,
        icscf,
        peers,
    });

    let tu = ibcf.clone();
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
    tracing::info!(%sip, name = ibcf.config.name, peers = ibcf.peers.len(), "IBCF serving");
    shutdown.await;
    sip_task.abort();
    Ok(())
}
