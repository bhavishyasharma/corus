//! The Proxy-CSCF (TS 23.228 §4.6.1, TS 24.229 §5.2): the UE's first
//! contact in the IMS, at the edge of the trust domain.
//!
//! - REGISTER: on to the home network's I-CSCF with Path; `ck` and `ik`
//!   taken out of the challenge; the registration learnt from the 200
//!   ([`registry`]).
//! - Requests from a registered UE (by the flow it registered over): its
//!   identity asserted, and on along its Service-Route.
//! - Requests from the trust domain: on to the UE, without what may not
//!   leave the trust domain.
//! - Anything else is refused.
//! - Each newly registered UE's registration state watched through the
//!   reg event package ([`regevent`]); a UE the network deregisters is
//!   dropped.
//!
//! With `ipsec` configured, the UE and the P-CSCF agree on IPsec ESP
//! during registration (TS 33.203 §7, [`secagree`], [`ipsec`]): the UE is
//! then known by its protected client port, and only REGISTER is taken
//! from it unprotected. Requests to it go from this P-CSCF's protected
//! client port to its protected server port, and in a dialog's route the
//! UE sees this P-CSCF at its protected server port. Without, the S-CSCF
//! challenges every REGISTER and a UE is known by the address it
//! registered from.
//!
//! With `media` configured, it is also the IMS-AGW ([`agw`]): the media
//! of the sessions it anchors is relayed through it.

pub mod agw;
pub mod config;
pub mod headers;
pub mod ipsec;
pub mod managed;
pub mod media;
pub mod n5;
pub mod regevent;
pub mod registry;
pub mod secagree;

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use corus_cscf::proxy::{ResponseHook, overloaded};
use corus_cscf::trust::{strip_from_untrusted, strip_to_untrusted};
use corus_cscf::{ForwardOptions, Locator, Proxy, ProxyConfig, Target, TrustDomain, public_identity, reply};
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::NrfClient;
use corus_sip::auth::Auth;
use corus_sip::ims::{SECURITY_CLIENT, SECURITY_SERVER};
use corus_sip::{Contacts, Endpoint, ExtraUdp, Inbound, Method, NameAddr, Request, Response, ServerHandle, Uri};
use tokio::sync::mpsc;
use uuid::Uuid;

pub use config::Config;

use crate::config::KernelKind;
use crate::registry::{Registry, UeRegistration};
use crate::secagree::{Refusal, Security, Verified};

#[derive(Debug)]
pub struct Pcscf {
    pub config: Config,
    pub proxy: Proxy,
    pub registry: Registry,
    pub trust: TrustDomain,
    /// The reg event subscriptions, one per registered UE.
    pub subscriptions: regevent::Subscriptions,
    /// The security agreements with UEs, if IPsec is configured.
    pub security: Option<Security>,
    /// N5 to the PCF, if configured.
    pub n5: Option<Arc<n5::N5>>,
    /// The IMS-AGW, if configured.
    pub agw: Option<Arc<agw::Agw>>,
    /// The address the UEs reach this P-CSCF at.
    address: IpAddr,
    /// The Route to the I-CSCF, if configured.
    icscf: Option<NameAddr>,
    /// This P-CSCF's host, for icid-generated-at.
    host: String,
}

/// The P-CSCF's `PcscfInfo` (TS 29.510) for its NF profile: the
/// configured one, with `address` (where UEs reach it) as its Gm address
/// if it names none. None if there is nothing to say.
pub fn pcscf_info(config: &Config, address: IpAddr) -> Option<corus_sbi_models::NnrfNfManagementPcscfInfo> {
    let configured = config.pcscf_info.is_some();
    let mut info = config.pcscf_info.clone().unwrap_or_default();
    let named = info.gm_fqdn.is_some() || !info.gm_ipv4_addresses.is_empty() || !info.gm_ipv6_addresses.is_empty();
    let mut added = false;
    if !named && !address.is_unspecified() {
        let text = address.to_string();
        added = match address {
            IpAddr::V4(_) => text.parse().map(|a| info.gm_ipv4_addresses.push(a)).is_ok(),
            IpAddr::V6(_) => text.parse().map(|a| info.gm_ipv6_addresses.push(a)).is_ok(),
        };
    }
    (configured || added).then_some(info)
}

/// The address a SIP URI names, if its host is an address.
fn sip_addr(uri: &corus_sip::SipUri) -> Option<SocketAddr> {
    let ip: std::net::IpAddr = match &uri.host {
        corus_sip::Host::V4(a) => (*a).into(),
        corus_sip::Host::V6(a) => (*a).into(),
        corus_sip::Host::Name(_) => return None,
    };
    Some(SocketAddr::new(ip, uri.port.unwrap_or(corus_sip::PORT)))
}

/// Methods whose request outside a dialog creates one: Record-Route.
fn creates_dialog(method: &Method) -> bool {
    matches!(method, Method::Invite | Method::Subscribe | Method::Refer)
}

impl Pcscf {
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
        let flow = server.peer().addr;
        let protected = self.is_protected(server.peer());
        let ue = self
            .registry
            .by_flow(flow)
            // A UE with security associations is heard only through them.
            .filter(|ue| ue.security.is_none() || protected);
        if regevent::is_reg_notify(&request) && self.proxy.is_me(&request.uri) && !protected {
            self.notified(server, request);
        } else if request.method == Method::Register {
            self.register(server, request, flow, protected).await;
        } else if let Some(ue) = ue {
            self.originating(server, request, &ue).await;
        } else if protected {
            tracing::debug!(%flow, method = %request.method, "protected request from no registered UE");
            server.respond(reply(&request, 403, "Forbidden"));
        } else if self.trust.trusts(flow.ip()) {
            self.terminating(server, request).await;
        } else {
            tracing::debug!(%flow, method = %request.method, "request from an unregistered UE refused");
            server.respond(reply(&request, 403, "Forbidden"));
        }
    }

    /// Whether a message came through a security association: to the
    /// protected server port.
    fn is_protected(&self, peer: &corus_sip::Peer) -> bool {
        self.security
            .as_ref()
            .is_some_and(|s| peer.local.is_some_and(|l| l.port() == s.port_ps.port()))
    }

    /// Checks a REGISTER's security agreement (TS 24.229 §5.2.2.1, TS
    /// 33.203 §7.2): records SM1's offer, verifies SM7. A response to
    /// send instead if the REGISTER is refused.
    fn agree(&self, request: &Request, impi: Option<&str>, flow: SocketAddr, protected: bool) -> Option<Response> {
        let security = self.security.as_ref()?;
        let has_client = request.headers.contains(SECURITY_CLIENT);
        let refused = |why: Refusal| {
            tracing::info!(%flow, ?why, "security agreement refused");
            let mut r = reply(request, 494, "Security Agreement Required");
            r.headers.push(SECURITY_SERVER, "ipsec-3gpp");
            r
        };
        let Some(impi) = impi else {
            return (has_client || protected).then(|| reply(request, 403, "Forbidden"));
        };
        if protected {
            match security.verify(impi, flow, &request.headers) {
                Verified::Ok => return None,
                Verified::Mismatch => {
                    tracing::info!(%flow, impi, "SM7 does not match the agreement");
                    return Some(reply(request, 403, "Forbidden"));
                }
                // A re-registration over the agreement in use.
                Verified::NotPending => {
                    let in_use = self.registry.by_flow(flow).and_then(|ue| ue.security);
                    if !in_use.is_some_and(|a| a.impi == impi && a.verifies(&request.headers)) {
                        return Some(reply(request, 403, "Forbidden"));
                    }
                }
            }
        }
        if has_client {
            return security.offer(impi, flow.ip(), &request.headers).err().map(refused);
        }
        (!protected).then(|| {
            // IMS AKA needs the agreement (TS 24.229 §5.2.2.1).
            let mut r = reply(request, 421, "Extension Required");
            r.headers.push("Require", "sec-agree");
            r
        })
    }

    /// A REGISTER (TS 24.229 §5.2.2).
    async fn register(self: &Arc<Self>, server: ServerHandle, mut request: Request, flow: SocketAddr, protected: bool) {
        let contact = match request.contacts() {
            Ok(Some(Contacts::List(list))) if !list.is_empty() => Some(list[0].uri.clone()),
            Ok(Some(Contacts::Wildcard)) | Ok(None) => None,
            _ => {
                server.respond(reply(&request, 400, "Bad Request"));
                return;
            }
        };
        let Ok(to) = request.to() else {
            server.respond(reply(&request, 400, "Bad Request"));
            return;
        };
        let impu = public_identity(&to.uri);
        let impi = request
            .headers
            .get("Authorization")
            .and_then(|a| Auth::parse(a).ok())
            .and_then(|a| a.username().map(str::to_owned));
        if let Some(refusal) = self.agree(&request, impi.as_deref(), flow, protected) {
            server.respond(refusal);
            return;
        }

        let mut path = self.proxy.record_route();
        if let Uri::Sip(u) = &mut path.uri {
            u.user = Some("term".into());
        }
        headers::register_out(
            &mut request,
            &path,
            &self.host,
            self.config.visited_network_id.as_deref(),
            protected,
        );
        let target = match &self.icscf {
            Some(route) => {
                request.headers.remove_all("Route");
                Target::as_is().via_routes(vec![route.clone()])
            }
            None => Target::as_is(),
        };

        let pcscf = self.clone();
        let hook: ResponseHook = Arc::new(move |r: &mut Response| {
            match r.status {
                401 => {
                    let keys = headers::take_keys(r);
                    if let (Some(security), Some((ck, ik)), Some(impi)) = (&pcscf.security, keys, &impi) {
                        // The client port of the UE's agreement in use, which
                        // the new one must not take (TS 33.203 §7.4).
                        let previous = pcscf
                            .registry
                            .by_impi(impi)
                            .into_iter()
                            .find_map(|ue| ue.security)
                            .map(|a| a.port_pc);
                        match security.challenge(impi, &ck, &ik, previous, pcscf.address) {
                            Ok(Some(server)) => r.headers.push(SECURITY_SERVER, server),
                            Ok(None) => {}
                            Err(e) => {
                                tracing::warn!(impi, error = %e, "security associations not set up");
                                r.status = 500;
                                r.reason = "Server Internal Error".into();
                                r.headers.remove_all("WWW-Authenticate");
                            }
                        }
                    }
                }
                200..=299 => pcscf.registered(r, flow, impi.clone(), impu.clone(), contact.as_ref(), protected),
                // §7.3.1.1: the new SAs go after a failed authentication.
                _ if r.status >= 300 => {
                    if let (Some(security), Some(impi)) = (&pcscf.security, &impi) {
                        security.abandon(impi);
                    }
                }
                _ => {}
            }
            strip_to_untrusted(&mut r.headers);
        });
        let options = ForwardOptions {
            on_response: Some(hook),
            ..Default::default()
        };
        self.proxy.forward(server, request, vec![target], &options).await;
    }

    /// The registration a 200 to a REGISTER establishes, refreshes or
    /// ends (TS 24.229 §5.2.2.1).
    fn registered(
        self: &Arc<Self>,
        response: &Response,
        flow: SocketAddr,
        impi: Option<String>,
        impu: String,
        contact: Option<&Uri>,
        protected: bool,
    ) {
        let old = self.registry.by_flow(flow);
        // SM12: the agreement SM7 came over goes into use; a
        // re-registration without authentication keeps the one in use.
        let promoted = match (&self.security, &impi) {
            (Some(security), Some(i)) if protected => security.promote(i, flow),
            _ => None,
        };
        let agreement = promoted
            .clone()
            .or_else(|| old.as_ref().and_then(|o| o.security.clone()).filter(|_| protected));
        let registration =
            contact.and_then(|c| headers::registration_from(response, flow, impi.clone(), impu.clone(), c));
        match registration {
            Some(mut r) => {
                r.subscription = old.as_ref().and_then(|o| o.subscription.clone());
                if let Some(a) = &agreement {
                    // The UE's registrations over agreements it replaced.
                    for stale in self.registry.by_impi(&a.impi) {
                        let replaced = stale.security.as_ref().is_some_and(|s| !Arc::ptr_eq(s, a));
                        if replaced && stale.flow != flow {
                            r.subscription = r.subscription.or(stale.subscription.clone());
                            self.forget(stale.flow);
                        }
                    }
                }
                if let (Some(security), Some(previous)) = (&self.security, old.and_then(|o| o.security))
                    && agreement.as_ref().is_none_or(|a| !Arc::ptr_eq(a, &previous))
                {
                    security.release(&previous);
                }
                r.security = agreement;
                tracing::info!(%flow, %impu, protected = r.security.is_some(), "UE registered");
                if r.subscription.is_none() {
                    r.subscription = regevent::subscribe(self, &r);
                }
                self.registry.insert(r);
            }
            None => {
                // The UE's registrations of this contact, whichever
                // agreement they came over. The SAs this 200 goes back
                // over stay a while.
                let now = Instant::now();
                let linger = |ue: UeRegistration| {
                    if let (Some(security), Some(a)) = (&self.security, &ue.security) {
                        security.release_later(a, now);
                    }
                };
                let mut gone = false;
                if let Some(ue) = self.unregister(flow) {
                    linger(ue);
                    gone = true;
                }
                for stale in impi.as_deref().map(|i| self.registry.by_impi(i)).unwrap_or_default() {
                    if contact.is_some_and(|c| *c == stale.contact)
                        && let Some(ue) = self.unregister(stale.flow)
                    {
                        linger(ue);
                        gone = true;
                    }
                }
                if let (Some(security), Some(a)) = (&self.security, &promoted) {
                    security.release_later(a, now);
                }
                if gone {
                    tracing::info!(%flow, %impu, "UE deregistered");
                }
            }
        }
    }

    /// Drops a UE's registration, and its security associations.
    pub(crate) fn forget(&self, flow: SocketAddr) -> Option<UeRegistration> {
        let ue = self.unregister(flow)?;
        if let (Some(security), Some(a)) = (&self.security, &ue.security) {
            security.release(a);
        }
        Some(ue)
    }

    /// Drops a UE's registration, leaving its security associations to
    /// the caller.
    fn unregister(&self, flow: SocketAddr) -> Option<UeRegistration> {
        if let Some(n5) = &self.n5 {
            n5.forget(flow);
        }
        if let Some(agw) = &self.agw {
            agw.forget(flow);
        }
        self.registry.remove(flow)
    }

    /// The port of the protected server port, if IPsec is configured.
    fn protected_port(&self) -> Option<u16> {
        self.security.as_ref().map(|s| s.port_ps.port())
    }

    /// The port of this P-CSCF's SIP URI.
    fn sip_port(&self) -> u16 {
        self.proxy.config().uri.port.unwrap_or(corus_sip::PORT)
    }

    /// The N5 session a request of a served UE (at `flow`) belongs to, if
    /// N5 is configured; `Err` for a request on a dialog this P-CSCF
    /// released (TS 24.229 §5.2.8.1.3). A BYE ends the session.
    #[allow(clippy::type_complexity)]
    fn session(&self, request: &Request, flow: SocketAddr) -> Result<Option<(Arc<n5::N5>, n5::Key)>, ()> {
        let (Some(n5), Ok(call_id)) = (&self.n5, request.call_id()) else {
            return Ok(None);
        };
        let key = (call_id.to_string(), flow);
        if n5.released(&key) && request.method != Method::Ack {
            return Err(());
        }
        if request.method == Method::Bye {
            n5.end(&key);
            return Ok(None);
        }
        Ok(Some((n5.clone(), key)))
    }

    /// The key of a request's session with the UE at `flow`, for the
    /// IMS-AGW: none without it.
    fn media_key(&self, request: &Request, flow: SocketAddr) -> Option<n5::Key> {
        self.agw.as_ref()?;
        Some((request.call_id().ok()?.to_string(), flow))
    }

    /// An ACK, on to its next hop: the IMS-AGW rewrites its SDP if it is
    /// on an anchored session, from the UE (at `from`) or to it.
    async fn ack(&self, mut ack: Request, from: SocketAddr) {
        if let Some(agw) = &self.agw {
            let to_ue = || {
                let addr = ack.uri.as_sip().and_then(sip_addr)?;
                self.registry.by_server(addr).or_else(|| self.registry.by_contact(addr))
            };
            let (ue, from_ue) = match self.registry.by_flow(from) {
                Some(ue) => (Some(ue), true),
                None => (to_ue(), false),
            };
            if let Some(key) = ue.and_then(|ue| self.media_key(&ack, ue.flow)) {
                agw.ack(&key, &mut ack, from_ue);
            }
        }
        if let Err(e) = self.proxy.forward_ack(ack).await {
            tracing::debug!(error = %e, "ACK not forwarded");
        }
    }

    /// A request from a registered UE (TS 24.229 §5.2.6.3).
    async fn originating(self: &Arc<Self>, server: ServerHandle, mut request: Request, ue: &UeRegistration) {
        let in_dialog = headers::in_dialog(&request);
        let session = match self.session(&request, ue.flow) {
            Ok(session) => session,
            Err(()) => {
                server.respond(reply(&request, 481, "Call/Transaction Does Not Exist"));
                return;
            }
        };
        headers::originating(&mut request, ue, &self.host, in_dialog);
        // N5 is given the SDP as the UE sent it, the network the relay's.
        if let Some((n5, key)) = &session {
            n5.request(key, ue.flow.ip(), &request, true);
        }
        let media = self.media_key(&request, ue.flow);
        if let (Some(agw), Some(key)) = (&self.agw, &media) {
            agw.request(key, ue, &mut request, true);
        }
        // A UE behind SAs sees this P-CSCF at its protected server port.
        let rewrite = self.protected_port().filter(|_| ue.security.is_some());
        let pcscf = self.clone();
        let options = ForwardOptions {
            record_route: (!in_dialog && creates_dialog(&request.method)).then(|| self.proxy.record_route()),
            on_response: Some(Arc::new(move |r: &mut Response| {
                if let (Some(agw), Some(key)) = (&pcscf.agw, &media) {
                    agw.response(key, r, false);
                }
                if let Some((n5, key)) = &session {
                    n5.response(key, r, false);
                }
                strip_to_untrusted(&mut r.headers);
                if let Some(port) = rewrite {
                    headers::rewrite_own_record_route(
                        &mut r.headers,
                        |u| pcscf.proxy.is_me(u),
                        headers::Entry::Last,
                        port,
                    );
                }
            })),
            ..Default::default()
        };
        self.proxy
            .forward(server, request, vec![Target::as_is()], &options)
            .await;
    }

    /// A request from the trust domain to a UE (TS 24.229 §5.2.6.4). To
    /// a UE behind SAs it goes from this P-CSCF's protected client port
    /// (the Locator's pin), with the protected server port in its
    /// Record-Route; the network sees the SIP port again in the
    /// responses.
    async fn terminating(self: &Arc<Self>, server: ServerHandle, mut request: Request) {
        let in_dialog = headers::in_dialog(&request);
        let ue = request
            .uri
            .as_sip()
            .and_then(sip_addr)
            .and_then(|a| self.registry.by_server(a).or_else(|| self.registry.by_contact(a)));
        // A UE this P-CSCF has no binding for, as after a restart: 404
        // lets the S-CSCF start P-CSCF restoration (§5.2.6.4.1). As the
        // alternative P-CSCF of PCF based restoration, the S-CSCF gave the
        // UE's IMSI: the PCF restores it.
        if ue.is_none() && !in_dialog && !self.proxy.is_me(&request.uri) {
            tracing::info!(uri = %request.uri, method = %request.method, "no binding for the Request-URI");
            if let Some(imsi) = headers::restoration_imsi(&request.headers)
                && let Some(n5) = &self.n5
                && let Some(addr) = request.uri.as_sip().and_then(sip_addr)
            {
                let n5 = n5.clone();
                tokio::spawn(async move {
                    match n5.restore(addr.ip(), &imsi).await {
                        Ok(()) => tracing::info!(ue = %addr.ip(), "P-CSCF restoration asked of the PCF"),
                        Err(e) => {
                            tracing::warn!(ue = %addr.ip(), error = %e, "P-CSCF restoration through the PCF failed")
                        }
                    }
                });
            }
            server.respond(reply(&request, 404, "Not Found"));
            return;
        }
        let session = match ue.as_ref().map(|ue| self.session(&request, ue.flow)) {
            Some(Ok(session)) => session.map(|s| (s, ue.as_ref().map(|u| u.flow.ip()))),
            Some(Err(())) => {
                server.respond(reply(&request, 481, "Call/Transaction Does Not Exist"));
                return;
            }
            None => None,
        };
        headers::terminating(&mut request);
        // The UE is given the relay's SDP, and N5 that.
        let media = ue
            .as_ref()
            .and_then(|ue| Some((self.media_key(&request, ue.flow)?, ue)));
        if let (Some(agw), Some((key, ue))) = (&self.agw, &media) {
            agw.request(key, ue, &mut request, false);
        }
        let media = media.map(|(key, _)| key);
        if let Some(((n5, key), Some(ip))) = &session {
            n5.request(key, *ip, &request, false);
        }
        let session = session.map(|(s, _)| s);
        let protected_ue = self.protected_port().filter(|_| {
            request
                .uri
                .as_sip()
                .and_then(sip_addr)
                .and_then(|a| self.registry.by_server(a))
                .is_some()
        });
        let record_route = (!in_dialog && creates_dialog(&request.method)).then(|| {
            let mut rr = self.proxy.record_route();
            if let (Some(port), Uri::Sip(u)) = (protected_ue, &mut rr.uri) {
                u.port = Some(port);
            }
            rr
        });
        let (pcscf, sip_port) = (self.clone(), self.sip_port());
        let options = ForwardOptions {
            record_route,
            on_response: Some(Arc::new(move |r: &mut Response| {
                if let Some((n5, key)) = &session {
                    n5.response(key, r, true);
                }
                if let (Some(agw), Some(key)) = (&pcscf.agw, &media) {
                    agw.response(key, r, true);
                }
                strip_from_untrusted(&mut r.headers);
                if protected_ue.is_some() {
                    headers::rewrite_own_record_route(
                        &mut r.headers,
                        |u| pcscf.proxy.is_me(u),
                        headers::Entry::First,
                        sip_port,
                    );
                }
            })),
            ..Default::default()
        };
        self.proxy
            .forward(server, request, vec![Target::as_is()], &options)
            .await;
    }
}

/// Binds the SIP endpoint and serves until `shutdown` completes.
pub async fn run<F>(config: Config, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let (endpoint, inbound) = Endpoint::bind(endpoint_config(&config))
        .await
        .with_context(|| format!("binding SIP on {}", config.sip.bind))?;
    serve(endpoint, inbound, config, shutdown).await
}

/// The SIP endpoint's configuration: with IPsec, the protected server
/// port and then the client ports as extra UDP sockets, the client ports
/// naming the server port in Via and answering for it (TS 33.203 §7.1).
pub fn endpoint_config(config: &Config) -> corus_sip::Config {
    let mut c = corus_sip::Config::new(config.sip.bind);
    if let Some(ipsec) = &config.ipsec {
        let at = |port| SocketAddr::new(config.sip.bind.ip(), port);
        c.extra_udp.push(ExtraUdp {
            reply_from: Some(1),
            ..ExtraUdp::new(at(ipsec.port_s))
        });
        for port in &ipsec.port_c {
            c.extra_udp.push(ExtraUdp {
                sent_by: Some(0),
                ..ExtraUdp::new(at(*port))
            });
        }
    }
    c
}

/// Serves on a bound SIP endpoint until `shutdown` completes, registering
/// with the NRF (if configured) meanwhile.
pub async fn serve<F>(
    endpoint: Endpoint,
    inbound: mpsc::Receiver<Inbound>,
    config: Config,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    Pcscf::new(endpoint, config)?.serve(inbound, shutdown).await
}

impl Pcscf {
    /// A P-CSCF on a bound SIP endpoint, not yet serving.
    pub fn new(endpoint: Endpoint, config: Config) -> anyhow::Result<Arc<Pcscf>> {
        let Uri::Sip(uri) = Uri::parse(&config.name).context("the P-CSCF name must be a SIP URI")? else {
            anyhow::bail!("the P-CSCF name must be a sip: URI");
        };
        let icscf = match &config.icscf {
            Some(name) => match Uri::parse(name).context("the I-CSCF must be a SIP URI")? {
                Uri::Sip(mut u) => {
                    u.params.set("lr", None);
                    Some(NameAddr::new(Uri::Sip(u)))
                }
                _ => anyhow::bail!("the I-CSCF must be a sip: URI"),
            },
            None => None,
        };
        let host = uri.host.to_string();
        let trust = TrustDomain::parse(&config.sip.trusted).map_err(anyhow::Error::msg)?;
        let bound = endpoint
            .local_addr(corus_sip::Transport::Udp)
            .context("no UDP address")?;
        let address = config
            .ipsec
            .as_ref()
            .and_then(|i| i.address)
            .or(config.address)
            .unwrap_or(bound.ip());
        let mut aliases = config.sip.aliases.clone();
        // Listening on all addresses, it is still named by the one UEs
        // reach it at (their Route).
        if bound.ip().is_unspecified() && !address.is_unspecified() {
            aliases.push(SocketAddr::new(address, bound.port()).to_string());
        }
        let security = match &config.ipsec {
            Some(ipsec) => {
                anyhow::ensure!(
                    !address.is_unspecified(),
                    "with IPsec, ipsec.address must be given when SIP listens on all addresses"
                );
                let extra = endpoint.extra_udp();
                anyhow::ensure!(
                    extra.len() >= 2,
                    "with IPsec, the SIP endpoint needs the protected ports (endpoint_config)"
                );
                let kernel: Arc<dyn ipsec::Kernel> = match ipsec.kernel {
                    KernelKind::Xfrm => {
                        anyhow::ensure!(cfg!(target_os = "linux"), "IPsec kernel xfrm needs Linux");
                        Arc::new(ipsec::IpXfrm)
                    }
                    KernelKind::None => {
                        tracing::warn!("IPsec agreements are made but nothing protects the packets (kernel none)");
                        Arc::new(ipsec::NoKernel::default())
                    }
                };
                // Requests from UEs name the protected server port.
                aliases.push(format!("{host}:{}", extra[0].port()));
                aliases.push(format!("{address}:{}", extra[0].port()));
                Some(Security::new(
                    kernel,
                    extra[0],
                    extra[1..].to_vec(),
                    ipsec.confidentiality,
                    Duration::from_secs(ipsec.auth_timeout.into()),
                ))
            }
            None => None,
        };
        let mut proxy_config = ProxyConfig::new(uri);
        proxy_config.aliases = aliases;
        // Removed before forwarding (headers::register_out).
        proxy_config.supported = vec!["sec-agree".into()];
        let locator = Arc::new(Locator::new(config.sip.hosts.clone()));
        let proxy = Proxy::new(endpoint.clone(), locator.clone(), proxy_config);
        let n5 = match &config.n5 {
            Some(n5) => {
                let client = SbiClient::for_nf("PCSCF", config.nrf.as_ref())?;
                let nrf = config.nrf.as_ref().map(|n| NrfClient::new(client.clone(), &n.api_root));
                Some(Arc::new(n5::N5::new(n5.clone(), client, nrf)))
            }
            None => None,
        };
        let agw = match &config.media {
            Some(media) => {
                media.check().map_err(anyhow::Error::msg)?;
                Some(Arc::new(agw::Agw::new(media, address)?))
            }
            None => None,
        };
        let pcscf = Arc::new(Pcscf {
            n5,
            agw,
            config,
            proxy,
            registry: Registry::default(),
            trust,
            subscriptions: regevent::Subscriptions::default(),
            security,
            address,
            icscf,
            host,
        });
        if pcscf.security.is_some() {
            // Responses to what UEs send over their SAs go back from this
            // P-CSCF's client port to the UE's server port (TS 33.203
            // §7.1, UDP).
            // Requests to a UE behind SAs go to its protected server port
            // from this P-CSCF's client port.
            let me = Arc::downgrade(&pcscf);
            locator.pin(Arc::new(move |uri| {
                let pcscf = me.upgrade()?;
                let ue = pcscf.registry.by_server(sip_addr(uri)?)?;
                ue.security.map(|a| a.to_ue())
            }));
            let me = Arc::downgrade(&pcscf);
            endpoint.set_response_route(Arc::new(move |_request, peer| {
                let pcscf = me.upgrade()?;
                let security = pcscf.security.as_ref()?;
                pcscf
                    .registry
                    .by_flow(peer.addr)
                    .and_then(|ue| ue.security)
                    .or_else(|| security.pending_for(peer.addr))
                    .or_else(|| security.lingering_for(peer.addr))
                    .map(|a| a.to_ue())
            }));
        }
        Ok(pcscf)
    }

    /// Serves the requests of `inbound` until `shutdown` completes,
    /// registering with the NRF (if configured) meanwhile.
    pub async fn serve<F>(self: Arc<Self>, mut inbound: mpsc::Receiver<Inbound>, shutdown: F) -> anyhow::Result<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let sip = self
            .proxy
            .endpoint()
            .local_addr(corus_sip::Transport::Udp)
            .context("no UDP address")?;
        let client = SbiClient::for_nf("PCSCF", self.config.nrf.as_ref())?;
        let nf_instance_id = self
            .config
            .nrf
            .as_ref()
            .and_then(|n| n.nf_instance_id)
            .unwrap_or_else(Uuid::new_v4);
        let registration = self.config.nrf.as_ref().map(|nrf_config| {
            let nrf = NrfClient::new(client.clone(), &nrf_config.api_root);
            let mut profile = corus_cscf::nrf::profile(nf_instance_id, corus_cscf::nrf::PCSCF, nrf_config, sip, &[]);
            if let Some(info) = pcscf_info(&self.config, self.address) {
                profile.pcscf_info_list.insert("1".into(), info);
            }
            corus_cscf::nrf::register(nrf, profile)
        });

        // The PCF's notifications.
        let n5_task = match &self.n5 {
            Some(n5) => {
                let listener = tokio::net::TcpListener::bind(n5.config().bind)
                    .await
                    .with_context(|| format!("binding N5 notifications on {}", n5.config().bind))?;
                let bound = listener.local_addr()?;
                let ip = if bound.ip().is_unspecified() {
                    n5.config().address.unwrap_or(self.address)
                } else {
                    bound.ip()
                };
                // Over TLS when the NF has its SBI certificate, as its
                // server then serves (corus_sbi::server).
                n5.set_callback(format!(
                    "{}://{}",
                    corus_sbi::tls::scheme(),
                    SocketAddr::new(ip, bound.port())
                ));
                let router = n5::router(Arc::downgrade(&self));
                Some(tokio::spawn(corus_sbi::server::serve(
                    listener,
                    router,
                    std::future::pending(),
                )))
            }
            None => None,
        };
        let tu = self.clone();
        let sip_task = tokio::spawn(async move {
            while let Some(item) = inbound.recv().await {
                let p = tu.clone();
                tokio::spawn(async move {
                    match item {
                        Inbound::Request(server) => p.request(server).await,
                        Inbound::Ack(ack, peer) => p.ack(ack, peer.addr).await,
                        Inbound::Response(r, _) => {
                            if let Err(e) = p.proxy.forward_response(r).await {
                                tracing::debug!(error = %e, "response not forwarded");
                            }
                        }
                    }
                });
            }
        });
        let expiry = self.clone();
        let expiry_task = tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                let now = Instant::now();
                let gone = expiry.registry.expire(now);
                if !gone.is_empty() {
                    tracing::info!(gone = gone.len(), "UE registrations expired");
                }
                if let Some(security) = &expiry.security {
                    for a in gone.iter().filter_map(|ue| ue.security.as_ref()) {
                        security.release(a);
                    }
                    security.expire(now);
                }
            }
        });
        tracing::info!(%sip, name = self.config.name, %nf_instance_id, "P-CSCF serving");
        shutdown.await;
        sip_task.abort();
        expiry_task.abort();
        if let Some(task) = n5_task {
            task.abort();
        }
        if let Some(registration) = registration {
            registration.stop().await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn its_pcscf_info() {
        let mut config = Config::default();
        let ue_side: IpAddr = "10.45.0.1".parse().unwrap();
        let info = pcscf_info(&config, ue_side).expect("a Gm address");
        assert_eq!(
            info.gm_ipv4_addresses.iter().map(|a| a.as_str()).collect::<Vec<_>>(),
            ["10.45.0.1"]
        );
        assert!(info.dnn_list.is_empty());
        assert!(
            pcscf_info(&config, "0.0.0.0".parse().unwrap()).is_none(),
            "nothing to say"
        );

        config.pcscf_info = Some(toml::from_str(r#"dnnList = ["ims"]"#).unwrap());
        let info = pcscf_info(&config, "fd00::1".parse().unwrap()).unwrap();
        assert_eq!(info.dnn_list.iter().map(|d| d.as_str()).collect::<Vec<_>>(), ["ims"]);
        assert_eq!(
            info.gm_ipv6_addresses.iter().map(|a| a.as_str()).collect::<Vec<_>>(),
            ["fd00::1"]
        );

        config.pcscf_info = Some(toml::from_str(r#"gmFqdn = "pcscf.ims.example.org""#).unwrap());
        let info = pcscf_info(&config, ue_side).unwrap();
        assert!(info.gm_ipv4_addresses.is_empty(), "names its Gm side itself");
    }
}
