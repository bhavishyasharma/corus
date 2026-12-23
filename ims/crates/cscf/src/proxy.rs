//! A stateful proxy (RFC 3261 §16).
//!
//! The TU of each CSCF decides where a request goes; the proxy does the
//! rest:
//! - [`Proxy::validate`] makes the checks of §16.3;
//! - [`Proxy::preprocess_route`] the route processing of §16.4;
//! - [`Proxy::forward`] sends the request to each target in a client
//!   transaction of its own (§16.6), relays provisional responses and
//!   every 2xx, cancels the other branches once one succeeds or declines
//!   globally, and picks the best final response (§16.7);
//! - [`Proxy::cancel`] answers a CANCEL and cancels the branches of its
//!   INVITE (§16.10);
//! - [`Proxy::forward_ack`] and [`Proxy::forward_response`] forward ACKs
//!   for 2xx and responses that match no transaction statelessly (§16.11).

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use corus_sip::transport::response_addr;
use corus_sip::{
    ClientEvent, ClientHandle, Endpoint, Host, Message, Method, NameAddr, Peer, Request, Response, ServerHandle,
    SipUri, Transport, Uri, Via,
};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Instant, sleep_until};

use crate::charging::{Charging, NoCharging};
use crate::locate::Locator;
use crate::reply;

/// Timer C (§16.6 step 11): more than three minutes.
pub const TIMER_C: Duration = Duration::from_secs(181);

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// This proxy's SIP URI: in the Record-Route it adds, and recognised
    /// in Route and the Request-URI.
    pub uri: SipUri,
    /// Other `host[:port]`s that name this proxy.
    pub aliases: Vec<String>,
    /// The option tags this proxy supports in Proxy-Require (§16.3 step
    /// 5).
    pub supported: Vec<String>,
    /// Timer C for INVITE branches.
    pub timer_c: Duration,
    /// How many requests may be in progress at once before new ones are
    /// answered 503 (RFC 3261 §21.5.4): the simplest overload control.
    pub max_in_progress: usize,
}

impl ProxyConfig {
    pub fn new(uri: SipUri) -> ProxyConfig {
        ProxyConfig {
            uri,
            aliases: Vec::new(),
            supported: Vec::new(),
            timer_c: TIMER_C,
            max_in_progress: 10_000,
        }
    }
}

/// Where one branch goes.
#[derive(Debug, Clone, Default)]
pub struct Target {
    /// The new Request-URI; None keeps the request's.
    pub uri: Option<Uri>,
    /// Routes to visit first, put on top of the request's Route headers:
    /// a Service-Route, a Path, the next CSCF.
    pub routes: Vec<NameAddr>,
}

impl Target {
    /// The request as it is: its Request-URI and Route headers.
    pub fn as_is() -> Target {
        Target::default()
    }

    /// A new Request-URI (§16.5).
    pub fn uri(uri: Uri) -> Target {
        Target {
            uri: Some(uri),
            routes: Vec::new(),
        }
    }

    /// Visit these routes first.
    pub fn via_routes(mut self, routes: Vec<NameAddr>) -> Target {
        self.routes = routes;
        self
    }
}

/// A change made to each response before it is relayed upstream.
pub type ResponseHook = Arc<dyn Fn(&mut Response) + Send + Sync>;

/// Sees the non-2xx final response of each branch, by the index of its
/// target, before the best one is chosen, and may change it.
pub type BranchHook = Arc<dyn Fn(&mut BranchFinal<'_>) + Send + Sync>;

/// The non-2xx final response of one branch.
#[derive(Debug)]
pub struct BranchFinal<'a> {
    /// The index of the branch's target.
    pub index: usize,
    pub response: &'a mut Response,
    /// Whether the next hop sent any response, 100 included; if not, the
    /// proxy made this one (a timeout, a transport error, or no answer
    /// within [`ForwardOptions::answer_timeout`]).
    pub answered: bool,
}

#[derive(Clone, Default)]
pub struct ForwardOptions {
    /// A Record-Route to add (§16.6 step 4), such as
    /// [`Proxy::record_route`].
    pub record_route: Option<NameAddr>,
    /// Applied to every response relayed upstream (§16.7 step 9 lets a
    /// proxy change them): provisional, 2xx and the best final one. The
    /// final response `forward` returns is the changed one.
    pub on_response: Option<ResponseHook>,
    /// Applied to the non-2xx final response of each branch, before the
    /// best one is chosen.
    pub on_branch_final: Option<BranchHook>,
    /// A branch whose next hop sends no response at all, not even 100,
    /// within this time is given up, as if a 408 had come (TS 24.229
    /// §5.4.3.3: shorter than timers B and F). Only for INVITE: a proxy
    /// answers it 100 at once, but a non-INVITE only when its UAS does.
    pub answer_timeout: Option<Duration>,
    /// An INVITE branch with no final response within this time is
    /// cancelled, and its final response is a 408: how long an AS lets a
    /// call ring before forwarding it on no reply (TS 24.604).
    pub ring_timeout: Option<Duration>,
}

impl std::fmt::Debug for ForwardOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForwardOptions")
            .field("record_route", &self.record_route)
            .field("on_response", &self.on_response.is_some())
            .field("on_branch_final", &self.on_branch_final.is_some())
            .field("answer_timeout", &self.answer_timeout)
            .field("ring_timeout", &self.ring_timeout)
            .finish()
    }
}

/// A request [`Proxy::forward_or_return`] gives back: the best final
/// response, not sent, and the server transaction to answer with.
#[derive(Debug)]
pub struct Returned {
    pub response: Response,
    pub server: ServerHandle,
    /// Whether any next hop answered at all.
    pub answered: bool,
}

/// One request in progress; dropping it lets another in.
#[derive(Debug)]
pub struct Admission {
    count: Arc<AtomicUsize>,
}

impl Drop for Admission {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Debug)]
pub struct Proxy {
    endpoint: Endpoint,
    locator: Arc<Locator>,
    config: ProxyConfig,
    /// The `host:port`s that name this proxy, lower case.
    own: Vec<(String, u16)>,
    in_progress: Arc<AtomicUsize>,
    /// The INVITEs being forwarded, by the branch and sent-by of their
    /// topmost Via, to be cancelled.
    invites: Mutex<HashMap<String, Arc<watch::Sender<bool>>>>,
    charging: Arc<dyn Charging>,
}

impl Proxy {
    pub fn new(endpoint: Endpoint, locator: Arc<Locator>, config: ProxyConfig) -> Proxy {
        let mut own = vec![host_port(&config.uri)];
        for alias in &config.aliases {
            match Uri::parse(&format!("sip:{alias}")) {
                Ok(Uri::Sip(u)) => own.push(host_port(&u)),
                _ => tracing::warn!(%alias, "not a host[:port]; ignored"),
            }
        }
        for t in [Transport::Udp, Transport::Tcp, Transport::Tls] {
            if let Some(addr) = endpoint.local_addr(t)
                && !addr.ip().is_unspecified()
            {
                let host = match addr.ip() {
                    std::net::IpAddr::V4(a) => Host::V4(a),
                    std::net::IpAddr::V6(a) => Host::V6(a),
                };
                own.push((host.to_string(), addr.port()));
            }
        }
        Proxy {
            endpoint,
            locator,
            config,
            own,
            in_progress: Arc::default(),
            invites: Mutex::default(),
            charging: Arc::new(NoCharging),
        }
    }

    pub fn with_charging(mut self, charging: Arc<dyn Charging>) -> Proxy {
        self.charging = charging;
        self
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub fn locator(&self) -> &Arc<Locator> {
        &self.locator
    }

    pub fn config(&self) -> &ProxyConfig {
        &self.config
    }

    /// This proxy's Record-Route: its URI with `lr`.
    pub fn record_route(&self) -> NameAddr {
        let mut uri = self.config.uri.clone();
        uri.params.set("lr", None);
        NameAddr::new(Uri::Sip(uri))
    }

    /// Whether a URI names this proxy (§16.4).
    pub fn is_me(&self, uri: &Uri) -> bool {
        match uri {
            Uri::Sip(u) => self.own.contains(&host_port(u)),
            _ => false,
        }
    }

    /// Admits a new request, unless too many are in progress; then the
    /// caller answers it with [`overloaded`].
    pub fn admit(&self) -> Option<Admission> {
        let n = self.in_progress.fetch_add(1, Ordering::Relaxed);
        let admission = Admission {
            count: self.in_progress.clone(),
        };
        (n < self.config.max_in_progress).then_some(admission)
    }

    /// The checks of §16.3 a request must pass to be proxied: Max-Forwards
    /// (483) and Proxy-Require (420). The syntax, and Max-Forwards being
    /// well formed, the endpoint has checked already.
    pub fn validate(&self, request: &Request) -> Result<(), Response> {
        if request.max_forwards().ok().flatten() == Some(0) {
            return Err(reply(request, 483, "Too Many Hops"));
        }
        let unsupported: Vec<&str> = request
            .headers
            .list("Proxy-Require")
            .filter(|tag| !tag.is_empty() && !self.config.supported.iter().any(|s| s.eq_ignore_ascii_case(tag)))
            .collect();
        if !unsupported.is_empty() {
            let mut response = reply(request, 420, "Bad Extension");
            response.headers.push("Unsupported", unsupported.join(", "));
            return Err(response);
        }
        Ok(())
    }

    /// Route processing (§16.4): a Request-URI this proxy put in a
    /// Record-Route (a strict router sent it) is replaced by the last
    /// Route; a topmost Route naming this proxy is removed and returned,
    /// so that the TU can read its parameters. Its Record-Routes carry
    /// `lr` and no user: a Request-URI of its host with a user and
    /// without `lr` names a resource the TU serves (an AS's conference),
    /// not a route.
    pub fn preprocess_route(&self, request: &mut Request) -> corus_sip::Result<Option<NameAddr>> {
        let mut routes = request.name_addrs("Route")?;
        if self.is_me(&request.uri)
            && request
                .uri
                .as_sip()
                .is_some_and(|u| u.params.has("lr") || u.user.is_none())
            && let Some(last) = routes.pop()
        {
            request.uri = last.uri;
            set_routes(&mut request.headers, &routes);
        }
        if routes.first().is_some_and(|r| self.is_me(&r.uri)) {
            let mine = routes.remove(0);
            set_routes(&mut request.headers, &routes);
            return Ok(Some(mine));
        }
        Ok(None)
    }

    /// Forwards `request` to each target in parallel and relays the
    /// responses through `server`, until it has sent the final response,
    /// which it returns. 2xx responses that arrive later (to other
    /// branches of an INVITE, or retransmitted) are relayed afterwards.
    pub async fn forward(
        &self,
        server: ServerHandle,
        request: Request,
        targets: Vec<Target>,
        options: &ForwardOptions,
    ) -> Response {
        match self
            .forward_or_return(server, request, targets, options, |_, _| false)
            .await
        {
            Ok(response) => response,
            Err(returned) => returned.response,
        }
    }

    /// Like [`forward`](Self::forward), except that a best final response
    /// that `retry` accepts is not sent: it comes back with the server
    /// transaction, to try other targets with (as an I-CSCF tries another
    /// S-CSCF, TS 24.229 §5.3.1.3, or an S-CSCF passes over an AS). `retry`
    /// is told whether any next hop answered at all. For an INVITE whose
    /// provisional responses have gone upstream, the next targets'
    /// follow them, as from a proxy forking in sequence (RFC 3261 §16.6).
    pub async fn forward_or_return(
        &self,
        server: ServerHandle,
        request: Request,
        targets: Vec<Target>,
        options: &ForwardOptions,
        retry: fn(&Response, bool) -> bool,
    ) -> Result<Response, Box<Returned>> {
        if targets.is_empty() {
            let response = reply(&request, 480, "Temporarily Unavailable");
            server.respond(response.clone());
            return Ok(response);
        }
        let invite = request.method == Method::Invite;
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let cancel_tx = Arc::new(cancel_tx);
        let key = invite.then(|| invite_key(server.request())).flatten();
        if let Some(key) = &key {
            self.invites
                .lock()
                .expect("invites")
                .insert(key.clone(), cancel_tx.clone());
        }

        let (events_tx, events_rx) = mpsc::unbounded_channel();
        let branches = targets.len();
        for (index, target) in targets.into_iter().enumerate() {
            let branch_request = prepare(&request, target, options);
            self.charging.request(&branch_request);
            let branch = Branch {
                index,
                endpoint: self.endpoint.clone(),
                locator: self.locator.clone(),
                timer_c: invite.then_some(self.config.timer_c),
                answer_timeout: options.answer_timeout.filter(|_| invite),
                ring_timeout: options.ring_timeout.filter(|_| invite),
                cancel: cancel_rx.clone(),
                events: events_tx.clone(),
            };
            tokio::spawn(branch.run(branch_request));
        }
        drop(events_tx);

        let (final_tx, final_rx) = oneshot::channel();
        let fallback = reply(&request, 500, "Server Internal Error");
        let collect = Collector {
            server: Some(server),
            retry,
            answered: false,
            hook: options.on_response.clone(),
            branch_hook: options.on_branch_final.clone(),
            request,
            invite,
            branches,
            cancel: cancel_tx,
            final_tx: Some(final_tx),
            charging: self.charging.clone(),
        };
        tokio::spawn(collect.run(events_rx));
        let outcome = final_rx.await.unwrap_or(Ok(fallback));
        if let Some(key) = key {
            self.invites.lock().expect("invites").remove(&key);
        }
        outcome
    }

    /// Answers a CANCEL (§16.10): 200 and the branches of its INVITE
    /// cancelled, or 481 if no INVITE of it is being forwarded.
    pub fn cancel(&self, server: ServerHandle) {
        let request = server.request();
        let sender = invite_key(request).and_then(|k| self.invites.lock().expect("invites").get(&k).cloned());
        match sender {
            Some(sender) => {
                server.respond(reply(request, 200, "OK"));
                sender.send_replace(true);
            }
            None => server.respond(reply(request, 481, "Call/Transaction Does Not Exist")),
        }
    }

    /// Forwards an ACK for a 2xx statelessly (§16.11): route processing,
    /// Max-Forwards, a Via of this proxy, and on to the next hop.
    pub async fn forward_ack(&self, mut ack: Request) -> io::Result<()> {
        if ack.max_forwards().ok().flatten() == Some(0) {
            return Ok(());
        }
        self.preprocess_route(&mut ack).map_err(io::Error::other)?;
        decrement_max_forwards(&mut ack);
        let destination = next_hop(&mut ack).ok_or_else(|| io::Error::other("no SIP next hop"))?;
        let peer = self
            .locator
            .locate(&destination)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| io::Error::other("next hop not found"))?;
        ack.headers.push_front("Via", self.endpoint.via_to(&peer));
        self.endpoint.send(&Message::Request(ack), &peer).await
    }

    /// Forwards a response that matched no client transaction (a 2xx
    /// retransmitted after it ended) statelessly: its topmost Via must be
    /// this proxy's; it goes where the next Via says (§18.2.2).
    pub async fn forward_response(&self, mut response: Response) -> io::Result<()> {
        let top = response.pop_via().map_err(io::Error::other)?;
        let Some(top) = top else {
            return Ok(());
        };
        let port = top.port.unwrap_or(corus_sip::PORT);
        if !self.own.contains(&(top.host.to_string().to_ascii_lowercase(), port)) {
            tracing::debug!(via = %top, "stray response not for this proxy; dropped");
            return Ok(());
        }
        let Some(next) = response.vias().map_err(io::Error::other)?.into_iter().next() else {
            return Ok(());
        };
        let peer = via_peer(&next).ok_or_else(|| io::Error::other("Via without an address"))?;
        self.endpoint.send(&Message::Response(response), &peer).await
    }
}

/// The 503 an overloaded element answers (RFC 3261 §21.5.4), with
/// Retry-After.
pub fn overloaded(request: &Request) -> Response {
    let mut response = reply(request, 503, "Service Unavailable");
    response.headers.push("Retry-After", "5");
    response
}

/// `host` in lower case and the port, the default one if absent.
fn host_port(uri: &SipUri) -> (String, u16) {
    let tls = uri.secure
        || uri
            .params
            .value("transport")
            .is_some_and(|t| t.eq_ignore_ascii_case("tls"));
    let default = if tls { corus_sip::TLS_PORT } else { corus_sip::PORT };
    (uri.host.to_string().to_ascii_lowercase(), uri.port.unwrap_or(default))
}

/// Replaces the Route headers by these routes, one per header line.
fn set_routes(headers: &mut corus_sip::Headers, routes: &[NameAddr]) {
    headers.remove_all("Route");
    for r in routes {
        headers.push("Route", r.to_string());
    }
}

/// Max-Forwards minus one, or 70 if absent (§16.6 step 3).
fn decrement_max_forwards(request: &mut Request) {
    let next = match request.max_forwards().ok().flatten() {
        Some(n) => n.saturating_sub(1),
        None => 70,
    };
    request.headers.set("Max-Forwards", next.to_string());
}

/// The copy of the request for one target (§16.6 steps 1 to 6).
fn prepare(request: &Request, target: Target, options: &ForwardOptions) -> Request {
    let mut r = request.clone();
    if let Some(uri) = target.uri {
        r.uri = uri;
    }
    decrement_max_forwards(&mut r);
    if let Some(rr) = &options.record_route {
        r.headers.push_front("Record-Route", rr.to_string());
    }
    if !target.routes.is_empty() {
        let mut routes = target.routes;
        routes.extend(r.name_addrs("Route").unwrap_or_default());
        set_routes(&mut r.headers, &routes);
    }
    r
}

/// Where a request goes next (§16.6 steps 6, 7): the topmost Route if it
/// is a loose router, else the Request-URI. A strict router in the top
/// Route becomes the Request-URI, the Request-URI the last Route.
fn next_hop(request: &mut Request) -> Option<SipUri> {
    let mut routes = request.name_addrs("Route").ok()?;
    if let Some(first) = routes.first() {
        let Uri::Sip(top) = &first.uri else {
            return None;
        };
        if top.params.has("lr") {
            return Some(top.clone());
        }
        let top = routes.remove(0);
        let old = std::mem::replace(&mut request.uri, top.uri);
        routes.push(NameAddr::new(old));
        set_routes(&mut request.headers, &routes);
    }
    match &request.uri {
        Uri::Sip(u) => Some(u.clone()),
        _ => None,
    }
}

/// The key of an INVITE, or of the CANCEL that cancels it: the branch and
/// sent-by of the topmost Via.
fn invite_key(request: &Request) -> Option<String> {
    let via = request.vias().ok()?.into_iter().next()?;
    let port = via.port.unwrap_or(corus_sip::PORT);
    Some(format!("{} {}:{port}", via.branch()?, via.host))
}

/// The peer a response goes to, from a Via (§18.2.2).
fn via_peer(via: &Via) -> Option<Peer> {
    let addr = response_addr(via)?;
    match Transport::parse(&via.transport)? {
        Transport::Tls => Some(Peer::tls(addr, &via.host.to_string())),
        t => Some(Peer::new(t, addr)),
    }
}

/// What a branch tells the collector: a response, with this proxy's Via
/// removed.
#[derive(Debug)]
struct BranchEvent {
    index: usize,
    response: Response,
    /// Whether the next hop answered at all.
    answered: bool,
}

/// One target in a client transaction (§16.6 steps 8 to 11).
struct Branch {
    index: usize,
    endpoint: Endpoint,
    locator: Arc<Locator>,
    timer_c: Option<Duration>,
    answer_timeout: Option<Duration>,
    ring_timeout: Option<Duration>,
    cancel: watch::Receiver<bool>,
    events: mpsc::UnboundedSender<BranchEvent>,
}

impl Branch {
    fn emit(&self, response: Response) {
        self.emit_heard(response, true);
    }

    fn emit_heard(&self, response: Response, answered: bool) {
        let _ = self.events.send(BranchEvent {
            index: self.index,
            response,
            answered,
        });
    }

    async fn run(mut self, mut request: Request) {
        let Some(destination) = next_hop(&mut request) else {
            self.emit(reply(&request, 416, "Unsupported URI Scheme"));
            return;
        };
        let peers = match self.locator.locate(&destination).await {
            Ok(p) if !p.is_empty() => p,
            Ok(_) => {
                self.emit_heard(reply(&request, 404, "Not Found"), false);
                return;
            }
            Err(e) => {
                tracing::debug!(%destination, error = %e, "next hop not found");
                self.emit_heard(reply(&request, 503, "Service Unavailable"), false);
                return;
            }
        };
        // RFC 3263 §4.3: on a transport failure before any response, try
        // the next peer.
        for (i, peer) in peers.iter().enumerate() {
            let handle = self.endpoint.send_request(request.clone(), peer.clone());
            match self.follow(handle).await {
                Followed::TransportError if i + 1 < peers.len() => continue,
                Followed::TransportError => {
                    self.emit_heard(reply(&request, 503, "Service Unavailable"), false);
                    return;
                }
                Followed::Done => return,
            }
        }
    }

    /// Relays the responses of one client transaction.
    async fn follow(&mut self, mut handle: ClientHandle) -> Followed {
        let mut provisional = false;
        let mut finished = false;
        let mut cancel_wanted = *self.cancel.borrow();
        let mut cancelled = false;
        let mut timer_c = self.timer_c.map(|d| Instant::now() + d);
        let mut heard = false;
        let answer_deadline = self.answer_timeout.map(|d| Instant::now() + d);
        let ring_deadline = self.ring_timeout.map(|d| Instant::now() + d);
        // Cancelled because it rang too long: its 487 is a 408.
        let mut rang_out = false;
        loop {
            if cancel_wanted && provisional && !finished && !cancelled {
                cancelled = true;
                let mut cancel = self.endpoint.cancel(&handle);
                tokio::spawn(async move { while cancel.next().await.is_some() {} });
            }
            let deadline = timer_c.filter(|_| !finished);
            tokio::select! {
                event = handle.next() => match event {
                    None => return Followed::Done,
                    Some(ClientEvent::Response(mut response)) => {
                        heard = true;
                        let status = response.status;
                        if (101..200).contains(&status) {
                            provisional = true;
                            timer_c = self.timer_c.map(|d| Instant::now() + d);
                        }
                        if status >= 200 {
                            if finished && !(200..300).contains(&status) {
                                continue;
                            }
                            finished = true;
                        }
                        if response.pop_via().is_err() {
                            continue;
                        }
                        if rang_out && status == 487 {
                            response.status = 408;
                            response.reason = "Request Timeout".to_owned();
                        }
                        if status > 100 {
                            self.emit(response);
                        }
                    }
                    Some(ClientEvent::Timeout) => {
                        if !finished {
                            self.emit_heard(reply(handle.request(), 408, "Request Timeout").without_top_via(), heard);
                        }
                        return Followed::Done;
                    }
                    Some(ClientEvent::TransportError) => {
                        if !provisional && !finished {
                            return Followed::TransportError;
                        }
                        if !finished {
                            self.emit_heard(reply(handle.request(), 503, "Service Unavailable").without_top_via(), heard);
                        }
                        return Followed::Done;
                    }
                },
                () = sleep_opt(ring_deadline.filter(|_| !finished && !rang_out)) => {
                    rang_out = true;
                    if provisional {
                        cancel_wanted = true;
                    } else {
                        self.emit_heard(reply(handle.request(), 408, "Request Timeout").without_top_via(), heard);
                        return Followed::Done;
                    }
                }
                () = sleep_opt(answer_deadline.filter(|_| !heard)) => {
                    // Nothing heard: the next hop is taken to be down.
                    self.emit_heard(reply(handle.request(), 408, "Request Timeout").without_top_via(), false);
                    return Followed::Done;
                }
                // The collector gone (an error) means nobody wants the
                // result either.
                changed = self.cancel.changed(), if !cancel_wanted => {
                    cancel_wanted = changed.is_err() || *self.cancel.borrow();
                }
                () = sleep_opt(deadline) => {
                    // Timer C (§16.8): cancel if there was a provisional
                    // response, else act as if 408 had come.
                    timer_c = None;
                    if provisional {
                        cancel_wanted = true;
                    } else {
                        self.emit(reply(handle.request(), 408, "Request Timeout").without_top_via());
                        return Followed::Done;
                    }
                }
            }
        }
    }
}

enum Followed {
    Done,
    TransportError,
}

async fn sleep_opt(deadline: Option<Instant>) {
    match deadline {
        Some(d) => sleep_until(d).await,
        None => std::future::pending().await,
    }
}

trait WithoutTopVia {
    fn without_top_via(self) -> Self;
}

impl WithoutTopVia for Response {
    /// A response made from the request as sent: its topmost Via is this
    /// proxy's.
    fn without_top_via(mut self) -> Response {
        let _ = self.pop_via();
        self
    }
}

/// Gathers the branches' responses into what goes upstream (§16.7).
struct Collector {
    /// None once handed back.
    server: Option<ServerHandle>,
    /// Which best final responses go back rather than upstream.
    retry: fn(&Response, bool) -> bool,
    /// Whether any next hop answered.
    answered: bool,
    hook: Option<ResponseHook>,
    branch_hook: Option<BranchHook>,
    request: Request,
    invite: bool,
    /// How many branches there are; each reports one final response.
    branches: usize,
    cancel: Arc<watch::Sender<bool>>,
    final_tx: Option<oneshot::Sender<Result<Response, Box<Returned>>>>,
    charging: Arc<dyn Charging>,
}

impl Collector {
    async fn run(mut self, mut events: mpsc::UnboundedReceiver<BranchEvent>) {
        let mut finals: HashMap<usize, Response> = HashMap::new();
        let mut sent = false;
        // The channel stays open while any client transaction lives, to
        // relay 2xx retransmissions; the best response goes as soon as
        // every branch has a final one.
        while let Some(BranchEvent {
            index,
            mut response,
            answered,
        }) = events.recv().await
        {
            self.answered |= answered;
            let status = response.status;
            if status < 200 {
                if !sent {
                    let response = self.changed(response);
                    self.respond(response);
                }
                continue;
            }
            if (200..300).contains(&status) {
                let response = self.changed(response);
                // Every 2xx to an INVITE goes upstream (§16.7 step 5).
                if !sent || self.invite {
                    self.respond(response.clone());
                }
                finals.entry(index).or_insert(response.clone());
                if !sent {
                    sent = true;
                    if self.invite {
                        self.cancel.send_replace(true);
                    }
                    self.finish(response);
                }
                continue;
            }
            if finals.contains_key(&index) {
                continue;
            }
            if let Some(hook) = &self.branch_hook {
                hook(&mut BranchFinal {
                    index,
                    response: &mut response,
                    answered,
                });
            }
            let status = response.status;
            if status >= 600 && self.invite {
                self.cancel.send_replace(true);
            }
            finals.insert(index, response);
            if !sent && finals.len() == self.branches {
                sent = true;
                self.send_best(&finals);
            }
        }
        if !sent {
            self.send_best(&finals);
        }
    }

    fn send_best(&mut self, finals: &HashMap<usize, Response>) {
        let best = best_response(finals.values().cloned().collect())
            .unwrap_or_else(|| reply(&self.request, 408, "Request Timeout"));
        if (self.retry)(&best, self.answered)
            && let Some(server) = self.server.take()
            && let Some(tx) = self.final_tx.take()
        {
            let _ = tx.send(Err(Box::new(Returned {
                response: best,
                server,
                answered: self.answered,
            })));
            return;
        }
        let best = self.changed(best);
        self.respond(best.clone());
        self.finish(best);
    }

    fn changed(&self, mut response: Response) -> Response {
        if let Some(hook) = &self.hook {
            hook(&mut response);
        }
        response
    }

    fn respond(&self, response: Response) {
        if let Some(server) = &self.server {
            server.respond(response);
        }
    }

    fn finish(&mut self, response: Response) {
        self.charging.response(&self.request, &response);
        if let Some(tx) = self.final_tx.take() {
            let _ = tx.send(Ok(response));
        }
    }
}

/// The best final response (§16.7 step 6): a 6xx if any; otherwise one of
/// the lowest class, preferring in 4xx the ones a UAC can act on. A 503
/// becomes 500, so that the UAC does not take it for this proxy being
/// overloaded. The challenges of every 401 and 407 are gathered into the
/// one chosen (§16.7 step 7).
pub fn best_response(finals: Vec<Response>) -> Option<Response> {
    const ACTIONABLE: [u16; 5] = [401, 407, 415, 420, 484];
    let rank = |r: &Response| {
        let class = r.status / 100;
        let class_rank = if class == 6 { 0 } else { class };
        let preferred = if class == 4 && ACTIONABLE.contains(&r.status) {
            0
        } else {
            1
        };
        (class_rank, preferred, r.status)
    };
    let mut best = finals.iter().min_by_key(|r| rank(r))?.clone();
    if best.status == 401 || best.status == 407 {
        for header in ["WWW-Authenticate", "Proxy-Authenticate"] {
            let all: Vec<String> = finals
                .iter()
                .filter(|r| r.status == 401 || r.status == 407)
                .flat_map(|r| r.headers.get_all(header).map(str::to_owned).collect::<Vec<_>>())
                .collect();
            best.headers.remove_all(header);
            for v in all {
                best.headers.push(header, v);
            }
        }
    }
    if best.status == 503 {
        best.status = 500;
        best.reason = "Server Internal Error".to_owned();
        best.headers.remove_all("Retry-After");
    }
    Some(best)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(text: &str) -> Request {
        match Message::parse_datagram(text.replace('\n', "\r\n").as_bytes()).unwrap() {
            Message::Request(r) => r,
            _ => unreachable!(),
        }
    }

    fn invite() -> Request {
        request(
            "INVITE sip:bob@ims.example SIP/2.0\n\
             Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKa\n\
             Max-Forwards: 70\n\
             Route: <sip:pcscf.ims.example;lr>, <sip:scscf.ims.example;lr;orig>\n\
             From: <sip:alice@ims.example>;tag=1\n\
             To: <sip:bob@ims.example>\n\
             Call-ID: c1\n\
             CSeq: 1 INVITE\n\
             Content-Length: 0\n\n",
        )
    }

    fn response(status: u16) -> Response {
        let mut r = invite().response(status, "x");
        if status == 401 {
            r.headers
                .push("WWW-Authenticate", format!("Digest realm=\"r{status}\""));
        }
        r
    }

    #[test]
    fn best_response_rules() {
        let pick = |s: &[u16]| best_response(s.iter().map(|&s| response(s)).collect()).unwrap().status;
        assert_eq!(pick(&[486, 603, 302]), 603);
        assert_eq!(pick(&[486, 302]), 302);
        assert_eq!(pick(&[486, 404, 401]), 401);
        assert_eq!(pick(&[503]), 500);
        assert_eq!(pick(&[503, 480]), 480);
        let mut two = vec![response(401), response(401)];
        two[1].headers.set("WWW-Authenticate", "Digest realm=\"other\"");
        assert_eq!(
            best_response(two).unwrap().headers.get_all("WWW-Authenticate").count(),
            2
        );
    }

    #[test]
    fn prepare_and_next_hop() {
        let mut r = invite();
        let target = Target::uri(Uri::parse("sip:bob@192.0.2.9").unwrap())
            .via_routes(vec![NameAddr::parse("<sip:icscf.ims.example;lr>").unwrap()]);
        let options = ForwardOptions {
            record_route: Some(NameAddr::parse("<sip:scscf.ims.example;lr>").unwrap()),
            ..Default::default()
        };
        let mut p = prepare(&r, target, &options);
        assert_eq!(p.headers.get("Max-Forwards"), Some("69"));
        assert_eq!(p.headers.get("Record-Route"), Some("<sip:scscf.ims.example;lr>"));
        assert_eq!(p.name_addrs("Route").unwrap().len(), 3);
        assert_eq!(next_hop(&mut p).unwrap().host.to_string(), "icscf.ims.example");

        // A strict router: it becomes the Request-URI.
        r.headers.set("Route", "<sip:strict.example>");
        let mut p = prepare(&r, Target::as_is(), &ForwardOptions::default());
        assert_eq!(next_hop(&mut p).unwrap().host.to_string(), "strict.example");
        assert_eq!(p.uri.to_string(), "sip:strict.example");
        assert_eq!(p.headers.get("Route"), Some("<sip:bob@ims.example>"));

        r.headers.remove_all("Route");
        r.headers.remove_all("Max-Forwards");
        let mut p = prepare(&r, Target::as_is(), &ForwardOptions::default());
        assert_eq!(p.headers.get("Max-Forwards"), Some("70"));
        assert_eq!(next_hop(&mut p).unwrap().user.as_deref(), Some("bob"));
    }
}
