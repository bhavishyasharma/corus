//! The endpoint: transactions run over the transports.
//!
//! Each transaction runs in its own task. The endpoint matches what
//! arrives to a transaction (RFC 3261 §17.1.3, §17.2.3) and passes the rest
//! to the TU as [`Inbound`]: new requests with the server transaction
//! that answers them, ACKs for 2xx responses, and responses that match no
//! transaction (2xx retransmissions after the INVITE client transaction
//! has ended).

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::sync::mpsc;
use tokio::time::sleep_until;

use crate::message::{Message, Method, Request, Response};
use crate::transaction::{ClientOutput, ClientTransaction, ServerOutput, ServerTransaction, State, Timers};
use crate::transport::{Incoming, Peer, TlsSettings, Transport, Transports, response_addr};
use crate::typed::{BRANCH_COOKIE, Via};

/// How many unread inbound items the TU channel holds.
const INBOUND_QUEUE: usize = 1024;

#[derive(Debug, Clone)]
pub struct Config {
    /// The address to listen on, for UDP and TCP.
    pub bind: SocketAddr,
    /// TLS, on its own address.
    pub tls: Option<TlsSettings>,
    /// The host put in Via sent-by (a name, or an address; IPv6 in
    /// brackets), with the port of the transport; the bound address when
    /// None.
    pub host: Option<String>,
    pub timers: Timers,
}

impl Config {
    pub fn new(bind: SocketAddr) -> Config {
        Config {
            bind,
            tls: None,
            host: None,
            timers: Timers::default(),
        }
    }
}

/// What the endpoint passes to the TU.
#[derive(Debug)]
pub enum Inbound {
    /// A new request, and the server transaction that sends its responses.
    Request(ServerHandle),
    /// An ACK that matches no server transaction: the ACK for a 2xx, which
    /// is a transaction of its own (§17.1.1.3).
    Ack(Request, Peer),
    /// A response that matches no client transaction.
    Response(Response, Peer),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ClientKey {
    branch: String,
    method: Method,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ServerKey {
    /// The branch and sent-by (§17.2.3), or for a branch without the magic
    /// cookie the RFC 2543 identifiers: Request-URI, To tag, From tag,
    /// Call-ID, CSeq number and topmost Via.
    id: String,
    method: Method,
}

#[derive(Debug, Clone)]
pub struct Endpoint {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    transports: Transports,
    timers: Timers,
    host: Option<String>,
    clients: Mutex<HashMap<ClientKey, mpsc::UnboundedSender<Response>>>,
    servers: Mutex<HashMap<ServerKey, mpsc::UnboundedSender<Request>>>,
    inbound: mpsc::Sender<Inbound>,
}

impl Endpoint {
    /// Binds the transports and starts the endpoint. Returns it and the
    /// channel of what it passes to the TU.
    pub async fn bind(config: Config) -> io::Result<(Endpoint, mpsc::Receiver<Inbound>)> {
        let (transports, incoming) = Transports::bind(config.bind, config.tls).await?;
        let (tx, rx) = mpsc::channel(INBOUND_QUEUE);
        let endpoint = Endpoint {
            inner: Arc::new(Inner {
                transports,
                timers: config.timers,
                host: config.host,
                clients: Mutex::default(),
                servers: Mutex::default(),
                inbound: tx,
            }),
        };
        tokio::spawn(endpoint.clone().dispatch(incoming));
        Ok((endpoint, rx))
    }

    /// The address a transport listens on; None for TLS when not bound.
    pub fn local_addr(&self, transport: Transport) -> Option<SocketAddr> {
        self.inner.transports.local_addr(transport)
    }

    /// The Via sent-by for a transport.
    fn sent_by(&self, transport: Transport) -> String {
        let local = self
            .local_addr(transport)
            .unwrap_or(self.inner.transports.local_addr(Transport::Udp).expect("UDP"));
        match &self.inner.host {
            Some(host) => format!("{host}:{}", local.port()),
            None => local.to_string(),
        }
    }

    /// Sends a request in a new client transaction. The endpoint adds the
    /// topmost Via, with a new branch and `rport`. Not for ACK: an ACK for
    /// a 2xx goes with [`send`](Self::send), and the transaction sends the
    /// others itself.
    pub fn send_request(&self, mut request: Request, peer: Peer) -> ClientHandle {
        debug_assert_ne!(request.method, Method::Ack);
        let branch = new_branch();
        let sent_by = self.sent_by(peer.transport);
        request.headers.push_front(
            "Via",
            format!("SIP/2.0/{} {sent_by};branch={branch};rport", peer.transport),
        );
        self.start_client(request, peer, branch)
    }

    /// Cancels the request of a client transaction (RFC 3261 §9.1): a
    /// CANCEL with its Request-URI, Call-ID, From, To, CSeq number, Route
    /// headers and topmost Via, in a transaction of its own to the same
    /// peer. Send it only after a provisional response (§9.1).
    pub fn cancel(&self, sent: &ClientHandle) -> ClientHandle {
        let request = &sent.request;
        let mut headers = crate::Headers::default();
        if let Some(via) = request.vias().ok().and_then(|v| v.into_iter().next()) {
            headers.push("Via", via.to_string());
        }
        for name in ["Route", "Max-Forwards", "From", "To", "Call-ID"] {
            for v in request.headers.get_all(name) {
                headers.push(name, v);
            }
        }
        let seq = request.cseq().map(|c| c.seq).unwrap_or(1);
        headers.push("CSeq", format!("{seq} CANCEL"));
        headers.push("Content-Length", "0");
        let cancel = Request {
            method: Method::Cancel,
            uri: request.uri.clone(),
            headers,
            body: Vec::new(),
        };
        let branch = request
            .vias()
            .ok()
            .and_then(|v| v.into_iter().next())
            .and_then(|v| v.branch().map(str::to_owned))
            .unwrap_or_else(new_branch);
        self.start_client(cancel, sent.peer.clone(), branch)
    }

    /// Runs a client transaction for a request whose topmost Via already
    /// carries `branch`.
    fn start_client(&self, request: Request, peer: Peer, branch: String) -> ClientHandle {
        let key = ClientKey {
            branch,
            method: request.method.clone(),
        };
        let (response_tx, response_rx) = mpsc::unbounded_channel();
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        self.inner
            .clients
            .lock()
            .expect("clients")
            .insert(key.clone(), response_tx);
        let handle = ClientHandle {
            events: event_rx,
            request: request.clone(),
            peer: peer.clone(),
        };
        tokio::spawn(self.clone().run_client(request, peer, key, response_rx, event_tx));
        handle
    }

    /// Sends a message outside any transaction: an ACK for a 2xx, or a
    /// response or request a proxy forwards statelessly. The caller writes
    /// the Via.
    pub async fn send(&self, message: &Message, peer: &Peer) -> io::Result<()> {
        self.inner.transports.send(message, peer).await
    }

    /// A new Via for a request sent with [`send`](Self::send) over this
    /// transport: the endpoint's sent-by, a new branch and `rport`.
    pub fn via(&self, transport: Transport) -> String {
        format!(
            "SIP/2.0/{transport} {};branch={};rport",
            self.sent_by(transport),
            new_branch()
        )
    }

    async fn dispatch(self, mut incoming: mpsc::Receiver<Incoming>) {
        while let Some(Incoming { message, peer }) = incoming.recv().await {
            let delivered = match message {
                Message::Response(response) => self.dispatch_response(response, peer).await,
                Message::Request(request) => self.dispatch_request(request, peer).await,
            };
            if !delivered {
                return;
            }
        }
    }

    async fn dispatch_response(&self, response: Response, peer: Peer) -> bool {
        let Some(key) = client_key(&response) else {
            tracing::debug!(from = %peer.addr, "SIP response without a usable Via or CSeq");
            return true;
        };
        let tx = self.inner.clients.lock().expect("clients").get(&key).cloned();
        match tx {
            Some(tx) if tx.send(response.clone()).is_ok() => true,
            _ => self.inner.inbound.send(Inbound::Response(response, peer)).await.is_ok(),
        }
    }

    async fn dispatch_request(&self, request: Request, peer: Peer) -> bool {
        if let Err(e) = request.check() {
            tracing::debug!(from = %peer.addr, error = %e, "SIP request rejected");
            // Answer what can be answered (§8.2); the rest is dropped.
            if request.cseq().is_ok() && request.method != Method::Ack {
                let response = Message::Response(request.response(400, "Bad Request"));
                let _ = self.respond_stateless(&response, &request, &peer).await;
            }
            return true;
        }
        let Some(key) = server_key(&request) else {
            return true;
        };
        let existing = self.inner.servers.lock().expect("servers").get(&key).cloned();
        if let Some(tx) = existing
            && tx.send(request.clone()).is_ok()
        {
            return true;
        }
        if request.method == Method::Ack {
            return self.inner.inbound.send(Inbound::Ack(request, peer)).await.is_ok();
        }
        let (request_tx, request_rx) = mpsc::unbounded_channel();
        let (tu_tx, tu_rx) = mpsc::unbounded_channel();
        self.inner
            .servers
            .lock()
            .expect("servers")
            .insert(key.clone(), request_tx);
        tokio::spawn(
            self.clone()
                .run_server(request.clone(), peer.clone(), key, request_rx, tu_rx),
        );
        let handle = ServerHandle {
            request,
            peer,
            responses: tu_tx,
        };
        self.inner.inbound.send(Inbound::Request(handle)).await.is_ok()
    }

    /// Sends a response where §18.2.2 says, without a transaction.
    async fn respond_stateless(&self, response: &Message, request: &Request, peer: &Peer) -> io::Result<()> {
        let target = response_peer(request, peer).ok_or(io::ErrorKind::AddrNotAvailable)?;
        self.inner.transports.send(response, &target).await
    }

    async fn run_client(
        self,
        request: Request,
        peer: Peer,
        key: ClientKey,
        mut responses: mpsc::UnboundedReceiver<Response>,
        events: mpsc::UnboundedSender<ClientEvent>,
    ) {
        let (mut tx, mut out) =
            ClientTransaction::new(request, peer.transport.reliable(), self.inner.timers, Instant::now());
        loop {
            for output in std::mem::take(&mut out) {
                match output {
                    ClientOutput::Send(r) => {
                        if let Err(e) = self.inner.transports.send(&Message::Request(r), &peer).await {
                            tracing::debug!(to = %peer.addr, error = %e, "SIP request not sent");
                            if !tx.on_transport_error().is_empty() {
                                let _ = events.send(ClientEvent::TransportError);
                            }
                        }
                    }
                    ClientOutput::Response(r) => {
                        let _ = events.send(ClientEvent::Response(r));
                    }
                    ClientOutput::Timeout => {
                        let _ = events.send(ClientEvent::Timeout);
                    }
                }
            }
            if tx.state() == State::Terminated {
                break;
            }
            let deadline = tx.deadline();
            tokio::select! {
                () = sleep_opt(deadline) => out = tx.on_timer(Instant::now()),
                r = responses.recv() => match r {
                    Some(r) => out = tx.on_response(r, Instant::now()),
                    None => break,
                },
            }
        }
        self.inner.clients.lock().expect("clients").remove(&key);
    }

    async fn run_server(
        self,
        request: Request,
        peer: Peer,
        key: ServerKey,
        mut requests: mpsc::UnboundedReceiver<Request>,
        mut tu: mpsc::UnboundedReceiver<Response>,
    ) {
        let mut tx = ServerTransaction::new(
            request.clone(),
            peer.transport.reliable(),
            self.inner.timers,
            Instant::now(),
        );
        let mut out = Vec::new();
        let mut tu_open = true;
        loop {
            for output in std::mem::take(&mut out) {
                match output {
                    ServerOutput::Send(r) => {
                        let sent = self.respond_stateless(&Message::Response(r), &request, &peer).await;
                        if let Err(e) = sent {
                            tracing::debug!(to = %peer.addr, error = %e, "SIP response not sent");
                            tx.on_transport_error();
                        }
                    }
                    ServerOutput::Ack(ack) => {
                        let _ = self.inner.inbound.send(Inbound::Ack(ack, peer.clone())).await;
                    }
                    ServerOutput::Timeout => {
                        tracing::debug!(to = %peer.addr, "SIP final response never acknowledged");
                    }
                }
            }
            if tx.state() == State::Terminated {
                break;
            }
            let deadline = tx.deadline();
            tokio::select! {
                () = sleep_opt(deadline) => out = tx.on_timer(Instant::now()),
                r = requests.recv() => match r {
                    Some(r) => out = tx.on_request(r, Instant::now()),
                    None => break,
                },
                r = tu.recv(), if tu_open => match r {
                    Some(r) => match tx.on_response(r, Instant::now()) {
                        Ok(o) => out = o,
                        Err(e) => tracing::debug!(error = %e, "SIP response from the TU dropped"),
                    },
                    // The TU let go without a final response: answer for it.
                    None => {
                        tu_open = false;
                        if matches!(tx.state(), State::Trying | State::Proceeding) {
                            let r = request.response(500, "Server Internal Error");
                            out = tx.on_response(r, Instant::now()).unwrap_or_default();
                        }
                    }
                },
            }
        }
        self.inner.servers.lock().expect("servers").remove(&key);
    }
}

/// What a client transaction tells its TU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientEvent {
    Response(Response),
    /// Timer B or F: treat as 408 (§8.1.3.1).
    Timeout,
    /// The request could not be sent: treat as 503 (§8.1.3.1).
    TransportError,
}

/// The TU's side of a client transaction.
#[derive(Debug)]
pub struct ClientHandle {
    events: mpsc::UnboundedReceiver<ClientEvent>,
    request: Request,
    peer: Peer,
}

impl ClientHandle {
    /// The request as sent, with the endpoint's Via on top.
    pub fn request(&self) -> &Request {
        &self.request
    }

    pub fn peer(&self) -> &Peer {
        &self.peer
    }

    /// The next response or failure; None once the transaction has ended.
    pub async fn next(&mut self) -> Option<ClientEvent> {
        self.events.recv().await
    }
}

/// The TU's side of a server transaction.
#[derive(Debug)]
pub struct ServerHandle {
    request: Request,
    peer: Peer,
    responses: mpsc::UnboundedSender<Response>,
}

impl ServerHandle {
    /// The request, with `received` and `rport` on its topmost Via.
    pub fn request(&self) -> &Request {
        &self.request
    }

    pub fn peer(&self) -> &Peer {
        &self.peer
    }

    /// Sends a response. Dropping the handle before a final response
    /// answers 500.
    pub fn respond(&self, response: Response) {
        let _ = self.responses.send(response);
    }
}

/// Where a response to `request` goes (§18.2.2): back over the connection
/// for TCP; for UDP the address from the stamped Via.
fn response_peer(request: &Request, peer: &Peer) -> Option<Peer> {
    if peer.transport.reliable() {
        return Some(peer.clone());
    }
    let via = request.vias().ok()?.into_iter().next()?;
    Some(Peer::udp(response_addr(&via)?))
}

fn top_via(message_vias: crate::Result<Vec<Via>>) -> Option<Via> {
    message_vias.ok()?.into_iter().next()
}

fn client_key(response: &Response) -> Option<ClientKey> {
    let via = top_via(response.vias())?;
    Some(ClientKey {
        branch: via.branch()?.to_owned(),
        method: response.cseq().ok()?.method,
    })
}

fn server_key(request: &Request) -> Option<ServerKey> {
    let via = top_via(request.vias())?;
    // An ACK matches the INVITE it acknowledges (§17.2.3).
    let method = match &request.method {
        Method::Ack => Method::Invite,
        m => m.clone(),
    };
    let id = match via.branch() {
        Some(b) if b.starts_with(BRANCH_COOKIE) => {
            let port = via.port.map(|p| format!(":{p}")).unwrap_or_default();
            format!("{b} {}{port}", via.host)
        }
        _ => {
            // RFC 2543 matching (§17.2.3). The To tag is left out, so the
            // ACK for a 3xx–6xx, which carries it, matches its INVITE.
            let from_tag = request.from().ok()?.tag().unwrap_or_default().to_owned();
            let seq = request.cseq().ok()?.seq;
            let mut via = via;
            via.params.remove("received");
            via.params.remove("rport");
            format!("{} {from_tag} {} {seq} {via}", request.uri, request.call_id().ok()?)
        }
    };
    Some(ServerKey { id, method })
}

/// A branch with the magic cookie and 64 random bits.
fn new_branch() -> String {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).expect("random branch");
    let mut branch = String::from(BRANCH_COOKIE);
    for b in bytes {
        branch.push_str(&format!("{b:02x}"));
    }
    branch
}

async fn sleep_opt(deadline: Option<Instant>) {
    match deadline {
        Some(d) => sleep_until(d.into()).await,
        None => std::future::pending().await,
    }
}
