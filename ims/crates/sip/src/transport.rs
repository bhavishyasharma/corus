//! The transport layer of RFC 3261 §18 over UDP, TCP and TLS.
//!
//! [`Transports`] listens for UDP and TCP on the same address, and for TLS
//! on another if given one. It keeps one table of connections, TCP and
//! TLS, accepted or opened, keyed by transport and remote address. Every
//! message that arrives comes out of one channel as an [`Incoming`].
//! Requests get `received` and `rport` on their topmost Via before that
//! (§18.2.1, RFC 3581).
//!
//! Besides its main UDP socket it may have more (`extra_udp`), such as the
//! P-CSCF's protected ports (TS 33.203 §7.1): what one of them receives
//! names it as the [`Peer::local`] it came to, and a message to a peer
//! with a `local` goes out of that socket.
//!
//! TLS takes rustls configurations from the NF, which loads its own
//! certificates and decides whether to ask for client certificates
//! (TS 33.210 between network domains).

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::header::same_name;
use crate::message::{Message, Request};
use crate::scan::split_top;
use crate::typed::Via;
use crate::uri::Host;

/// The largest datagram read.
const MAX_DATAGRAM: usize = 65_535;
/// How long opening a connection, with its TLS handshake, may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How many unread incoming messages the channel holds.
const INCOMING_QUEUE: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    Udp,
    Tcp,
    Tls,
}

impl Transport {
    /// Whether the transport is reliable, which turns off retransmission
    /// in the transactions (§17).
    pub fn reliable(self) -> bool {
        self != Transport::Udp
    }

    /// The name used in Via.
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Udp => "UDP",
            Transport::Tcp => "TCP",
            Transport::Tls => "TLS",
        }
    }

    /// The transport a Via or a `transport` parameter names, if it is one
    /// of ours.
    pub fn parse(name: &str) -> Option<Transport> {
        match name.to_ascii_uppercase().as_str() {
            "UDP" => Some(Transport::Udp),
            "TCP" => Some(Transport::Tcp),
            "TLS" => Some(Transport::Tls),
            _ => None,
        }
    }

    /// The default port: 5061 for TLS, else 5060 (§19.1.2).
    pub fn default_port(self) -> u16 {
        match self {
            Transport::Tls => crate::TLS_PORT,
            _ => crate::PORT,
        }
    }
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The other end of a message: a transport and an address, and for TLS
/// the name its certificate must carry (RFC 5922 §7.3); without one, the
/// address.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Peer {
    pub transport: Transport,
    pub addr: SocketAddr,
    pub server_name: Option<Arc<str>>,
    /// For UDP, the extra local socket it is reached from and was heard
    /// on; None for the main one.
    pub local: Option<SocketAddr>,
}

impl Peer {
    pub fn new(transport: Transport, addr: SocketAddr) -> Peer {
        Peer {
            transport,
            addr,
            server_name: None,
            local: None,
        }
    }

    /// The same peer, reached from the extra local UDP socket `local`.
    pub fn via_local(mut self, local: SocketAddr) -> Peer {
        self.local = Some(local);
        self
    }

    pub fn udp(addr: SocketAddr) -> Peer {
        Peer::new(Transport::Udp, addr)
    }

    pub fn tcp(addr: SocketAddr) -> Peer {
        Peer::new(Transport::Tcp, addr)
    }

    /// A TLS peer whose certificate must name `server_name`.
    pub fn tls(addr: SocketAddr, server_name: &str) -> Peer {
        Peer {
            transport: Transport::Tls,
            addr,
            server_name: Some(server_name.into()),
            local: None,
        }
    }
}

/// A message received, and where from.
#[derive(Debug)]
pub struct Incoming {
    pub message: Message,
    pub peer: Peer,
}

/// What TLS listens on, and the configurations for both directions.
#[derive(Debug, Clone)]
pub struct TlsSettings {
    pub bind: SocketAddr,
    pub server: Arc<rustls::ServerConfig>,
    pub client: Arc<rustls::ClientConfig>,
}

type Writer = Arc<tokio::sync::Mutex<Box<dyn AsyncWrite + Send + Unpin>>>;
type ConnectionKey = (Transport, SocketAddr);

/// The sockets and connections of one endpoint. Clones share them.
#[derive(Debug, Clone)]
pub struct Transports {
    inner: Arc<Inner>,
}

struct Inner {
    udp: Arc<UdpSocket>,
    local: SocketAddr,
    /// The extra UDP sockets, by their addresses.
    extra_udp: Vec<(SocketAddr, Arc<UdpSocket>)>,
    tls: Option<(SocketAddr, TlsConnector)>,
    connections: Mutex<HashMap<ConnectionKey, Writer>>,
    incoming: mpsc::Sender<Incoming>,
}

impl fmt::Debug for Inner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transports")
            .field("local", &self.local)
            .field("extra_udp", &self.extra_udp.iter().map(|(a, _)| a).collect::<Vec<_>>())
            .field("tls", &self.tls.as_ref().map(|(addr, _)| addr))
            .field(
                "connections",
                &self.connections.lock().map(|c| c.len()).unwrap_or_default(),
            )
            .finish()
    }
}

impl Transports {
    /// Binds UDP and TCP on `addr` (with port 0, on the same free port),
    /// UDP on each of `extra_udp`, and TLS if given, and starts receiving.
    /// Returns the transports and the channel of what they receive. Must be
    /// called inside a Tokio runtime.
    pub async fn bind(
        addr: SocketAddr,
        tls: Option<TlsSettings>,
        extra_udp: &[SocketAddr],
    ) -> io::Result<(Transports, mpsc::Receiver<Incoming>)> {
        let (udp, local, listener) = bind_pair(addr).await?;
        let mut extra = Vec::new();
        for a in extra_udp {
            let socket = UdpSocket::bind(a).await?;
            extra.push((socket.local_addr()?, Arc::new(socket)));
        }
        let tls_listener = match &tls {
            Some(t) => Some(TcpListener::bind(t.bind).await?),
            None => None,
        };
        let (tx, rx) = mpsc::channel(INCOMING_QUEUE);
        let transports = Transports {
            inner: Arc::new(Inner {
                udp: Arc::new(udp),
                local,
                extra_udp: extra,
                tls: match (&tls, &tls_listener) {
                    (Some(t), Some(l)) => Some((l.local_addr()?, TlsConnector::from(t.client.clone()))),
                    _ => None,
                },
                connections: Mutex::default(),
                incoming: tx,
            }),
        };
        tokio::spawn(transports.clone().receive_udp(transports.inner.udp.clone(), None));
        for (addr, socket) in &transports.inner.extra_udp {
            tokio::spawn(transports.clone().receive_udp(socket.clone(), Some(*addr)));
        }
        tokio::spawn(transports.clone().accept(listener, None));
        if let (Some(t), Some(l)) = (tls, tls_listener) {
            tokio::spawn(transports.clone().accept(l, Some(TlsAcceptor::from(t.server))));
        }
        Ok((transports, rx))
    }

    /// The address a transport listens on; None for TLS when not bound.
    pub fn local_addr(&self, transport: Transport) -> Option<SocketAddr> {
        match transport {
            Transport::Udp | Transport::Tcp => Some(self.inner.local),
            Transport::Tls => self.inner.tls.as_ref().map(|(addr, _)| *addr),
        }
    }

    /// The addresses of the extra UDP sockets.
    pub fn extra_udp(&self) -> Vec<SocketAddr> {
        self.inner.extra_udp.iter().map(|(a, _)| *a).collect()
    }

    /// Sends a message, over the open connection to the peer for TCP and
    /// TLS or after opening one.
    ///
    /// RFC 3261 §18.1.1 moves requests near the path MTU from UDP to TCP;
    /// that choice belongs to the caller, which picks the peer.
    pub async fn send(&self, message: &Message, peer: &Peer) -> io::Result<()> {
        let bytes = message.to_bytes();
        if peer.transport == Transport::Udp {
            let socket = match peer.local {
                Some(local) => self
                    .inner
                    .extra_udp
                    .iter()
                    .find(|(a, _)| *a == local)
                    .map(|(_, s)| s)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no such local UDP socket"))?,
                None => &self.inner.udp,
            };
            socket.send_to(&bytes, peer.addr).await?;
            return Ok(());
        }
        let key = (peer.transport, peer.addr);
        let writer = match self.connection(key) {
            Some(w) => w,
            None => self.connect(peer).await?,
        };
        let mut w = writer.lock().await;
        let result = match w.write_all(&bytes).await {
            Ok(()) => w.flush().await,
            Err(e) => Err(e),
        };
        drop(w);
        if result.is_err() {
            self.forget(key, &writer);
        }
        result
    }

    fn connection(&self, key: ConnectionKey) -> Option<Writer> {
        self.inner.connections.lock().expect("connections").get(&key).cloned()
    }

    fn forget(&self, key: ConnectionKey, writer: &Writer) {
        let mut connections = self.inner.connections.lock().expect("connections");
        if connections.get(&key).is_some_and(|w| Arc::ptr_eq(w, writer)) {
            connections.remove(&key);
        }
    }

    async fn connect(&self, peer: &Peer) -> io::Result<Writer> {
        let open = async {
            let stream = TcpStream::connect(peer.addr).await?;
            let _ = stream.set_nodelay(true);
            match peer.transport {
                Transport::Tls => {
                    let (_, connector) =
                        self.inner.tls.as_ref().ok_or_else(|| {
                            io::Error::new(io::ErrorKind::Unsupported, "SIP over TLS is not configured")
                        })?;
                    let name = match &peer.server_name {
                        Some(n) => ServerName::try_from(n.to_string())
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
                        None => ServerName::IpAddress(peer.addr.ip().into()),
                    };
                    let tls = connector.connect(name, stream).await?;
                    Ok(self.adopt(tls, (Transport::Tls, peer.addr)))
                }
                _ => Ok(self.adopt(stream, (Transport::Tcp, peer.addr))),
            }
        };
        tokio::time::timeout(CONNECT_TIMEOUT, open)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SIP connect"))?
    }

    /// Enters a connection in the table and starts reading it.
    fn adopt<S>(&self, stream: S, key: ConnectionKey) -> Writer
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (reader, writer) = tokio::io::split(stream);
        let writer: Writer = Arc::new(tokio::sync::Mutex::new(Box::new(writer)));
        self.inner
            .connections
            .lock()
            .expect("connections")
            .insert(key, writer.clone());
        tokio::spawn(self.clone().read_stream(reader, key, writer.clone()));
        writer
    }

    async fn receive_udp(self, socket: Arc<UdpSocket>, local: Option<SocketAddr>) {
        let mut buf = vec![0; MAX_DATAGRAM];
        loop {
            let (n, from) = match socket.recv_from(&mut buf).await {
                Ok(r) => r,
                // ICMP errors surface here on some systems; keep going.
                Err(e) => {
                    tracing::debug!(error = %e, "SIP UDP receive");
                    continue;
                }
            };
            // Keep-alives (RFC 5626 §3.5.1) and stray CRLFs.
            if buf[..n].iter().all(|b| matches!(b, b'\r' | b'\n')) {
                continue;
            }
            match Message::parse_datagram(&buf[..n]) {
                Ok(message) => {
                    let peer = Peer {
                        local,
                        ..Peer::udp(from)
                    };
                    if !self.deliver(message, peer).await {
                        return;
                    }
                }
                Err(e) => tracing::debug!(%from, error = %e, "SIP UDP datagram dropped"),
            }
        }
    }

    /// Accepts TCP connections, or with an acceptor TLS ones.
    async fn accept(self, listener: TcpListener, tls: Option<TlsAcceptor>) {
        loop {
            match listener.accept().await {
                Ok((stream, from)) => {
                    let _ = stream.set_nodelay(true);
                    match &tls {
                        None => {
                            self.adopt(stream, (Transport::Tcp, from));
                        }
                        // The handshake runs apart, so a slow client holds
                        // up no other.
                        Some(acceptor) => {
                            let (this, acceptor) = (self.clone(), acceptor.clone());
                            tokio::spawn(async move {
                                match tokio::time::timeout(CONNECT_TIMEOUT, acceptor.accept(stream)).await {
                                    Ok(Ok(tls)) => {
                                        this.adopt(tls, (Transport::Tls, from));
                                    }
                                    Ok(Err(e)) => tracing::debug!(%from, error = %e, "SIP TLS handshake"),
                                    Err(_) => tracing::debug!(%from, "SIP TLS handshake timed out"),
                                }
                            });
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "SIP accept");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
            if self.inner.incoming.is_closed() {
                return;
            }
        }
    }

    async fn read_stream<R>(self, mut reader: R, key: ConnectionKey, writer: Writer)
    where
        R: AsyncRead + Unpin,
    {
        let (transport, from) = key;
        let mut buf = Vec::with_capacity(8192);
        'read: loop {
            match reader.read_buf(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            loop {
                // Keep-alives between messages (RFC 5626 §3.5.1).
                let skip = buf.iter().take_while(|b| matches!(b, b'\r' | b'\n')).count();
                buf.drain(..skip);
                match Message::parse_stream(&buf) {
                    Ok(Some((message, used))) => {
                        buf.drain(..used);
                        if !self.deliver(message, Peer::new(transport, from)).await {
                            break 'read;
                        }
                    }
                    Ok(None) => break,
                    // A stream that does not parse cannot be resynchronised.
                    Err(e) => {
                        tracing::debug!(%from, error = %e, "SIP connection closed");
                        break 'read;
                    }
                }
            }
        }
        self.forget(key, &writer);
    }

    /// Stamps a request's Via and passes the message on. False once nobody
    /// listens.
    async fn deliver(&self, mut message: Message, peer: Peer) -> bool {
        if let Message::Request(request) = &mut message
            && let Err(e) = stamp_via(request, peer.addr)
        {
            tracing::debug!(from = %peer.addr, error = %e, "SIP request without a usable Via");
            return true;
        }
        self.inner.incoming.send(Incoming { message, peer }).await.is_ok()
    }
}

/// Binds UDP, then TCP on the same port. For port 0 the port UDP got may be
/// taken for TCP, so another is tried.
async fn bind_pair(addr: SocketAddr) -> io::Result<(UdpSocket, SocketAddr, TcpListener)> {
    let mut attempts = if addr.port() == 0 { 16 } else { 1 };
    loop {
        let udp = UdpSocket::bind(addr).await?;
        let local = udp.local_addr()?;
        match TcpListener::bind(local).await {
            Ok(listener) => return Ok((udp, local, listener)),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && attempts > 1 => attempts -= 1,
            Err(e) => return Err(e),
        }
    }
}

/// Adds `received` to the topmost Via when its sent-by host is not the
/// source address, and fills in an empty `rport` with the source port
/// (RFC 3261 §18.2.1, RFC 3581 §4).
pub fn stamp_via(request: &mut Request, source: SocketAddr) -> crate::Result<()> {
    let header = request
        .headers
        .0
        .iter_mut()
        .find(|h| same_name(&h.name, "Via"))
        .ok_or(crate::Error::MissingHeader("Via"))?;
    let parts = split_top(&header.value, ',');
    let mut top = Via::parse(parts[0])?;
    let ip = source.ip().to_canonical();
    let same_host = match top.host {
        Host::V4(a) => IpAddr::V4(a) == ip,
        Host::V6(a) => IpAddr::V6(a) == ip,
        Host::Name(_) => false,
    };
    let rport = top.rport() == Some(None);
    if !same_host || rport {
        top.params.set("received", Some(&ip.to_string()));
    }
    if rport {
        top.params.set("rport", Some(&source.port().to_string()));
    }
    let mut value = top.to_string();
    for rest in &parts[1..] {
        value.push_str(", ");
        value.push_str(rest.trim());
    }
    header.value = value;
    Ok(())
}

/// Where a response goes over UDP (RFC 3261 §18.2.2, RFC 3581 §4): the
/// `received` address, else the sent-by host if it is an address, at the
/// `rport` port, else the sent-by port, else 5060. None when the Via names
/// a host and carries no `received` (the request did not come through
/// [`stamp_via`]).
pub fn response_addr(via: &Via) -> Option<SocketAddr> {
    let ip: IpAddr = match via.received() {
        Some(r) => r.trim_start_matches('[').trim_end_matches(']').parse().ok()?,
        None => match via.host {
            Host::V4(a) => a.into(),
            Host::V6(a) => a.into(),
            Host::Name(_) => return None,
        },
    };
    let port = match via.rport() {
        Some(Some(p)) => p.parse().ok()?,
        _ => via.port.unwrap_or(crate::PORT),
    };
    Some(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(via: &str) -> Request {
        let text = format!(
            "OPTIONS sip:a@b SIP/2.0\r\nVia: {via}\r\nFrom: <sip:x@y>;tag=1\r\nTo: <sip:a@b>\r\n\
             Call-ID: c\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
        );
        match Message::parse_datagram(text.as_bytes()).unwrap() {
            Message::Request(r) => r,
            _ => unreachable!(),
        }
    }

    #[test]
    fn received_is_added_when_the_host_differs() {
        let mut r = request("SIP/2.0/UDP pc33.example.com;branch=z9hG4bK1, SIP/2.0/UDP 10.0.0.1");
        stamp_via(&mut r, "192.0.2.4:5060".parse().unwrap()).unwrap();
        assert_eq!(
            r.headers.get("Via"),
            Some("SIP/2.0/UDP pc33.example.com;branch=z9hG4bK1;received=192.0.2.4, SIP/2.0/UDP 10.0.0.1")
        );
        let via = &r.vias().unwrap()[0];
        assert_eq!(response_addr(via), Some("192.0.2.4:5060".parse().unwrap()));
    }

    #[test]
    fn nothing_is_added_when_the_host_matches() {
        let mut r = request("SIP/2.0/UDP 192.0.2.4:5070;branch=z9hG4bK1");
        stamp_via(&mut r, "192.0.2.4:40000".parse().unwrap()).unwrap();
        assert_eq!(r.headers.get("Via"), Some("SIP/2.0/UDP 192.0.2.4:5070;branch=z9hG4bK1"));
        let via = &r.vias().unwrap()[0];
        assert_eq!(response_addr(via), Some("192.0.2.4:5070".parse().unwrap()));
    }

    #[test]
    fn rport_is_filled_in() {
        let mut r = request("SIP/2.0/UDP 10.1.1.1:4540;rport;branch=z9hG4bK1");
        stamp_via(&mut r, "[::ffff:192.0.2.1]:9988".parse().unwrap()).unwrap();
        assert_eq!(
            r.headers.get("Via"),
            Some("SIP/2.0/UDP 10.1.1.1:4540;rport=9988;branch=z9hG4bK1;received=192.0.2.1")
        );
        let via = &r.vias().unwrap()[0];
        assert_eq!(response_addr(via), Some("192.0.2.1:9988".parse().unwrap()));
    }
}
