//! The transport layer of RFC 3261 §18 over UDP and TCP.
//!
//! [`Transports`] listens for UDP and TCP on the same address and keeps one
//! table of TCP connections, accepted or opened, keyed by the remote
//! address. Every message that arrives, on either transport, comes out of
//! one channel as an [`Incoming`]. Requests get `received` and `rport` on
//! their topmost Via before that (§18.2.1, RFC 3581).

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;

use crate::header::same_name;
use crate::message::{Message, Request};
use crate::scan::split_top;
use crate::typed::Via;
use crate::uri::Host;

/// The largest datagram read.
const MAX_DATAGRAM: usize = 65_535;
/// How long opening a TCP connection may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How many unread incoming messages the channel holds.
const INCOMING_QUEUE: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    Udp,
    Tcp,
}

impl Transport {
    /// Whether the transport is reliable, which turns off retransmission
    /// in the transactions (§17).
    pub fn reliable(self) -> bool {
        self == Transport::Tcp
    }

    /// The name used in Via.
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Udp => "UDP",
            Transport::Tcp => "TCP",
        }
    }

    /// The transport a Via names, if it is one of ours.
    pub fn from_via(name: &str) -> Option<Transport> {
        match name.to_ascii_uppercase().as_str() {
            "UDP" => Some(Transport::Udp),
            "TCP" => Some(Transport::Tcp),
            _ => None,
        }
    }
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The other end of a message: a transport and an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Peer {
    pub transport: Transport,
    pub addr: SocketAddr,
}

impl Peer {
    pub fn udp(addr: SocketAddr) -> Peer {
        Peer {
            transport: Transport::Udp,
            addr,
        }
    }

    pub fn tcp(addr: SocketAddr) -> Peer {
        Peer {
            transport: Transport::Tcp,
            addr,
        }
    }
}

/// A message received, and where from.
#[derive(Debug)]
pub struct Incoming {
    pub message: Message,
    pub peer: Peer,
}

/// The UDP socket and the TCP listener and connections of one address.
/// Clones share them.
#[derive(Debug, Clone)]
pub struct Transports {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    udp: UdpSocket,
    local: SocketAddr,
    connections: Mutex<HashMap<SocketAddr, Arc<tokio::sync::Mutex<OwnedWriteHalf>>>>,
    incoming: mpsc::Sender<Incoming>,
}

impl Transports {
    /// Binds UDP and TCP on `addr` (with port 0, on the same free port) and
    /// starts receiving. Returns the transports and the channel of what
    /// they receive. Must be called inside a Tokio runtime.
    pub async fn bind(addr: SocketAddr) -> io::Result<(Transports, mpsc::Receiver<Incoming>)> {
        let (udp, local, listener) = bind_pair(addr).await?;
        let (tx, rx) = mpsc::channel(INCOMING_QUEUE);
        let transports = Transports {
            inner: Arc::new(Inner {
                udp,
                local,
                connections: Mutex::default(),
                incoming: tx,
            }),
        };
        tokio::spawn(transports.clone().receive_udp());
        tokio::spawn(transports.clone().accept_tcp(listener));
        Ok((transports, rx))
    }

    /// The address bound for both transports.
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local
    }

    /// Sends a message, over the open connection to the peer for TCP or
    /// after opening one.
    ///
    /// RFC 3261 §18.1.1 moves requests near the path MTU from UDP to TCP;
    /// that choice belongs to the caller, which picks the peer.
    pub async fn send(&self, message: &Message, peer: Peer) -> io::Result<()> {
        let bytes = message.to_bytes();
        match peer.transport {
            Transport::Udp => {
                self.inner.udp.send_to(&bytes, peer.addr).await?;
            }
            Transport::Tcp => {
                let writer = match self.connection(peer.addr) {
                    Some(w) => w,
                    None => self.connect(peer.addr).await?,
                };
                let result = writer.lock().await.write_all(&bytes).await;
                if result.is_err() {
                    self.forget(peer.addr, &writer);
                }
                result?;
            }
        }
        Ok(())
    }

    fn connection(&self, addr: SocketAddr) -> Option<Arc<tokio::sync::Mutex<OwnedWriteHalf>>> {
        self.inner.connections.lock().expect("connections").get(&addr).cloned()
    }

    fn forget(&self, addr: SocketAddr, writer: &Arc<tokio::sync::Mutex<OwnedWriteHalf>>) {
        let mut connections = self.inner.connections.lock().expect("connections");
        if connections.get(&addr).is_some_and(|w| Arc::ptr_eq(w, writer)) {
            connections.remove(&addr);
        }
    }

    async fn connect(&self, addr: SocketAddr) -> io::Result<Arc<tokio::sync::Mutex<OwnedWriteHalf>>> {
        let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP connect"))??;
        Ok(self.adopt(stream, addr))
    }

    /// Enters a connection in the table and starts reading it.
    fn adopt(&self, stream: TcpStream, addr: SocketAddr) -> Arc<tokio::sync::Mutex<OwnedWriteHalf>> {
        let _ = stream.set_nodelay(true);
        let (reader, writer) = stream.into_split();
        let writer = Arc::new(tokio::sync::Mutex::new(writer));
        self.inner
            .connections
            .lock()
            .expect("connections")
            .insert(addr, writer.clone());
        tokio::spawn(self.clone().read_tcp(reader, addr, writer.clone()));
        writer
    }

    async fn receive_udp(self) {
        let mut buf = vec![0; MAX_DATAGRAM];
        loop {
            let (n, from) = match self.inner.udp.recv_from(&mut buf).await {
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
                    if !self.deliver(message, Peer::udp(from)).await {
                        return;
                    }
                }
                Err(e) => tracing::debug!(%from, error = %e, "SIP UDP datagram dropped"),
            }
        }
    }

    async fn accept_tcp(self, listener: TcpListener) {
        loop {
            match listener.accept().await {
                Ok((stream, from)) => {
                    self.adopt(stream, from);
                }
                Err(e) => {
                    tracing::warn!(error = %e, "SIP TCP accept");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
            if self.inner.incoming.is_closed() {
                return;
            }
        }
    }

    async fn read_tcp(
        self,
        mut reader: tokio::net::tcp::OwnedReadHalf,
        from: SocketAddr,
        writer: Arc<tokio::sync::Mutex<OwnedWriteHalf>>,
    ) {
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
                        if !self.deliver(message, Peer::tcp(from)).await {
                            break 'read;
                        }
                    }
                    Ok(None) => break,
                    // A stream that does not parse cannot be resynchronised.
                    Err(e) => {
                        tracing::debug!(%from, error = %e, "SIP TCP connection closed");
                        break 'read;
                    }
                }
            }
        }
        self.forget(from, &writer);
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
