//! A media relay: one media stream passed between two sides, each with
//! its own address, as an access gateway (IMS-AGW, TS 23.334) or a
//! transition gateway (TrGW) does. This is the relay's user-space path.
//!
//! - Each side has an RTP port and the next one for RTCP, from a
//!   [`PortPool`] on that side's address. A side may be IPv4 and the
//!   other IPv6.
//! - Each side sends to the address its SDP gave, unless it latches:
//!   it then sends where the side's media comes from (symmetric RTP,
//!   RFC 4961). That gets media through a NAT that rewrote the address
//!   the SDP gave. [`Latch::Ip`] latches only on media from the side's
//!   signalling address, at any port, and follows it if the NAT moves
//!   it to another port.
//! - A gate for each direction: RTP towards a side passes only while
//!   its gate is open, as SDP direction attributes call for. RTCP
//!   always passes.
//! - RTCP is relayed as received. It arrives on the RTCP port or, when
//!   multiplexed (RFC 5761), on the RTP port, and leaves the other side
//!   on whichever port that side expects.
//! - Counters for each side, and when it last sent media, so that an
//!   idle session can be noticed.
//! - SRTP on a side, if its SDP keyed it ([`Srtp`]): what it sends is
//!   authenticated (before it may latch) and decrypted, what it receives
//!   encrypted with this relay's key, RTCP too. The other side may be
//!   plain RTP or keyed itself.
//! - A fast path ([`FastPath`]), if given: once a direction is settled
//!   (where its media comes from is known or latched, where it goes is
//!   known, its gate is open, and both sides are of one IP version), its
//!   RTP is forwarded in the kernel, by a rule this relay keeps in step
//!   with each change. RTCP, media from elsewhere (which latches again),
//!   streams between IP versions and SRTP stay here.

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use corus_sip::sdp::{Connection, SessionDescription};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use crate::rtp::is_rtcp;
use crate::srtp::{Context, MasterKey};

/// The largest datagram relayed.
const MTU: usize = 2048;

/// Attributes about candidates and keys this side's address replaces:
/// ICE's (RFC 8839), which the relay does not do, and the RTCP port
/// (RFC 3605), which is the relay's RTP port plus one.
const REPLACED: &[&str] = &[
    "rtcp",
    "candidate",
    "remote-candidates",
    "ice-ufrag",
    "ice-pwd",
    "ice-options",
    "ice-lite",
    "ice-mismatch",
    "end-of-candidates",
];

/// The relay's ports on one address: RTP on an even port, RTCP on the
/// next.
#[derive(Debug)]
pub struct PortPool {
    ip: IpAddr,
    /// The address SDP gives, if not the bound one: in a pod that binds
    /// every address, its address on the network the media comes over.
    advertised: Option<IpAddr>,
    /// The interface its media comes in and leaves by, for the fast path.
    interface: Option<u32>,
    first: u16,
    /// The number of port pairs.
    pairs: u32,
    next: AtomicU32,
}

impl PortPool {
    /// Pairs from `first` (rounded up to even) to `last`.
    pub fn new(ip: IpAddr, first: u16, last: u16) -> PortPool {
        let first = first.max(2).saturating_add(first % 2);
        let pairs = u32::from(last).saturating_sub(u32::from(first)).div_ceil(2);
        PortPool {
            ip,
            advertised: None,
            interface: None,
            first,
            pairs,
            next: AtomicU32::new(0),
        }
    }

    /// SDP is to give `ip` rather than the bound address.
    pub fn advertising(self, ip: IpAddr) -> PortPool {
        PortPool {
            advertised: Some(ip),
            ..self
        }
    }

    /// The interface (by index) its media comes in and leaves by: the
    /// fast path forwards to it. Its address, as SDP gives it, must be
    /// the one packets come to.
    pub fn on_interface(self, ifindex: u32) -> PortPool {
        PortPool {
            interface: Some(ifindex),
            ..self
        }
    }

    /// The address SDP gives.
    pub fn ip(&self) -> IpAddr {
        self.advertised.unwrap_or(self.ip)
    }

    /// A free pair, trying each from where the last search ended. It
    /// binds without waiting, so a synchronous hook can open a relay;
    /// the sockets need a Tokio runtime.
    fn bind(&self) -> io::Result<(UdpSocket, UdpSocket)> {
        let bind = |port| -> io::Result<UdpSocket> {
            let s = std::net::UdpSocket::bind(SocketAddr::new(self.ip, port))?;
            s.set_nonblocking(true)?;
            UdpSocket::from_std(s)
        };
        for _ in 0..self.pairs {
            // `pairs` is not 0 inside the loop.
            let n = self.next.fetch_add(1, Ordering::Relaxed) % self.pairs;
            let port = self.first + 2 * n as u16;
            let Ok(rtp) = bind(port) else { continue };
            if let Ok(rtcp) = bind(port + 1) {
                return Ok((rtp, rtcp));
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("no free media ports on {}", self.ip),
        ))
    }
}

/// Which side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    A,
    B,
}

impl Side {
    fn index(self) -> usize {
        match self {
            Side::A => 0,
            Side::B => 1,
        }
    }
}

/// Whether a side's address is learnt from its media.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Latch {
    /// Send to the SDP's address; take media from anywhere.
    Off,
    /// Take media only from this address, at any port, and send to where
    /// it last came from.
    Ip(IpAddr),
    /// Send to where the first media came from, and take media only from
    /// there.
    First,
}

/// Where a side's media goes, and whether it may.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Remote {
    /// RTP and RTCP, from its SDP ([`crate::negotiate::remote`]), if
    /// there is one yet.
    pub addr: Option<(SocketAddr, SocketAddr)>,
    pub latch: Latch,
    /// The gate towards this side: whether RTP from the other side is
    /// sent to it.
    pub open: bool,
    /// SRTP with this side.
    pub srtp: Option<Srtp>,
}

/// SRTP keys with a side (SDES, [`crate::sdes`]): its own, which what it
/// sends is protected with, and this relay's, which what it receives is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Srtp {
    pub theirs: MasterKey,
    pub ours: MasterKey,
}

impl Remote {
    /// Media to `addr`, gate open, not latching, plain RTP.
    pub fn to(addr: Option<(SocketAddr, SocketAddr)>) -> Remote {
        Remote {
            addr,
            latch: Latch::Off,
            open: true,
            srtp: None,
        }
    }

    pub fn secured(self, srtp: Srtp) -> Remote {
        Remote {
            srtp: Some(srtp),
            ..self
        }
    }

    pub fn latching(self, latch: Latch) -> Remote {
        Remote { latch, ..self }
    }

    pub fn gate(self, open: bool) -> Remote {
        Remote { open, ..self }
    }
}

/// Which sources a fast path rule takes RTP from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum From {
    Any,
    Addr(SocketAddr),
}

/// A fast path rule: RTP to one of the relay's ports, from a source it
/// takes, leaves `interface` from `source` to `destination`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Forward {
    pub from: From,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub interface: u32,
}

/// What a fast path rule passed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FastStats {
    pub packets: u64,
    /// RTP packets' octets.
    pub octets: u64,
    pub last: Option<Instant>,
}

/// Forwarding of settled RTP outside this process, such as in the kernel
/// (`corus-media-fastpath`), by rules keyed by the relay's port the
/// media is sent to.
pub trait FastPath: Send + Sync + fmt::Debug {
    fn set(&self, to: SocketAddr, forward: &Forward) -> io::Result<()>;
    fn remove(&self, to: SocketAddr);
    fn stats(&self, to: SocketAddr) -> Option<FastStats>;
}

/// What came from a side.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// RTP, through this relay or its fast path.
    pub rtp_packets: u64,
    pub rtp_octets: u64,
    /// Of the RTP, what the fast path forwarded.
    pub fast_packets: u64,
    pub rtcp_packets: u64,
    /// Media from an address the side does not take it from, or
    /// with the other side's gate closed or its address unknown.
    pub dropped: u64,
    /// When RTP last came.
    pub last: Option<Instant>,
}

#[derive(Debug)]
struct State {
    remote: Remote,
    /// Where media came from, when latching.
    latched: Option<SocketAddr>,
    latched_rtcp: Option<SocketAddr>,
    stats: Stats,
    /// The fast path rule for RTP from this side, as set.
    installed: Option<Forward>,
    /// SRTP: what this side sends, and what it is sent.
    rx: Option<Context>,
    tx: Option<Context>,
}

impl State {
    fn new(remote: Remote) -> State {
        State {
            remote,
            latched: None,
            latched_rtcp: None,
            stats: Stats::default(),
            installed: None,
            rx: remote.srtp.map(|k| Context::new(&k.theirs)),
            tx: remote.srtp.map(|k| Context::new(&k.ours)),
        }
    }

    /// A new remote: its SRTP contexts start again for a key that changed.
    fn set_remote(&mut self, remote: Remote) {
        let (old, new) = (self.remote.srtp, remote.srtp);
        if old.map(|k| k.theirs) != new.map(|k| k.theirs) {
            self.rx = new.map(|k| Context::new(&k.theirs));
        }
        if old.map(|k| k.ours) != new.map(|k| k.ours) {
            self.tx = new.map(|k| Context::new(&k.ours));
        }
        self.remote = remote;
    }

    /// The sources RTP from this side is forwarded from in the fast path:
    /// any, or once latched only that one, so that media from elsewhere
    /// comes here to latch again.
    fn fast_from(&self) -> Option<From> {
        match self.remote.latch {
            Latch::Off => Some(From::Any),
            Latch::Ip(_) | Latch::First => self.latched.map(From::Addr),
        }
    }

    /// Where RTP to this side goes in the fast path: once settled, and
    /// with its gate open.
    fn fast_to(&self) -> Option<SocketAddr> {
        let settled = self.remote.latch == Latch::Off || self.latched.is_some();
        (settled && self.remote.open).then(|| self.destination(false)).flatten()
    }

    /// Whether media from `from` is taken, latching it if so.
    fn admit(&mut self, from: SocketAddr, rtcp: bool) -> bool {
        let slot = if rtcp {
            &mut self.latched_rtcp
        } else {
            &mut self.latched
        };
        match self.remote.latch {
            Latch::Off => true,
            Latch::Ip(ip) if from.ip() == ip => {
                *slot = Some(from);
                true
            }
            Latch::Ip(_) => false,
            Latch::First => match slot {
                Some(a) => *a == from,
                None => {
                    *slot = Some(from);
                    true
                }
            },
        }
    }

    /// Where RTP or RTCP for this side goes.
    fn destination(&self, rtcp: bool) -> Option<SocketAddr> {
        let signalled = self.remote.addr.map(|(rtp, c)| if rtcp { c } else { rtp });
        if self.remote.latch == Latch::Off {
            return signalled;
        }
        let latched = if rtcp {
            // RTCP not yet seen: multiplexed with RTP if the SDP said so.
            self.latched_rtcp.or_else(|| {
                let (rtp, c) = self.remote.addr?;
                (rtp == c).then_some(self.latched?)
            })
        } else {
            self.latched
        };
        latched.or(signalled)
    }
}

#[derive(Debug)]
struct Shared {
    sides: Mutex<[State; 2]>,
    /// Each side's RTP address, and its interface for the fast path.
    local: [SocketAddr; 2],
    interfaces: [Option<u32>; 2],
    fast: Option<Arc<dyn FastPath>>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, [State; 2]> {
        self.sides.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Brings the fast path's rules in step with the sides.
    fn sync(&self, sides: &mut [State; 2]) {
        let Some(fast) = &self.fast else { return };
        for (ours, theirs) in [(0, 1), (1, 0)] {
            let want = match (
                sides[ours].fast_from(),
                sides[theirs].fast_to(),
                self.interfaces[theirs],
            ) {
                (Some(from), Some(to), Some(interface))
                    if sides[ours].remote.srtp.is_none()
                        && sides[theirs].remote.srtp.is_none()
                        // Not to this relay's own addresses (a call whose
                        // both ends it anchors): the kernel's own traffic
                        // goes by loopback, which the program cannot send
                        // to.
                        && !self.local.iter().any(|l| l.ip() == to.ip())
                        && self.local[ours].is_ipv4() == to.is_ipv4()
                        && self.local[theirs].is_ipv4() == to.is_ipv4() =>
                {
                    Some(Forward {
                        from,
                        source: self.local[theirs],
                        destination: to,
                        interface,
                    })
                }
                _ => None,
            };
            if want == sides[ours].installed {
                continue;
            }
            let to = self.local[ours];
            sides[ours].installed = match want {
                Some(rule) => match fast.set(to, &rule) {
                    Ok(()) => Some(rule),
                    Err(e) => {
                        tracing::warn!(relay = %to, error = %e, "no fast path for a stream");
                        fast.remove(to);
                        None
                    }
                },
                None => {
                    fast.remove(to);
                    None
                }
            };
        }
    }
}

/// One media stream relayed; it stops when dropped.
#[derive(Debug)]
pub struct Relay {
    shared: Arc<Shared>,
    task: JoinHandle<()>,
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
        if let Some(fast) = &self.shared.fast {
            let sides = self.shared.lock();
            for (i, side) in sides.iter().enumerate() {
                if side.installed.is_some() {
                    fast.remove(self.shared.local[i]);
                }
            }
        }
    }
}

impl Relay {
    /// Binds a port pair from each side's pool and starts relaying; in a
    /// Tokio runtime.
    pub fn open(a: &PortPool, a_remote: Remote, b: &PortPool, b_remote: Remote) -> io::Result<Relay> {
        Relay::open_with(a, a_remote, b, b_remote, None)
    }

    /// [`Relay::open`], with a fast path for its settled RTP.
    pub fn open_with(
        a: &PortPool,
        a_remote: Remote,
        b: &PortPool,
        b_remote: Remote,
        fast: Option<Arc<dyn FastPath>>,
    ) -> io::Result<Relay> {
        let (a_rtp, a_rtcp) = a.bind()?;
        let (b_rtp, b_rtcp) = b.bind()?;
        let local = [
            SocketAddr::new(a.ip(), a_rtp.local_addr()?.port()),
            SocketAddr::new(b.ip(), b_rtp.local_addr()?.port()),
        ];
        let shared = Arc::new(Shared {
            sides: Mutex::new([State::new(a_remote), State::new(b_remote)]),
            local,
            interfaces: [a.interface, b.interface],
            fast,
        });
        shared.sync(&mut shared.lock());
        let sockets = [a_rtp, a_rtcp, b_rtp, b_rtcp];
        let task = tokio::spawn(run(shared.clone(), sockets));
        Ok(Relay { shared, task })
    }

    /// A side's RTP address, as its SDP is to give it; RTCP is on the
    /// next port.
    pub fn local(&self, side: Side) -> SocketAddr {
        self.shared.local[side.index()]
    }

    /// A side's new address and gate, from a new offer or answer. What
    /// it latched stays, if it still latches.
    pub fn update(&self, side: Side, remote: Remote) {
        let mut sides = self.shared.lock();
        let state = &mut sides[side.index()];
        if state.remote.latch != remote.latch {
            state.latched = None;
            state.latched_rtcp = None;
        }
        state.set_remote(remote);
        self.shared.sync(&mut sides);
    }

    /// What came from a side, through this relay and its fast path.
    pub fn stats(&self, side: Side) -> Stats {
        let mut stats = self.shared.lock()[side.index()].stats;
        if let Some(fast) = self.shared.fast.as_ref().and_then(|f| f.stats(self.local(side))) {
            stats.rtp_packets += fast.packets;
            stats.rtp_octets += fast.octets;
            stats.fast_packets = fast.packets;
            stats.last = stats.last.max(fast.last);
        }
        stats
    }

    /// Where a side's RTP goes now: latched, or from its SDP.
    pub fn destination(&self, side: Side) -> Option<SocketAddr> {
        self.shared.lock()[side.index()].destination(false)
    }
}

async fn run(shared: Arc<Shared>, sockets: [UdpSocket; 4]) {
    let mut bufs = [[0u8; MTU]; 4];
    loop {
        // A socket's error (an ICMP unreachable reported on the next
        // read, say) leaves the others relaying.
        let [b0, b1, b2, b3] = &mut bufs;
        let (i, n, from) = tokio::select! {
            Ok((n, from)) = sockets[0].recv_from(b0) => (0, n, from),
            Ok((n, from)) = sockets[1].recv_from(b1) => (1, n, from),
            Ok((n, from)) = sockets[2].recv_from(b2) => (2, n, from),
            Ok((n, from)) = sockets[3].recv_from(b3) => (3, n, from),
            else => continue,
        };
        let buf = &bufs[i][..n];
        let (ours, theirs) = if i < 2 { (0, 1) } else { (1, 0) };
        let rtcp = i % 2 == 1 || is_rtcp(buf);
        let out = {
            let mut sides = shared.lock();
            let state = &mut sides[ours];
            // SRTP is authenticated before its source may latch.
            let plain = match &mut state.rx {
                Some(rx) => match if rtcp {
                    rx.unprotect_rtcp(buf)
                } else {
                    rx.unprotect_rtp(buf)
                } {
                    Ok(p) => Some(p),
                    Err(_) => {
                        state.stats.dropped += 1;
                        continue;
                    }
                },
                None => None,
            };
            if !state.admit(from, rtcp) {
                state.stats.dropped += 1;
                continue;
            }
            if rtcp {
                state.stats.rtcp_packets += 1;
            } else {
                state.stats.rtp_packets += 1;
                state.stats.rtp_octets += n as u64;
                state.stats.last = Some(Instant::now());
            }
            // A new source latched, or the first media settled a side.
            shared.sync(&mut sides);
            let other = &mut sides[theirs];
            let to = (rtcp || other.remote.open).then(|| other.destination(rtcp)).flatten();
            // RTCP leaves on the RTP port when it goes to the RTP address.
            let rtp_port = !rtcp || other.destination(false) == to;
            let plain = plain.as_deref().unwrap_or(buf);
            let packet = match &mut other.tx {
                _ if to.is_none() => None,
                Some(tx) if rtcp => tx.protect_rtcp(plain).ok(),
                Some(tx) => tx.protect_rtp(plain).ok(),
                None => Some(plain.to_vec()),
            };
            let out = to.zip(packet).map(|(to, packet)| (to, rtp_port, packet));
            if out.is_none() {
                sides[ours].stats.dropped += 1;
            }
            out
        };
        let Some((to, rtp_port, packet)) = out else { continue };
        let socket = &sockets[2 * theirs + usize::from(!rtp_port)];
        // A lost datagram is media's ordinary loss.
        let _ = socket.send_to(&packet, to).await;
    }
}

/// Gives the `index`th media `rtp` as its address: its `c=` line and
/// port, unless rejected (port 0). Attributes that named other
/// addresses, ICE's and `a=rtcp`, are dropped; the RTCP port is the next
/// one. A session-level `c=` becomes the same address, so that media
/// without their own `c=` do not keep the old one.
pub fn rewrite(sd: &mut SessionDescription, index: usize, rtp: SocketAddr) {
    let session_ip = sd.connection.as_ref().and_then(Connection::ip);
    let Some(media) = sd.media.get_mut(index) else {
        return;
    };
    if media.port == 0 {
        return;
    }
    media.port = rtp.port();
    media.connections = vec![Connection::new(rtp.ip())];
    media.attributes.retain(|a| !REPLACED.contains(&a.name.as_str()));
    if session_ip.is_some() {
        sd.connection = Some(Connection::new(rtp.ip()));
        // Other media that relied on the session-level address keep it.
        if let Some(old) = session_ip {
            for (i, m) in sd.media.iter_mut().enumerate() {
                if i != index && m.connections.is_empty() {
                    m.connections = vec![Connection::new(old)];
                }
            }
        }
    }
    sd.attributes.retain(|a| !REPLACED.contains(&a.name.as_str()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::time::Duration;
    use tokio::time::timeout;

    const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    async fn peer() -> (UdpSocket, SocketAddr) {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a = s.local_addr().unwrap();
        (s, a)
    }

    fn rtp(seq: u8) -> Vec<u8> {
        let mut p = vec![0x80, 0, 0, seq, 0, 0, 0, 0, 1, 2, 3, 4];
        p.extend([0xd5; 160]);
        p
    }

    fn rtcp_bye() -> Vec<u8> {
        vec![0x81, 203, 0, 1, 1, 2, 3, 4]
    }

    async fn recv(s: &UdpSocket) -> Option<(Vec<u8>, SocketAddr)> {
        let mut b = [0u8; MTU];
        let (n, from) = timeout(Duration::from_millis(300), s.recv_from(&mut b))
            .await
            .ok()?
            .ok()?;
        Some((b[..n].to_vec(), from))
    }

    fn pools() -> (PortPool, PortPool) {
        (
            PortPool::new(LOOPBACK, 41000, 41099),
            PortPool::new(LOOPBACK, 41100, 41199),
        )
    }

    fn pair(a: SocketAddr) -> Option<(SocketAddr, SocketAddr)> {
        Some((a, SocketAddr::new(a.ip(), a.port() + 1)))
    }

    #[tokio::test]
    async fn media_both_ways_from_the_relays_ports() {
        let (pa, pb) = pools();
        let (ua, ua_addr) = peer().await;
        let (ub, ub_addr) = peer().await;
        let relay = Relay::open(&pa, Remote::to(pair(ua_addr)), &pb, Remote::to(pair(ub_addr))).unwrap();
        let (la, lb) = (relay.local(Side::A), relay.local(Side::B));
        assert_eq!(la.port() % 2, 0);
        assert_ne!(la.port(), lb.port());

        ua.send_to(&rtp(1), la).await.unwrap();
        let (got, from) = recv(&ub).await.unwrap();
        assert_eq!((got, from), (rtp(1), lb));
        ub.send_to(&rtp(2), lb).await.unwrap();
        assert_eq!(recv(&ua).await.unwrap(), (rtp(2), la));

        let a = relay.stats(Side::A);
        assert_eq!((a.rtp_packets, a.rtp_octets, a.dropped), (1, 172, 0));
        assert!(a.last.is_some());
    }

    #[tokio::test]
    async fn rtcp_multiplexed_on_one_side_and_not_on_the_other() {
        let (pa, pb) = pools();
        let (ua, ua_addr) = peer().await;
        let (ub_rtp, ub_addr) = peer().await;
        let ub_rtcp = UdpSocket::bind(SocketAddr::new(LOOPBACK, 0)).await.unwrap();
        let ub_rtcp_addr = ub_rtcp.local_addr().unwrap();
        // A multiplexes (RTCP at the RTP address); B has its own port.
        let relay = Relay::open(
            &pa,
            Remote::to(Some((ua_addr, ua_addr))),
            &pb,
            Remote::to(Some((ub_addr, ub_rtcp_addr))),
        )
        .unwrap();
        let (la, lb) = (relay.local(Side::A), relay.local(Side::B));

        ua.send_to(&rtcp_bye(), la).await.unwrap();
        let (got, from) = recv(&ub_rtcp).await.unwrap();
        assert_eq!((got, from.port()), (rtcp_bye(), lb.port() + 1));
        assert!(recv(&ub_rtp).await.is_none());

        ub_rtcp
            .send_to(&rtcp_bye(), SocketAddr::new(LOOPBACK, lb.port() + 1))
            .await
            .unwrap();
        assert_eq!(recv(&ua).await.unwrap(), (rtcp_bye(), la));
        assert_eq!(relay.stats(Side::B).rtcp_packets, 1);
    }

    #[tokio::test]
    async fn latching_on_the_signalling_address_finds_a_nated_port() {
        let (pa, pb) = pools();
        // The SDP names a port the NAT did not keep.
        let sdp_addr = SocketAddr::new(LOOPBACK, 9);
        let (ua, _) = peer().await;
        let (ub, ub_addr) = peer().await;
        let relay = Relay::open(
            &pa,
            Remote::to(pair(sdp_addr)).latching(Latch::Ip(LOOPBACK)),
            &pb,
            Remote::to(pair(ub_addr)),
        )
        .unwrap();
        let (la, lb) = (relay.local(Side::A), relay.local(Side::B));
        assert_eq!(relay.destination(Side::A), Some(sdp_addr));

        ua.send_to(&rtp(1), la).await.unwrap();
        recv(&ub).await.unwrap();
        assert_eq!(relay.destination(Side::A), Some(ua.local_addr().unwrap()));
        ub.send_to(&rtp(2), lb).await.unwrap();
        assert_eq!(recv(&ua).await.unwrap().0, rtp(2));

        // The NAT moves A to another port: the relay follows.
        let (moved, moved_addr) = peer().await;
        moved.send_to(&rtp(3), la).await.unwrap();
        recv(&ub).await.unwrap();
        assert_eq!(relay.destination(Side::A), Some(moved_addr));
    }

    #[tokio::test]
    async fn latching_refuses_other_addresses() {
        let (pa, pb) = pools();
        let (ua, _) = peer().await;
        let (ub, ub_addr) = peer().await;
        let relay = Relay::open(
            &pa,
            Remote::to(None).latching(Latch::Ip("192.0.2.1".parse().unwrap())),
            &pb,
            Remote::to(pair(ub_addr)),
        )
        .unwrap();
        ua.send_to(&rtp(1), relay.local(Side::A)).await.unwrap();
        assert!(recv(&ub).await.is_none());
        assert_eq!(relay.stats(Side::A).dropped, 1);

        // First: the first source wins, and others are refused.
        relay.update(Side::A, Remote::to(None).latching(Latch::First));
        ua.send_to(&rtp(2), relay.local(Side::A)).await.unwrap();
        assert_eq!(recv(&ub).await.unwrap().0, rtp(2));
        let (other, _) = peer().await;
        other.send_to(&rtp(3), relay.local(Side::A)).await.unwrap();
        assert!(recv(&ub).await.is_none());
    }

    /// SRTP with side A, plain RTP with side B: each hears the other in
    /// its own terms, and what is not the key's is dropped.
    #[tokio::test]
    async fn srtp_on_one_side() {
        use crate::srtp::{Context, MasterKey, Suite};
        let (pa, pb) = pools();
        let (ua, ua_addr) = peer().await;
        let (ub, ub_addr) = peer().await;
        let (theirs, ours) = (
            MasterKey::random(Suite::AesCm128HmacSha1_80),
            MasterKey::random(Suite::AesCm128HmacSha1_80),
        );
        let relay = Relay::open(
            &pa,
            Remote::to(Some((ua_addr, ua_addr))).secured(Srtp { theirs, ours }),
            &pb,
            Remote::to(Some((ub_addr, ub_addr))),
        )
        .unwrap();
        let (la, lb) = (relay.local(Side::A), relay.local(Side::B));
        let (mut a_tx, mut a_rx) = (Context::new(&theirs), Context::new(&ours));

        ua.send_to(&a_tx.protect_rtp(&rtp(1)).unwrap(), la).await.unwrap();
        assert_eq!(recv(&ub).await.unwrap().0, rtp(1), "decrypted for B");
        ub.send_to(&rtp(2), lb).await.unwrap();
        let (got, _) = recv(&ua).await.unwrap();
        assert_ne!(got, rtp(2));
        assert_eq!(
            a_rx.unprotect_rtp(&got).unwrap(),
            rtp(2),
            "encrypted for A with the relay's key"
        );

        // RTCP both ways too.
        ua.send_to(&a_tx.protect_rtcp(&rtcp_bye()).unwrap(), la).await.unwrap();
        assert_eq!(recv(&ub).await.unwrap().0, rtcp_bye());
        ub.send_to(&rtcp_bye(), lb).await.unwrap();
        assert_eq!(a_rx.unprotect_rtcp(&recv(&ua).await.unwrap().0).unwrap(), rtcp_bye());

        // Plain RTP from A, or SRTP under another key, goes nowhere.
        ua.send_to(&rtp(3), la).await.unwrap();
        let mut stranger = Context::new(&MasterKey::random(Suite::AesCm128HmacSha1_80));
        ua.send_to(&stranger.protect_rtp(&rtp(4)).unwrap(), la).await.unwrap();
        assert!(recv(&ub).await.is_none());
        assert_eq!(relay.stats(Side::A).dropped, 2);
    }

    /// The rules a fast path was given.
    #[derive(Debug, Default)]
    struct Recorder(Mutex<Vec<(SocketAddr, Forward)>>);

    impl FastPath for Recorder {
        fn set(&self, to: SocketAddr, forward: &Forward) -> io::Result<()> {
            self.0.lock().unwrap().push((to, *forward));
            Ok(())
        }
        fn remove(&self, to: SocketAddr) {
            self.0.lock().unwrap().retain(|(t, _)| *t != to);
        }
        fn stats(&self, _: SocketAddr) -> Option<FastStats> {
            None
        }
    }

    #[tokio::test]
    async fn no_fast_path_to_the_relays_own_addresses() {
        let (pa, pb) = pools();
        let (pa, pb) = (pa.on_interface(7), pb.on_interface(7));
        // A's party elsewhere; B's another relay at this one's address.
        let elsewhere: SocketAddr = "127.0.0.2:5000".parse().unwrap();
        let (_ub, ub_addr) = peer().await;
        let recorder = Arc::new(Recorder::default());
        let relay = Relay::open_with(
            &pa,
            Remote::to(pair(elsewhere)),
            &pb,
            Remote::to(pair(ub_addr)),
            Some(recorder.clone()),
        )
        .unwrap();
        let rules = recorder.0.lock().unwrap().clone();
        let keys: Vec<_> = rules.iter().map(|(to, _)| *to).collect();
        assert_eq!(keys, [relay.local(Side::B)], "only what comes to B, for A's party");
        assert_eq!(rules[0].1.destination, elsewhere);
    }

    #[tokio::test]
    async fn a_closed_gate_stops_rtp_but_not_rtcp() {
        let (pa, pb) = pools();
        let (ua, ua_addr) = peer().await;
        let (ub, ub_addr) = peer().await;
        let relay = Relay::open(
            &pa,
            Remote::to(Some((ua_addr, ua_addr))),
            &pb,
            Remote::to(Some((ub_addr, ub_addr))).gate(false),
        )
        .unwrap();
        let la = relay.local(Side::A);
        ua.send_to(&rtp(1), la).await.unwrap();
        assert!(recv(&ub).await.is_none());
        ua.send_to(&rtcp_bye(), la).await.unwrap();
        assert_eq!(recv(&ub).await.unwrap().0, rtcp_bye());

        relay.update(Side::B, Remote::to(Some((ub_addr, ub_addr))));
        ua.send_to(&rtp(2), la).await.unwrap();
        assert_eq!(recv(&ub).await.unwrap().0, rtp(2));
    }

    #[tokio::test]
    async fn ipv4_to_ipv6() {
        let Ok(v6) = UdpSocket::bind("[::1]:0").await else {
            return; // no IPv6 loopback here
        };
        let v6_addr = v6.local_addr().unwrap();
        let pa = PortPool::new(LOOPBACK, 41200, 41299);
        let pb = PortPool::new(v6_addr.ip(), 41300, 41399);
        let (ua, ua_addr) = peer().await;
        let relay = Relay::open(&pa, Remote::to(pair(ua_addr)), &pb, Remote::to(pair(v6_addr))).unwrap();
        ua.send_to(&rtp(1), relay.local(Side::A)).await.unwrap();
        let (got, from) = recv(&v6).await.unwrap();
        assert_eq!((got, from), (rtp(1), relay.local(Side::B)));
        v6.send_to(&rtp(2), relay.local(Side::B)).await.unwrap();
        assert_eq!(recv(&ua).await.unwrap().0, rtp(2));
    }

    #[tokio::test]
    async fn the_pool_skips_ports_in_use_and_runs_out() {
        let pool = PortPool::new(LOOPBACK, 41401, 41404);
        // Rounded up to 41402: one pair, 41402 and 41403; 41404 has no
        // room for its RTCP port.
        assert_eq!(pool.pairs, 1);
        let held = pool.bind().unwrap();
        assert_eq!(held.0.local_addr().unwrap().port(), 41402);
        assert!(pool.bind().is_err());
        drop(held);
        assert!(pool.bind().is_ok());
    }

    #[test]
    fn rewriting_an_offer() {
        let mut sd = SessionDescription::parse(
            "v=0\r\no=- 1 1 IN IP4 10.45.0.2\r\ns=-\r\nc=IN IP4 10.45.0.2\r\nt=0 0\r\na=ice-lite\r\n\
             m=audio 4000 RTP/AVP 0\r\na=rtcp:4001\r\na=candidate:1 1 UDP 1 10.45.0.2 4000 typ host\r\na=sendrecv\r\n\
             m=video 0 RTP/AVP 96\r\n\
             m=audio 5000 RTP/AVP 8\r\n",
        )
        .unwrap();
        rewrite(&mut sd, 0, "10.210.6.30:30000".parse().unwrap());
        let text = sd.to_string();
        assert!(text.contains("\r\nc=IN IP4 10.210.6.30\r\n"), "{text}");
        assert!(
            text.contains("m=audio 30000 RTP/AVP 0\r\nc=IN IP4 10.210.6.30\r\na=sendrecv\r\n"),
            "{text}"
        );
        assert!(!text.contains("candidate") && !text.contains("rtcp") && !text.contains("ice-lite"));
        // The rejected video is left; the other audio keeps the old address.
        assert!(text.contains("m=video 0 RTP/AVP 96\r\n"), "{text}");
        assert!(
            text.contains("m=audio 5000 RTP/AVP 8\r\nc=IN IP4 10.45.0.2\r\n"),
            "{text}"
        );
    }
}
