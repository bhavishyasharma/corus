//! Finding where to send a request: RFC 3263 §4, over DNS NAPTR, SRV and
//! A/AAAA records.
//!
//! [`resolve`] turns a SIP or SIPS URI into the peers to try, in order.
//! A TLS peer carries the URI's domain as the name its certificate must
//! hold (RFC 5922 §4), not the SRV target. The lookups go through the
//! [`Dns`] trait; [`SystemDns`] answers them with the host's resolver
//! configuration.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};

use crate::transport::{Peer, Transport};
use crate::uri::{Host, SipUri};

/// A NAPTR record (RFC 3403), as far as RFC 3263 reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Naptr {
    pub order: u16,
    pub preference: u16,
    pub flags: String,
    pub service: String,
    pub replacement: String,
}

/// An SRV record (RFC 2782).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Srv {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    pub target: String,
}

/// The DNS lookups RFC 3263 makes. A name without records answers an empty
/// list; an error is a failed lookup.
pub trait Dns: Send + Sync {
    fn naptr(&self, name: &str) -> impl Future<Output = io::Result<Vec<Naptr>>> + Send;
    fn srv(&self, name: &str) -> impl Future<Output = io::Result<Vec<Srv>>> + Send;
    /// A and AAAA records.
    fn ip(&self, name: &str) -> impl Future<Output = io::Result<Vec<IpAddr>>> + Send;
}

/// The transports a client supports, for choosing among NAPTR and SRV
/// records.
fn supported(secure: bool) -> &'static [(Transport, &'static str, &'static str)] {
    // (transport, NAPTR service, SRV prefix), most preferred first when
    // the domain has no NAPTR records (§4.1).
    if secure {
        &[(Transport::Tls, "SIPS+D2T", "_sips._tcp.")]
    } else {
        &[
            (Transport::Tls, "SIPS+D2T", "_sips._tcp."),
            (Transport::Tcp, "SIP+D2T", "_sip._tcp."),
            (Transport::Udp, "SIP+D2U", "_sip._udp."),
        ]
    }
}

/// The peers to try for `uri`, in order (RFC 3263 §4). Empty when DNS has
/// nothing for it.
pub async fn resolve(dns: &impl Dns, uri: &SipUri) -> io::Result<Vec<Peer>> {
    // §4: the target is maddr if present, else the host.
    let maddr = uri.params.value("maddr");
    let host = match maddr {
        Some(m) => crate::uri::host_port(m)
            .map(|(h, _)| h)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "maddr"))?,
        None => uri.host.clone(),
    };
    let transport = match uri.params.value("transport") {
        // §4.1: sips with transport=tcp is TLS.
        Some(t) if uri.secure && t.eq_ignore_ascii_case("tcp") => Some(Transport::Tls),
        Some(t) => Some(
            Transport::parse(t).ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, format!("transport {t}")))?,
        ),
        None => None,
    };
    // §4.1: a numeric address or an explicit port fixes the transport.
    let fallback = if uri.secure { Transport::Tls } else { Transport::Udp };

    let name = match &host {
        Host::V4(a) => return Ok(vec![numeric(IpAddr::V4(*a), uri, transport.unwrap_or(fallback))]),
        Host::V6(a) => return Ok(vec![numeric(IpAddr::V6(*a), uri, transport.unwrap_or(fallback))]),
        Host::Name(n) => n.trim_end_matches('.').to_ascii_lowercase(),
    };
    // The identity a TLS server must prove (RFC 5922 §4).
    let domain = uri.host.to_string();

    if let Some(port) = uri.port {
        let t = transport.unwrap_or(fallback);
        return addresses(dns, &name, port, t, &domain).await;
    }

    // §4.1 and §4.2: NAPTR, then SRV, then A/AAAA.
    let mut targets = Vec::new(); // (transport, SRV name)
    if transport.is_none() {
        let mut naptrs: Vec<Naptr> = dns.naptr(&name).await.unwrap_or_default();
        naptrs.sort_by_key(|n| (n.order, n.preference));
        for n in naptrs {
            if !n.flags.eq_ignore_ascii_case("s") {
                continue;
            }
            if let Some((t, _, _)) = supported(uri.secure)
                .iter()
                .find(|(_, service, _)| n.service.eq_ignore_ascii_case(service))
            {
                targets.push((*t, n.replacement.trim_end_matches('.').to_owned()));
            }
        }
    }
    if targets.is_empty() {
        for (t, _, prefix) in supported(uri.secure) {
            if transport.is_none_or(|x| x == *t) {
                targets.push((*t, format!("{prefix}{name}")));
            }
        }
    }

    let mut peers = Vec::new();
    for (t, srv_name) in &targets {
        let mut records = dns.srv(srv_name).await.unwrap_or_default();
        // "." as the only target: the service is not offered (RFC 2782).
        records.retain(|r| r.target != "." && !r.target.is_empty());
        for r in order_srv(records) {
            let target = r.target.trim_end_matches('.');
            peers.extend(addresses(dns, target, r.port, *t, &domain).await.unwrap_or_default());
        }
        // The first transport with records is the one used (§4.1); its
        // SRV targets and addresses are the failover list (§4.3).
        if !peers.is_empty() {
            break;
        }
    }
    if peers.is_empty() {
        // §4.2: no SRV records; A/AAAA on the name, at the default port.
        let t = transport.unwrap_or(fallback);
        peers = addresses(dns, &name, t.default_port(), t, &domain).await?;
    }
    Ok(peers)
}

fn numeric(ip: IpAddr, uri: &SipUri, transport: Transport) -> Peer {
    let addr = SocketAddr::new(ip, uri.port.unwrap_or(transport.default_port()));
    Peer::new(transport, addr)
}

async fn addresses(dns: &impl Dns, name: &str, port: u16, transport: Transport, domain: &str) -> io::Result<Vec<Peer>> {
    Ok(dns
        .ip(name)
        .await?
        .into_iter()
        .map(|ip| {
            let addr = SocketAddr::new(ip, port);
            match transport {
                Transport::Tls => Peer::tls(addr, domain),
                t => Peer::new(t, addr),
            }
        })
        .collect())
}

/// SRV records in the order to try them: by priority, and within one
/// priority by the weighted random choice of RFC 2782.
fn order_srv(mut records: Vec<Srv>) -> Vec<Srv> {
    records.sort_by_key(|r| (r.priority, r.weight));
    let mut ordered = Vec::with_capacity(records.len());
    while !records.is_empty() {
        let priority = records[0].priority;
        let end = records.iter().take_while(|r| r.priority == priority).count();
        let mut group: Vec<Srv> = records.drain(..end).collect();
        while !group.is_empty() {
            let total: u32 = group.iter().map(|r| u32::from(r.weight)).sum();
            let pick = if total == 0 {
                0
            } else {
                let roll = random_u32() % (total + 1);
                let mut sum = 0;
                group
                    .iter()
                    .position(|r| {
                        sum += u32::from(r.weight);
                        sum >= roll
                    })
                    .unwrap_or(0)
            };
            ordered.push(group.remove(pick));
        }
    }
    ordered
}

fn random_u32() -> u32 {
    let mut b = [0u8; 4];
    getrandom::fill(&mut b).expect("random");
    u32::from_le_bytes(b)
}

/// DNS through hickory-resolver, configured from the host (resolv.conf).
#[derive(Debug, Clone)]
pub struct SystemDns(hickory_resolver::TokioResolver);

impl SystemDns {
    pub fn new() -> io::Result<SystemDns> {
        let resolver = hickory_resolver::TokioResolver::builder_tokio()
            .and_then(|b| b.build())
            .map_err(io::Error::other)?;
        Ok(SystemDns(resolver))
    }
}

/// An empty answer for a name without records; an error otherwise.
fn records<T>(
    result: Result<hickory_resolver::lookup::Lookup, hickory_resolver::net::NetError>,
    pick: impl Fn(&hickory_resolver::proto::rr::RData) -> Option<T>,
) -> io::Result<Vec<T>> {
    match result {
        Ok(lookup) => Ok(lookup.answers().iter().filter_map(|r| pick(&r.data)).collect()),
        Err(e) if e.is_no_records_found() || e.is_nx_domain() => Ok(Vec::new()),
        Err(e) => Err(io::Error::other(e)),
    }
}

fn name(n: &hickory_resolver::proto::rr::Name) -> String {
    n.to_ascii().trim_end_matches('.').to_owned()
}

impl Dns for SystemDns {
    async fn naptr(&self, query: &str) -> io::Result<Vec<Naptr>> {
        use hickory_resolver::proto::rr::{RData, RecordType};
        let result = self.0.lookup(fqdn(query), RecordType::NAPTR).await;
        records(result, |d| match d {
            RData::NAPTR(n) => Some(Naptr {
                order: n.order,
                preference: n.preference,
                flags: String::from_utf8_lossy(&n.flags).into_owned(),
                service: String::from_utf8_lossy(&n.services).into_owned(),
                replacement: name(&n.replacement),
            }),
            _ => None,
        })
    }

    async fn srv(&self, query: &str) -> io::Result<Vec<Srv>> {
        use hickory_resolver::proto::rr::{RData, RecordType};
        let result = self.0.lookup(fqdn(query), RecordType::SRV).await;
        records(result, |d| match d {
            RData::SRV(s) => Some(Srv {
                priority: s.priority,
                weight: s.weight,
                port: s.port,
                target: name(&s.target),
            }),
            _ => None,
        })
    }

    async fn ip(&self, query: &str) -> io::Result<Vec<IpAddr>> {
        match self.0.lookup_ip(fqdn(query)).await {
            Ok(lookup) => Ok(lookup.iter().collect()),
            Err(e) if e.is_no_records_found() || e.is_nx_domain() => Ok(Vec::new()),
            Err(e) => Err(io::Error::other(e)),
        }
    }
}

/// Names in SIP URIs are absolute; asking for them as such skips the
/// search list.
fn fqdn(name: &str) -> String {
    format!("{}.", name.trim_end_matches('.'))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::uri::Uri;

    #[derive(Default)]
    struct FakeDns {
        naptr: HashMap<&'static str, Vec<Naptr>>,
        srv: HashMap<&'static str, Vec<Srv>>,
        ip: HashMap<&'static str, Vec<IpAddr>>,
    }

    impl Dns for FakeDns {
        async fn naptr(&self, name: &str) -> io::Result<Vec<Naptr>> {
            Ok(self.naptr.get(name).cloned().unwrap_or_default())
        }
        async fn srv(&self, name: &str) -> io::Result<Vec<Srv>> {
            Ok(self.srv.get(name).cloned().unwrap_or_default())
        }
        async fn ip(&self, name: &str) -> io::Result<Vec<IpAddr>> {
            Ok(self.ip.get(name).cloned().unwrap_or_default())
        }
    }

    fn naptr(order: u16, pref: u16, service: &str, replacement: &str) -> Naptr {
        Naptr {
            order,
            preference: pref,
            flags: "s".into(),
            service: service.into(),
            replacement: replacement.into(),
        }
    }

    fn srv(priority: u16, port: u16, target: &str) -> Srv {
        Srv {
            priority,
            weight: 0,
            port,
            target: target.into(),
        }
    }

    fn uri(s: &str) -> SipUri {
        match Uri::parse(s).unwrap() {
            Uri::Sip(u) => u,
            _ => unreachable!(),
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// The example of RFC 3263 §4.1 and §4.2.
    fn example() -> FakeDns {
        let mut dns = FakeDns::default();
        dns.naptr.insert(
            "example.com",
            vec![
                naptr(50, 50, "SIPS+D2T", "_sips._tcp.example.com"),
                naptr(90, 50, "SIP+D2T", "_sip._tcp.example.com"),
                naptr(100, 50, "SIP+D2U", "_sip._udp.example.com"),
            ],
        );
        dns.srv
            .insert("_sips._tcp.example.com", vec![srv(0, 5061, "server1.example.com")]);
        dns.srv.insert(
            "_sip._tcp.example.com",
            vec![srv(1, 5060, "server2.example.com"), srv(0, 5060, "server1.example.com")],
        );
        dns.ip.insert("server1.example.com", vec![ip("192.0.2.1")]);
        dns.ip.insert("server2.example.com", vec![ip("192.0.2.2")]);
        dns
    }

    #[tokio::test]
    async fn naptr_order_picks_the_transport_and_srv_priority_the_order() {
        let peers = resolve(&example(), &uri("sip:alice@example.com")).await.unwrap();
        // SIPS+D2T has the lowest NAPTR order.
        assert_eq!(peers, vec![Peer::tls("192.0.2.1:5061".parse().unwrap(), "example.com")]);

        // Without TLS records, SIP+D2T is next, its targets by SRV
        // priority; _sip._udp has no SRV records.
        let mut dns = example();
        dns.srv.remove("_sips._tcp.example.com");
        let peers = resolve(&dns, &uri("sip:alice@example.com")).await.unwrap();
        assert_eq!(
            peers,
            vec![
                Peer::tcp("192.0.2.1:5060".parse().unwrap()),
                Peer::tcp("192.0.2.2:5060".parse().unwrap()),
            ]
        );
    }

    #[tokio::test]
    async fn sips_uses_only_tls() {
        let peers = resolve(&example(), &uri("sips:alice@example.com")).await.unwrap();
        assert_eq!(peers, vec![Peer::tls("192.0.2.1:5061".parse().unwrap(), "example.com")]);
    }

    #[tokio::test]
    async fn transport_parameter_skips_naptr() {
        let peers = resolve(&example(), &uri("sip:example.com;transport=tcp"))
            .await
            .unwrap();
        assert_eq!(
            peers,
            vec![
                Peer::tcp("192.0.2.1:5060".parse().unwrap()),
                Peer::tcp("192.0.2.2:5060".parse().unwrap())
            ]
        );
    }

    #[tokio::test]
    async fn srv_without_naptr_prefers_tls_then_tcp_then_udp() {
        let mut dns = FakeDns::default();
        dns.srv.insert("_sip._udp.ims.test", vec![srv(0, 5060, "u.ims.test")]);
        dns.srv.insert("_sip._tcp.ims.test", vec![srv(0, 5070, "t.ims.test")]);
        dns.ip.insert("u.ims.test", vec![ip("10.0.0.1")]);
        dns.ip.insert("t.ims.test", vec![ip("10.0.0.2")]);
        let peers = resolve(&dns, &uri("sip:ims.test")).await.unwrap();
        assert_eq!(peers, vec![Peer::tcp("10.0.0.2:5070".parse().unwrap())]);
    }

    #[tokio::test]
    async fn no_srv_falls_back_to_addresses() {
        let mut dns = FakeDns::default();
        dns.ip.insert("pcscf.ims.test", vec![ip("10.0.0.5"), ip("2001:db8::5")]);
        let peers = resolve(&dns, &uri("sip:pcscf.ims.test")).await.unwrap();
        assert_eq!(
            peers,
            vec![
                Peer::udp("10.0.0.5:5060".parse().unwrap()),
                Peer::udp("[2001:db8::5]:5060".parse().unwrap())
            ]
        );
        let peers = resolve(&dns, &uri("sips:pcscf.ims.test")).await.unwrap();
        assert_eq!(peers[0], Peer::tls("10.0.0.5:5061".parse().unwrap(), "pcscf.ims.test"));
    }

    #[tokio::test]
    async fn explicit_port_skips_naptr_and_srv() {
        let mut dns = example();
        dns.ip.insert("example.com", vec![ip("192.0.2.9")]);
        let peers = resolve(&dns, &uri("sip:example.com:5080")).await.unwrap();
        assert_eq!(peers, vec![Peer::udp("192.0.2.9:5080".parse().unwrap())]);
    }

    #[tokio::test]
    async fn numeric_hosts_and_maddr() {
        let dns = FakeDns::default();
        assert_eq!(
            resolve(&dns, &uri("sip:192.0.2.4")).await.unwrap(),
            vec![Peer::udp("192.0.2.4:5060".parse().unwrap())]
        );
        assert_eq!(
            resolve(&dns, &uri("sips:[2001:db8::1]:5071")).await.unwrap(),
            vec![Peer::new(Transport::Tls, "[2001:db8::1]:5071".parse().unwrap())]
        );
        assert_eq!(
            resolve(&dns, &uri("sip:bob@example.com;maddr=192.0.2.7;transport=tcp"))
                .await
                .unwrap(),
            vec![Peer::tcp("192.0.2.7:5060".parse().unwrap())]
        );
    }

    #[test]
    fn srv_weights_order_within_a_priority() {
        let records = vec![
            Srv {
                priority: 1,
                weight: 0,
                port: 1,
                target: "c".into(),
            },
            Srv {
                priority: 0,
                weight: 10,
                port: 1,
                target: "a".into(),
            },
            Srv {
                priority: 0,
                weight: 90,
                port: 1,
                target: "b".into(),
            },
        ];
        let mut b_first = 0;
        for _ in 0..1000 {
            let order: Vec<_> = order_srv(records.clone()).into_iter().map(|r| r.target).collect();
            assert_eq!(order[2], "c", "lower priority last");
            if order[0] == "b" {
                b_first += 1;
            }
        }
        assert!((800..=980).contains(&b_first), "b first {b_first} times in 1000");
    }
}
