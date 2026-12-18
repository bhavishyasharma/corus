//! The next hop of a URI (RFC 3263), with static host entries.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

use corus_sip::resolve::{Dns, Naptr, Srv, SystemDns, resolve};
use corus_sip::{Peer, SipUri};

/// Finds the peers for a SIP URI: RFC 3263 over the host's DNS, with
/// static entries for names a lab has no DNS for. A static name has no
/// NAPTR or SRV records, so it is reached at the URI's port, or the
/// transport's default port.
#[derive(Debug, Clone, Default)]
pub struct Locator {
    hosts: HashMap<String, Vec<IpAddr>>,
    system: Option<SystemDns>,
    pinned: Arc<OnceLock<Pinned>>,
}

/// Peers a TU fixes for some URIs, ahead of resolution: the P-CSCF's UEs
/// behind security associations, reached from a protected port.
pub type PinFn = dyn Fn(&SipUri) -> Option<Peer> + Send + Sync;

#[derive(Clone)]
struct Pinned(Arc<PinFn>);

impl std::fmt::Debug for Pinned {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pinned")
    }
}

impl Locator {
    /// Static entries over the host's DNS; static entries alone if the
    /// host has no usable DNS configuration.
    pub fn new(hosts: HashMap<String, Vec<IpAddr>>) -> Locator {
        let system = match SystemDns::new() {
            Ok(dns) => Some(dns),
            Err(e) => {
                tracing::warn!(error = %e, "no DNS: SIP peers come from static entries only");
                None
            }
        };
        Locator {
            hosts: normalise(hosts),
            system,
            pinned: Arc::default(),
        }
    }

    /// Static entries, without DNS.
    pub fn static_only(hosts: HashMap<String, Vec<IpAddr>>) -> Locator {
        Locator {
            hosts: normalise(hosts),
            system: None,
            pinned: Arc::default(),
        }
    }

    /// Fixes the peer of the URIs `pin` answers for; once.
    pub fn pin(&self, pin: Arc<PinFn>) {
        let _ = self.pinned.set(Pinned(pin));
    }

    /// The peers to try for `uri`, in order.
    pub async fn locate(&self, uri: &SipUri) -> io::Result<Vec<Peer>> {
        if let Some(Pinned(pin)) = self.pinned.get()
            && let Some(peer) = pin(uri)
        {
            return Ok(vec![peer]);
        }
        resolve(self, uri).await
    }
}

fn normalise(hosts: HashMap<String, Vec<IpAddr>>) -> HashMap<String, Vec<IpAddr>> {
    hosts
        .into_iter()
        .map(|(name, addrs)| (name.trim_end_matches('.').to_ascii_lowercase(), addrs))
        .collect()
}

impl Dns for Locator {
    async fn naptr(&self, name: &str) -> io::Result<Vec<Naptr>> {
        match &self.system {
            Some(dns) if !self.hosts.contains_key(name) => dns.naptr(name).await,
            _ => Ok(Vec::new()),
        }
    }

    async fn srv(&self, name: &str) -> io::Result<Vec<Srv>> {
        // An SRV name of a static host (`_sip._udp.host`) has no records.
        let host = name.splitn(3, '.').nth(2).unwrap_or_default();
        match &self.system {
            Some(dns) if !self.hosts.contains_key(host) => dns.srv(name).await,
            _ => Ok(Vec::new()),
        }
    }

    async fn ip(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        if let Some(addrs) = self.hosts.get(name) {
            return Ok(addrs.clone());
        }
        match &self.system {
            Some(dns) => dns.ip(name).await,
            None => Ok(Vec::new()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use corus_sip::{Transport, Uri};

    fn sip(s: &str) -> SipUri {
        Uri::parse(s).unwrap().as_sip().unwrap().clone()
    }

    #[tokio::test]
    async fn static_hosts_and_literals() {
        let l = Locator::static_only(HashMap::from([(
            "SCSCF.ims.example.".to_owned(),
            vec!["127.0.0.2".parse().unwrap()],
        )]));
        let p = l
            .locate(&sip("sip:scscf.ims.example:6060;transport=tcp"))
            .await
            .unwrap();
        assert_eq!(p, [Peer::tcp("127.0.0.2:6060".parse().unwrap())]);
        let p = l.locate(&sip("sip:scscf.ims.example")).await.unwrap();
        assert_eq!(p[0].addr, "127.0.0.2:5060".parse().unwrap());
        let p = l.locate(&sip("sip:192.0.2.1:5070")).await.unwrap();
        assert_eq!((p[0].transport, p[0].addr.port()), (Transport::Udp, 5070));
        assert!(l.locate(&sip("sip:unknown.example")).await.unwrap().is_empty());
    }
}
