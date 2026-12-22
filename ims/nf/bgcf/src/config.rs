//! BGCF configuration.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    /// The BGCF's SIP URI, such as `sip:bgcf.ims.example.org:5060`.
    pub name: String,
    pub sip: SipConfig,
    /// Where requests go ([`crate::route`]).
    pub routes: Vec<Route>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            name: "sip:bgcf.ims.example.org:5060".into(),
            sip: SipConfig::default(),
            routes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SipConfig {
    /// The UDP and TCP address to listen on.
    pub bind: SocketAddr,
    /// Other `host[:port]`s that name this BGCF.
    pub aliases: Vec<String>,
    /// Static host entries for SIP names, for labs without DNS.
    pub hosts: HashMap<String, Vec<IpAddr>>,
}

impl Default for SipConfig {
    fn default() -> Self {
        SipConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 5060)),
            aliases: Vec::new(),
            hosts: HashMap::new(),
        }
    }
}

/// One routing rule: the requests it takes and the next hop they go to.
/// The BGCF decides by its own data (TS 24.229 §5.6.2 NOTE 1).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Route {
    /// Number prefixes, matched against the number of a tel URI or of a
    /// SIP URI with `user=phone`, visual separators removed (RFC 3966):
    /// with `+` against international numbers, such as `+44`; without,
    /// against local numbers, such as `116` for service numbers. A local
    /// number takes no route but these (§5.6.2).
    #[serde(default)]
    pub numbers: Vec<String>,
    /// Domains, matched against the host of other SIP URIs: a domain and
    /// its subdomains.
    #[serde(default)]
    pub domains: Vec<String>,
    /// The next hop's SIP URI. The request goes to it with the
    /// Request-URI unchanged.
    pub next_hop: String,
    /// What the next hop is (§5.6.2).
    pub kind: NextHop,
}

/// The next hops §5.6.2 lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NextHop {
    /// An IBCF of this network, towards another network.
    Ibcf,
    /// A BGCF of another network, or another of this network.
    Bgcf,
    /// An I-CSCF of another network.
    Icscf,
    /// An MGCF of this network, towards the CS domain or the PSTN.
    Mgcf,
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }
}
