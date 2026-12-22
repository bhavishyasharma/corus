//! IBCF configuration.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    /// The IBCF's SIP URI, such as `sip:ibcf.ims.example.org:5060`.
    pub name: String,
    pub sip: SipConfig,
    /// The address prefixes of the home network (its trust domain):
    /// requests from them leave through the IBCF (exit point).
    pub home: Vec<String>,
    /// The I-CSCF that requests from other networks go to (entry point,
    /// TS 24.229 §5.10.3.2 step 4): its SIP URI.
    pub icscf: String,
    /// Whether the IBCF stays in the path of the dialogs it passes, so
    /// that its border applies to their later requests too (§5.10.2.2
    /// step 2B, §5.10.3.2 step 2B).
    pub record_route: bool,
    /// The other networks.
    pub peers: Vec<Peer>,
    /// Topology hiding (TS 24.229 §5.10.4), if the home network hides
    /// its topology from its peers.
    pub thig: Option<Thig>,
}

/// Topology hiding: what is hidden, and the key of its tokens.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Thig {
    /// The hiding network's name, such as `ims.example.org`: the domain of
    /// the tokens' hostnames and their `tokenized-by` (§5.10.4.2 steps 4
    /// and 5).
    pub network: String,
    /// The domains whose hosts are hidden, with their subdomains, besides
    /// the `home` addresses.
    #[serde(default)]
    pub domains: Vec<String>,
    /// The AES-256 key of the tokens: 64 hexadecimal digits. Every IBCF
    /// of the network that reads another's tokens has the same.
    pub key: String,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            name: "sip:ibcf.ims.example.org:5060".into(),
            sip: SipConfig::default(),
            home: Vec::new(),
            icscf: "sip:icscf.ims.example.org:5060".into(),
            record_route: true,
            peers: Vec::new(),
            thig: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SipConfig {
    /// The UDP and TCP address to listen on.
    pub bind: SocketAddr,
    /// Other `host[:port]`s that name this IBCF.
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

/// Another network the IBCF borders on: a SIP trunk or another IMS.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Peer {
    /// A name for logs.
    pub name: String,
    /// Its entry point's SIP URI: where requests for it go.
    pub uri: String,
    /// The address prefixes its requests come from.
    pub addresses: Vec<String>,
    /// The numbers it takes: prefixes, as the BGCF's routes
    /// ([`corus_cscf::routing`]).
    #[serde(default)]
    pub numbers: Vec<String>,
    /// The domains it takes, with their subdomains.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Whether it is in the home network's trust domain (TS 24.229
    /// §4.4, TS 33.210): if not, the headers only the trust domain may
    /// assert are removed from what it sends and from what goes to it.
    #[serde(default)]
    pub trusted: bool,
    /// Headers removed from everything to and from it (screening,
    /// §5.10.6.2).
    #[serde(default)]
    pub screen: Vec<String>,
}

/// Headers screening may not remove (§5.10.6.2): authentication and
/// registration need them.
pub const NOT_SCREENED: &[&str] = &["Authorization", "WWW-Authenticate", "Path", "Service-Route"];

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }

    /// What is wrong with this configuration, if anything.
    pub fn check(&self) -> Result<(), String> {
        if !matches!(corus_sip::Uri::parse(&self.icscf), Ok(corus_sip::Uri::Sip(_))) {
            return Err(format!("icscf: {} is not a SIP URI", self.icscf));
        }
        corus_cscf::trust::TrustDomain::parse(&self.home).map_err(|e| format!("home: {e}"))?;
        for (i, p) in self.peers.iter().enumerate() {
            if !matches!(corus_sip::Uri::parse(&p.uri), Ok(corus_sip::Uri::Sip(_))) {
                return Err(format!("peers[{i}].uri: {} is not a SIP URI", p.uri));
            }
            if p.addresses.is_empty() {
                return Err(format!("peers[{i}].addresses: where its requests come from is needed"));
            }
            corus_cscf::trust::TrustDomain::parse(&p.addresses).map_err(|e| format!("peers[{i}].addresses: {e}"))?;
            if let Some(h) = p
                .screen
                .iter()
                .find(|h| NOT_SCREENED.iter().any(|n| n.eq_ignore_ascii_case(h)))
            {
                return Err(format!(
                    "peers[{i}].screen: {h} may not be screened (TS 24.229 §5.10.6.2)"
                ));
            }
        }
        if let Some(thig) = &self.thig {
            crate::thig::Thig::new(thig).map_err(|e| format!("thig: {e}"))?;
        }
        Ok(())
    }
}
