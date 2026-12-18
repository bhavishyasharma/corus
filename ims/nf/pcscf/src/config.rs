//! P-CSCF configuration.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use corus_sbi::nrf::NrfConfig;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    /// The P-CSCF's SIP URI, such as `sip:pcscf.ims.example.org:5060`: in
    /// Path and Record-Route.
    pub name: String,
    pub sip: SipConfig,
    /// The NRF to register with.
    pub nrf: Option<NrfConfig>,
    /// The home network's entry point, an I-CSCF's SIP URI. If unset,
    /// REGISTERs go to the home domain of their Request-URI by RFC 3263.
    pub icscf: Option<String>,
    /// This network's identifier for P-Visited-Network-ID (TS 24.229
    /// §5.2.2.1), such as `ims.mnc001.mcc001.3gppnetwork.org`.
    pub visited_network_id: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            name: "sip:pcscf.ims.example.org:5060".into(),
            sip: SipConfig::default(),
            nrf: None,
            icscf: None,
            visited_network_id: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SipConfig {
    /// The UDP and TCP address to listen on.
    pub bind: SocketAddr,
    /// Other `host[:port]`s that name this P-CSCF.
    pub aliases: Vec<String>,
    /// The trust domain (TS 24.229 §4.4): the other CSCFs and IMS nodes,
    /// as address prefixes. Requests from outside it that do not come
    /// from a registered UE are refused, except REGISTER.
    pub trusted: Vec<String>,
    /// Static host entries for SIP names, for labs without DNS.
    pub hosts: HashMap<String, Vec<IpAddr>>,
}

impl Default for SipConfig {
    fn default() -> Self {
        SipConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 5060)),
            aliases: Vec::new(),
            trusted: Vec::new(),
            hosts: HashMap::new(),
        }
    }
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }
}
