//! MMTel AS configuration.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use corus_sbi::nrf::NrfConfig;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    /// The AS's SIP URI, as the iFCs name it (`asUri`), such as
    /// `sip:mmtel.ims.example.org:7060`.
    pub name: String,
    pub sip: SipConfig,
    /// The SBI server, for the HSS's notifications.
    pub sbi: SbiConfig,
    /// The NRF to register with and discover the HSS through.
    pub nrf: Option<NrfConfig>,
    pub hss: HssConfig,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            name: "sip:mmtel.ims.example.org:7060".into(),
            sip: SipConfig::default(),
            sbi: SbiConfig::default(),
            nrf: None,
            hss: HssConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SipConfig {
    /// The UDP and TCP address to listen on.
    pub bind: SocketAddr,
    /// Other `host[:port]`s that name this AS.
    pub aliases: Vec<String>,
    /// The S-CSCFs that may send requests, as address prefixes. Empty:
    /// any.
    pub trusted: Vec<String>,
    /// Static host entries for SIP names, for labs without DNS.
    pub hosts: HashMap<String, Vec<IpAddr>>,
}

impl Default for SipConfig {
    fn default() -> Self {
        SipConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 7060)),
            aliases: Vec::new(),
            trusted: Vec::new(),
            hosts: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SbiConfig {
    pub bind: SocketAddr,
}

impl Default for SbiConfig {
    fn default() -> Self {
        SbiConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 7796)),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct HssConfig {
    /// A fixed HSS apiRoot. If unset, the HSS serving the user is
    /// discovered through the NRF by the user's identity.
    pub api_root: Option<String>,
    /// The service indication the users' service settings are kept under
    /// as repository data.
    pub service_indication: String,
}

impl Default for HssConfig {
    fn default() -> Self {
        HssConfig {
            api_root: None,
            service_indication: crate::services::SERVICE_INDICATION.into(),
        }
    }
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }
}
