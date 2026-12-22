//! I-CSCF configuration.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use corus_sbi::nrf::NrfConfig;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    /// The I-CSCF's SIP URI, such as `sip:icscf.ims.example.org:4060`.
    pub name: String,
    pub sip: SipConfig,
    /// The NRF to register with and discover the HSS through.
    pub nrf: Option<NrfConfig>,
    pub hss: HssConfig,
    /// The home network domains whose users this I-CSCF serves.
    pub domains: Vec<String>,
    /// The S-CSCFs it may choose by capability, when the HSS names
    /// capabilities rather than S-CSCFs (TS 29.562
    /// `ScscfCapabilityList`).
    pub scscfs: Vec<KnownScscf>,
    /// Where a request to a tel URI the HSS does not know goes: a BGCF's
    /// SIP URI (TS 24.229 §5.3.2.1, the local option to attempt
    /// routeing). If unset, it is answered 404.
    pub bgcf: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            name: "sip:icscf.ims.example.org:4060".into(),
            sip: SipConfig::default(),
            nrf: None,
            hss: HssConfig::default(),
            domains: Vec::new(),
            scscfs: Vec::new(),
            bgcf: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SipConfig {
    /// The UDP and TCP address to listen on.
    pub bind: SocketAddr,
    /// Other `host[:port]`s that name this I-CSCF.
    pub aliases: Vec<String>,
    /// Static host entries for SIP names, for labs without DNS.
    pub hosts: HashMap<String, Vec<IpAddr>>,
}

impl Default for SipConfig {
    fn default() -> Self {
        SipConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 4060)),
            aliases: Vec::new(),
            hosts: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct HssConfig {
    /// A fixed HSS apiRoot. If unset, the HSS serving the user is
    /// discovered through the NRF by the user's identity.
    pub api_root: Option<String>,
}

/// An S-CSCF and the capabilities it has (operator-defined numbers, TS
/// 29.562 `ScscfCapabilityList`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct KnownScscf {
    /// Its name, a SIP URI.
    pub name: String,
    pub capabilities: Vec<i64>,
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }
}
