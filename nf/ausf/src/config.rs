//! AUSF configuration, read from a TOML file.

use std::net::SocketAddr;

use corus_sbi::nrf::NrfConfig;
use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub sbi: SbiConfig,
    /// The NRF to register with and discover the UDM through.
    pub nrf: Option<NrfConfig>,
    pub udm: UdmConfig,
    pub aanf: AanfConfig,
    /// The home network, named in A-KIDs; if unset, the serving network's.
    pub home_network: Option<HomeNetwork>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SbiConfig {
    /// Address to listen on.
    pub bind: SocketAddr,
}

impl Default for SbiConfig {
    fn default() -> Self {
        SbiConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 7778)),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct UdmConfig {
    /// A fixed UDM apiRoot, such as `http://127.0.0.1:7779`. If unset, the
    /// UDM is discovered through the NRF.
    pub api_root: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct AanfConfig {
    /// A fixed AAnF apiRoot. If unset, the AAnF is discovered through the
    /// NRF.
    pub api_root: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct HomeNetwork {
    pub mcc: String,
    pub mnc: String,
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }
}
