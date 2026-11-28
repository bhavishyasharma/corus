//! UDM configuration, read from a TOML file.

use std::net::SocketAddr;

use corus_sbi::nrf::NrfConfig;
use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub sbi: SbiConfig,
    /// The NRF to register with and discover the UDR through.
    pub nrf: Option<NrfConfig>,
    pub udr: UdrConfig,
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
            bind: SocketAddr::from(([127, 0, 0, 1], 7779)),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct UdrConfig {
    /// A fixed UDR apiRoot, such as `http://127.0.0.1:7780`. If unset, the
    /// UDR is discovered through the NRF.
    pub api_root: Option<String>,
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }
}
