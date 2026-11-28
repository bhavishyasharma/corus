//! UDM configuration, read from a TOML file.

use std::net::SocketAddr;

use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub sbi: SbiConfig,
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

/// The UDR this UDM uses. (Discovery through the NRF is still to come.)
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct UdrConfig {
    /// The UDR's apiRoot, such as `http://127.0.0.1:7780`.
    pub api_root: String,
}

impl Default for UdrConfig {
    fn default() -> Self {
        UdrConfig {
            api_root: "http://127.0.0.1:7780".into(),
        }
    }
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }
}
