//! UDSF configuration, read from a TOML file: where it serves, and the NRF.

use std::net::SocketAddr;

use corus_sbi::nrf::NrfConfig;
use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub sbi: SbiConfig,
    /// The NRF to register with.
    pub nrf: Option<NrfConfig>,
    /// Where Records are kept.
    pub store: crate::store::StoreConfig,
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
            bind: SocketAddr::from(([127, 0, 0, 1], 7789)),
        }
    }
}

impl Config {
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        Ok(toml::from_str(text)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses() {
        let c = Config::from_toml("[sbi]\nbind = \"127.0.0.1:7000\"").unwrap();
        assert_eq!(c.sbi.bind.port(), 7000);
        assert!(Config::from_toml("bindings = 1").is_err());
        let c = Config::from_toml("[store]\nkind = \"postgres\"\nurl = \"postgres://corus@localhost/corus\"").unwrap();
        assert!(matches!(
            c.store,
            crate::store::StoreConfig::Postgres { ref schema, max_connections: 10, .. } if schema == "udsf"
        ));
    }
}
