//! UDR configuration, read from a TOML file.

use std::net::SocketAddr;

use corus_sbi::nrf::NrfConfig;
use serde::Deserialize;

pub use corus_subscriber_store::StoreConfig;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub sbi: SbiConfig,
    /// The NRF to register with.
    pub nrf: Option<NrfConfig>,
    pub store: StoreConfig,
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
            bind: SocketAddr::from(([127, 0, 0, 1], 7780)),
        }
    }
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_store_kinds() {
        let config = Config::from_toml(
            r#"
            [store]
            kind = "postgres"
            url = "postgres://corus@localhost/corus"
            "#,
        )
        .unwrap();
        assert!(matches!(
            config.store,
            StoreConfig::Postgres {
                max_connections: 10,
                ..
            }
        ));
        assert!(matches!(Config::default().store, StoreConfig::Memory));
        assert!(Config::from_toml("[store]\nkind = \"mysql\"").is_err());
    }
}
