//! AAnF configuration, read from a TOML file.

use std::net::SocketAddr;

use corus_sbi::nrf::NrfConfig;
use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub sbi: SbiConfig,
    /// The NRF to register with.
    pub nrf: Option<NrfConfig>,
    pub policy: Policy,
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
            bind: SocketAddr::from(([127, 0, 0, 1], 7797)),
        }
    }
}

/// The operator's AKMA policy (TS 33.535 §5.2, §6.2.1).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Policy {
    /// The FQDNs of the AFs that may have application keys; any AF, if
    /// empty.
    pub afs: Vec<String>,
    /// The lifetime of an application key K_AF, in seconds.
    pub kaf_lifetime: u32,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            afs: Vec::new(),
            kaf_lifetime: 3600,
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
    fn toml() {
        let config = Config::from_toml(
            r#"
            [sbi]
            bind = "0.0.0.0:7797"
            [policy]
            afs = ["xcap.ims.example.org"]
            kaf-lifetime = 600
            "#,
        )
        .unwrap();
        assert_eq!(config.policy.afs, ["xcap.ims.example.org"]);
        assert_eq!(config.policy.kaf_lifetime, 600);
    }
}
