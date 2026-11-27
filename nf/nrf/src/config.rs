//! NRF configuration, read from a TOML file.

use std::net::SocketAddr;
use std::num::NonZeroU64;

use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub sbi: SbiConfig,
    pub nf_management: NfManagementConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SbiConfig {
    /// Address to listen on.
    pub bind: SocketAddr,
    /// The `apiRoot` (scheme and authority) other NFs reach this NRF at, used
    /// in `Location` headers and links. If unset, the request's authority is
    /// used.
    pub api_root: Option<String>,
}

impl Default for SbiConfig {
    fn default() -> Self {
        SbiConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 7777)),
            api_root: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct NfManagementConfig {
    /// Heartbeat timer, in seconds, given to NFs that register without one.
    pub default_heartbeat_timer: NonZeroU64,
    /// Smallest heartbeat timer an NF may ask for; smaller requests are raised to it.
    pub min_heartbeat_timer: NonZeroU64,
    /// Seconds past the heartbeat timer before an NF is marked `SUSPENDED`,
    /// to absorb network delay.
    pub heartbeat_grace: u64,
}

impl Default for NfManagementConfig {
    fn default() -> Self {
        NfManagementConfig {
            default_heartbeat_timer: NonZeroU64::new(10).unwrap(),
            min_heartbeat_timer: NonZeroU64::new(1).unwrap(),
            heartbeat_grace: 3,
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
    fn parses_a_full_file() {
        let config = Config::from_toml(
            r#"
            [sbi]
            bind = "0.0.0.0:80"
            api-root = "http://nrf.5gc.mnc001.mcc001.3gppnetwork.org"

            [nf-management]
            default-heartbeat-timer = 30
            heartbeat-grace = 5
            "#,
        )
        .unwrap();
        assert_eq!(config.sbi.bind.port(), 80);
        assert_eq!(config.nf_management.default_heartbeat_timer.get(), 30);
        assert_eq!(config.nf_management.min_heartbeat_timer.get(), 1);
    }

    #[test]
    fn rejects_unknown_keys() {
        assert!(Config::from_toml("[sbi]\nbnid = \"0.0.0.0:80\"").is_err());
    }
}
