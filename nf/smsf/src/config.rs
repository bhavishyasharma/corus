//! SMSF configuration, read from a TOML file.

use std::net::SocketAddr;

use corus_sbi::nrf::NrfConfig;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub sbi: SbiConfig,
    /// The NRF to register with and discover the UDM and AMFs through.
    pub nrf: Option<NrfConfig>,
    /// The service centre address the SMSF delivers messages from (its
    /// digits, international).
    pub sc_address: String,
    /// A fixed UDM apiRoot, for SMS management subscription data and the
    /// SMSF's registration for each UE. If unset, the UDM is discovered
    /// through the NRF; without either, every UE may send and receive.
    pub udm_api_root: Option<String>,
    /// A fixed AMF apiRoot. If unset, each UE's AMF is found through the
    /// NRF by its instance ID.
    pub amf_api_root: Option<String>,
    /// How many messages to keep for numbers not registered for SMS.
    pub max_stored: usize,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            sbi: SbiConfig::default(),
            nrf: None,
            sc_address: "15550000000".into(),
            udm_api_root: None,
            amf_api_root: None,
            max_stored: 100,
        }
    }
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
            bind: SocketAddr::from(([127, 0, 0, 1], 7786)),
        }
    }
}

impl Config {
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        let config: Config = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            (3..=15).contains(&self.sc_address.len()) && self.sc_address.bytes().all(|b| b.is_ascii_digit()),
            "sc-address must be 3 to 15 digits"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses() {
        let c = Config::from_toml("sc-address = \"4412345\"\nmax-stored = 5").unwrap();
        assert_eq!((c.sc_address.as_str(), c.max_stored), ("4412345", 5));
        assert!(Config::from_toml("sc-address = \"+44\"").is_err());
    }
}
