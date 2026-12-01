//! NEF configuration, read from a TOML file: where it serves, the NRF it
//! registers with, and the UDM and BSF (or else the NRF finds them).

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
    pub bsf: BsfConfig,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct BsfConfig {
    /// A fixed BSF apiRoot, where the NEF finds a UE's PCF by its address.
    /// If unset, the BSF is discovered through the NRF.
    pub api_root: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SbiConfig {
    /// Address to listen on, for AFs (the T8 APIs) and for notifications.
    pub bind: SocketAddr,
}

impl Default for SbiConfig {
    fn default() -> Self {
        SbiConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 7791)),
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
        let c = Config::from_toml("[sbi]\nbind = \"127.0.0.1:7000\"\n[udm]\napi-root = \"http://u\"").unwrap();
        assert_eq!(c.sbi.bind.port(), 7000);
        assert_eq!(c.udm.api_root.as_deref(), Some("http://u"));
        assert!(Config::from_toml("bindings = 1").is_err());
    }
}
