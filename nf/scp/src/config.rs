//! SCP configuration, read from a TOML file: where it serves, and the NRF it registers with and discovers producers through (delegated discovery).

use std::net::SocketAddr;

use corus_sbi::nrf::NrfConfig;
use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub sbi: SbiConfig,
    /// The NRF to register with.
    pub nrf: Option<NrfConfig>,
    /// This worker's own address, where it alone is reached (its SBI too):
    /// the NRF sends this worker's NF status notifications here. In a pod,
    /// the pod's address. Without it, to the SCP's apiRoot.
    pub worker: Option<std::net::IpAddr>,
    /// This worker's own DNS name, at `worker`, which the shared SBI
    /// certificate covers. Without it, by the address.
    pub worker_name: Option<String>,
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
            bind: SocketAddr::from(([127, 0, 0, 1], 7790)),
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
    }
}
