//! HSS configuration.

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
    /// The UDR, over Ud.
    pub ud: UdConfig,
    /// What the HSS tells an I-CSCF to choose an S-CSCF by.
    pub scscf_selection: ScscfSelection,
    /// The subscribers this HSS serves, for NRF discovery (TS 29.510
    /// `HssInfo`: an HSS group ID, or IMPI, IMPU, IMSI and MSISDN ranges).
    /// None: any.
    pub hss_info: Option<corus_sbi_models::NnrfNfManagementHssInfo>,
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
            bind: SocketAddr::from(([127, 0, 0, 1], 7792)),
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

/// The UDR's Ud (LDAP) server, and this front end's bind credentials
/// (TS 29.335 §5.2: the front end or front end cluster identifier).
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct UdConfig {
    pub addr: SocketAddr,
    /// The bind name, such as `cn=hss-1`.
    pub name: String,
    pub password: String,
}

impl Default for UdConfig {
    fn default() -> Self {
        UdConfig {
            addr: SocketAddr::from(([127, 0, 0, 1], corus_ud::PORT)),
            name: String::new(),
            password: String::new(),
        }
    }
}

impl std::fmt::Debug for UdConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdConfig")
            .field("addr", &self.addr)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// S-CSCF selection assistance (TS 29.562 `ScscfSelectionAssistanceInformation`):
/// the S-CSCFs to choose from, or the capabilities a chosen one needs.
/// The same for every subscriber.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct ScscfSelection {
    pub scscf_names: Vec<String>,
    pub mandatory_capabilities: Vec<i64>,
    pub optional_capabilities: Vec<i64>,
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }
}
