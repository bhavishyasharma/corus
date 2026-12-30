//! AUSF configuration, read from a TOML file.

use std::net::SocketAddr;

use corus_sbi::nrf::NrfConfig;
use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub sbi: SbiConfig,
    /// The PLMNs the AUSF serves: a SEAF may authenticate only with a
    /// serving network name of one of them (TS 33.501 §6.1.2). Empty: any
    /// name is taken, with a warning at start.
    pub plmn_list: Vec<Plmn>,
    /// The visited PLMNs whose SEAFs may authenticate this network's
    /// subscribers, by way of the SEPP. If not given, any PLMN whose SEPP
    /// is a partner of this one's.
    pub roaming_partners: Option<Vec<Plmn>>,
    /// The NRF to register with and discover the UDM through.
    pub nrf: Option<NrfConfig>,
    pub udm: UdmConfig,
    pub aanf: AanfConfig,
    /// The home network, named in A-KIDs; if unset, the serving network's.
    pub home_network: Option<HomeNetwork>,
    /// Seconds an authentication waits for the UE's answer (default 300):
    /// an answer after that counts as a failure (TS 33.501 §6.1.3.2 step 11).
    pub auth_context_lifetime: Option<u64>,
    /// The subscribers this AUSF serves, in its NF profile (`ausfInfo`, TS
    /// 29.510): for AMFs to select it by SUPI, routing indicator or group.
    /// None: it serves any.
    pub ausf_info: Option<corus_sbi_models::NnrfNfManagementAusfInfo>,
    pub udsf: UdsfConfig,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct UdsfConfig {
    /// A fixed UDSF apiRoot to keep authentication state in. If unset, the
    /// UDSF is discovered through the NRF; with neither, the state stays
    /// in the worker's memory.
    pub api_root: Option<String>,
}

/// A PLMN ID (TS 23.003 §2.2).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plmn {
    pub mcc: String,
    pub mnc: String,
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
            bind: SocketAddr::from(([127, 0, 0, 1], 7778)),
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

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct AanfConfig {
    /// A fixed AAnF apiRoot. If unset, the AAnF is discovered through the
    /// NRF.
    pub api_root: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct HomeNetwork {
    pub mcc: String,
    pub mnc: String,
}

impl Config {
    /// How long an authentication waits for the UE's answer.
    pub fn context_lifetime(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.auth_context_lifetime.unwrap_or(300))
    }

    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }
}
