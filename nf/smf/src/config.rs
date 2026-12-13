//! SMF configuration, read from a TOML file.

use std::net::{Ipv4Addr, SocketAddr};

use corus_sbi::nrf::NrfConfig;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub sbi: SbiConfig,
    pub nrf: Option<NrfConfig>,
    /// The SMF's PFCP (N4) address.
    pub n4: N4Config,
    /// The UPF this SMF uses (one for now).
    pub upf: UpfConfig,
    /// The data networks this SMF serves.
    pub dnns: Vec<DnnConfig>,
    /// A fixed AMF apiRoot for N1N2 message transfer. If unset, the AMF is
    /// discovered through the NRF by the NF instance ID it gave.
    pub amf_api_root: Option<String>,
    /// A fixed UDM apiRoot for session management subscription data. If
    /// unset, the UDM is discovered through the NRF; without either, the
    /// configured DNNs' AMBR applies to every UE.
    pub udm_api_root: Option<String>,
    /// A fixed PCF apiRoot for SM policy. If unset, the PCF is discovered
    /// through the NRF; without either, the subscription applies as is.
    pub pcf_api_root: Option<String>,
    /// A fixed CHF apiRoot, for converged charging. If unset, the CHF is
    /// discovered through the NRF; without either, sessions are not
    /// charged.
    pub chf_api_root: Option<String>,
    /// What to do when the CHF cannot be reached or fails (TS 32.290
    /// §5.2.2.2).
    pub charging_failure_handling: FailureHandling,
    /// How often the UPF reports each session's traffic, in seconds; 0 for
    /// only the final report when the session ends.
    pub usage_report_period: u32,
    /// T3591 and T3592 (TS 24.501 §10.3): how long, in seconds, the UE has
    /// to answer a PDU SESSION MODIFICATION COMMAND or RELEASE COMMAND
    /// before it is sent again.
    pub t3591: u32,
    pub t3592: u32,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            sbi: SbiConfig::default(),
            nrf: None,
            n4: N4Config::default(),
            upf: UpfConfig::default(),
            dnns: vec![DnnConfig::default()],
            amf_api_root: None,
            udm_api_root: None,
            pcf_api_root: None,
            chf_api_root: None,
            charging_failure_handling: FailureHandling::default(),
            usage_report_period: 60,
            t3591: 16,
            t3592: 16,
        }
    }
}

/// Charging failure handling (TS 32.290): when the CHF does not answer or
/// answers with an error, the session goes on uncharged (CONTINUE), is
/// refused or released (TERMINATE), or the request is sent once more first
/// (RETRY_AND_TERMINATE).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FailureHandling {
    #[default]
    Continue,
    Terminate,
    RetryAndTerminate,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SbiConfig {
    pub bind: SocketAddr,
}

impl Default for SbiConfig {
    fn default() -> Self {
        SbiConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 7782)),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct N4Config {
    pub bind: SocketAddr,
    /// The address the UPF reaches N4 at: the SMF's Node ID and the
    /// address of its F-SEIDs, where the UPF sends reports. Needed when
    /// `bind` is the unspecified address; else `bind`'s.
    pub address: Option<Ipv4Addr>,
    /// Seconds between Heartbeat Requests to the UPF.
    pub heartbeat_interval: u32,
}

impl Default for N4Config {
    fn default() -> Self {
        N4Config {
            bind: SocketAddr::from(([127, 0, 0, 1], corus_pfcp::PORT)),
            address: None,
            heartbeat_interval: 10,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct UpfConfig {
    /// The UPF's PFCP address.
    pub n4: SocketAddr,
    /// The UPF's N3 address, needed only for a UPF that does not allocate
    /// F-TEIDs itself (no FTUP in its UP Function Features).
    pub n3: Option<Ipv4Addr>,
}

impl Default for UpfConfig {
    fn default() -> Self {
        UpfConfig {
            n4: SocketAddr::from(([127, 0, 0, 2], corus_pfcp::PORT)),
            n3: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct DnnConfig {
    pub dnn: String,
    /// The slice the DNN is in.
    pub sst: u8,
    pub sd: Option<String>,
    /// UE IPv4 addresses, as `a.b.c.d/len`.
    pub pool: String,
    pub dns: Vec<Ipv4Addr>,
    /// P-CSCF addresses, for UEs that ask (IMS).
    pub p_cscf: Vec<Ipv4Addr>,
    /// The IPv4 link MTU for UEs that ask: room left for GTP-U on N3.
    pub mtu: Option<u16>,
    /// Session-AMBR, in kbit/s.
    pub ambr_uplink_kbps: u32,
    pub ambr_downlink_kbps: u32,
    /// Whether this DNN's settings stand in for the UE's subscription when
    /// no UDM can be asked. Without it, such a session is rejected (TS
    /// 23.502 §4.3.2.2.1 step 4).
    pub local_subscription: bool,
    /// User plane integrity protection and ciphering (TS 33.501 §6.6.1),
    /// when the subscription does not say.
    pub up_integrity: crate::security::Protection,
    pub up_confidentiality: crate::security::Protection,
}

impl Default for DnnConfig {
    fn default() -> Self {
        DnnConfig {
            dnn: "internet".into(),
            sst: 1,
            sd: None,
            pool: "10.45.0.0/16".into(),
            dns: vec![Ipv4Addr::new(8, 8, 8, 8)],
            p_cscf: Vec::new(),
            mtu: Some(1400),
            ambr_uplink_kbps: 1_000_000,
            ambr_downlink_kbps: 1_000_000,
            local_subscription: false,
            up_integrity: crate::security::Protection::NotNeeded,
            up_confidentiality: crate::security::Protection::Preferred,
        }
    }
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }
}
