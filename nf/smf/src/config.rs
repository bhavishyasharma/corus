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
    /// How often the UPF reports each session's traffic, in seconds; 0 for
    /// only the final report when the session ends.
    pub usage_report_period: u32,
    /// The 5QIs whose PDU sessions get redundant transmission on N3 (TS
    /// 23.501 §5.33.2.2, ADR 0013): two tunnels between the gNB and the
    /// UPF, each packet sent down both.
    pub redundant_5qis: Vec<u8>,
    /// MA PDU sessions (ATSSS, ADR 0014): the UPF steers their downlink
    /// with ATSSS-LL in this mode, and runs the PMF if `atsss-pmf`. Off by
    /// default: until the SMF sends the UE ATSSS rules, a real UE would
    /// not use the session as multi-access.
    pub atsss: bool,
    pub atsss_steering_mode: SteeringMode,
    pub atsss_pmf: bool,
}

/// An ATSSS-LL steering mode (TS 24.193 §5.3.1, TS 29.244 §8.2.164).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SteeringMode {
    #[default]
    ActiveStandby,
    SmallestDelay,
    LoadBalancing,
    PriorityBased,
}

impl SteeringMode {
    /// Its Steering Mode value (TS 29.244 §8.2.164).
    pub fn value(self) -> u8 {
        use corus_pfcp::atsss::mode;
        match self {
            SteeringMode::ActiveStandby => mode::ACTIVE_STANDBY,
            SteeringMode::SmallestDelay => mode::SMALLEST_DELAY,
            SteeringMode::LoadBalancing => mode::LOAD_BALANCING,
            SteeringMode::PriorityBased => mode::PRIORITY_BASED,
        }
    }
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
            usage_report_period: 60,
            redundant_5qis: Vec::new(),
            atsss: false,
            atsss_steering_mode: SteeringMode::default(),
            atsss_pmf: true,
        }
    }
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
    /// The port of its GTP-U endpoint on the N4 address, where the UPF
    /// forwards UEs' Router Solicitations (ADR 0007): GTP-U's, 2152, but
    /// for tests (0: any).
    pub gtpu_port: u16,
}

impl Default for N4Config {
    fn default() -> Self {
        N4Config {
            bind: SocketAddr::from(([127, 0, 0, 1], corus_pfcp::PORT)),
            address: None,
            gtpu_port: corus_gtpu::PORT,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct UpfConfig {
    /// The UPF's PFCP address.
    pub n4: SocketAddr,
}

impl Default for UpfConfig {
    fn default() -> Self {
        UpfConfig {
            n4: SocketAddr::from(([127, 0, 0, 2], corus_pfcp::PORT)),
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
    /// UE IPv4 addresses, as `a.b.c.d/len`; empty for none (an IPv6-only
    /// DNN).
    pub pool: String,
    pub dns: Vec<Ipv4Addr>,
    /// UE IPv6 /64 prefixes, as `a:b:c::/len` (ADR 0007).
    pub ipv6_pool: Option<String>,
    pub dns6: Vec<std::net::Ipv6Addr>,
    /// Whether the data network takes Ethernet PDU sessions, and
    /// Unstructured ones (ADR 0010); they need no address pool.
    pub ethernet: bool,
    pub unstructured: bool,
    /// For Unstructured sessions: the data network's server, as
    /// `[address]:port`. Each session's uplink goes to it in UDP/IPv6 from
    /// an address of the session's own, from `ipv6-pool`, to which it
    /// answers (point-to-point N6 tunnelling, TS 23.501 §5.6.10.3).
    pub unstructured_server: Option<std::net::SocketAddrV6>,
    /// For Ethernet sessions: the UPF answers ARP requests and Neighbour
    /// Solicitations for UEs' addresses (proxying, TS 23.501 §5.6.10.2).
    pub proxying: bool,
    /// For Ethernet sessions: seconds without frames from a MAC address
    /// behind a UE before the UPF forgets it and reports it removed (the
    /// Ethernet Inactivity Timer, TS 29.244 §5.13.5); 0 for never.
    pub ethernet_inactivity: u32,
    /// For Ethernet sessions: a time-sensitive communication DNN, whose
    /// sessions get a DS-TT port of the UPF's TSN bridge (ADR 0015).
    pub tsc: bool,
    /// Session-AMBR, in kbit/s.
    pub ambr_uplink_kbps: u32,
    pub ambr_downlink_kbps: u32,
}

impl Default for DnnConfig {
    fn default() -> Self {
        DnnConfig {
            dnn: "internet".into(),
            sst: 1,
            sd: None,
            pool: "10.45.0.0/16".into(),
            dns: vec![Ipv4Addr::new(8, 8, 8, 8)],
            ipv6_pool: None,
            dns6: Vec::new(),
            ethernet: false,
            unstructured: false,
            unstructured_server: None,
            proxying: false,
            ethernet_inactivity: 0,
            tsc: false,
            ambr_uplink_kbps: 1_000_000,
            ambr_downlink_kbps: 1_000_000,
        }
    }
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }
}
