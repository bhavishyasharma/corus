//! SMF configuration, read from a TOML file.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use corus_sbi::nrf::NrfConfig;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub sbi: SbiConfig,
    pub nrf: Option<NrfConfig>,
    /// The SMF's PFCP (N4) address.
    pub n4: N4Config,
    /// The UPFs this SMF uses, each for the DNNs, slices and tracking
    /// areas it lists.
    pub upfs: Vec<UpfConfig>,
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
    /// A fixed UDSF apiRoot, where SM contexts are kept to survive a
    /// restart. If unset, the UDSF is discovered through the NRF. Kept only
    /// with a configured NF instance ID (`nrf.nf-instance-id`).
    pub udsf_api_root: Option<String>,
    /// What to do when the CHF cannot be reached or fails (TS 32.290
    /// §5.2.2.2).
    pub charging_failure_handling: FailureHandling,
    /// The rating group of traffic that no PCC rule's charging data puts
    /// under another (ADR 0017).
    pub default_rating_group: u32,
    /// How often the UPF reports each session's traffic, in seconds; 0 for
    /// only the final report when the session ends.
    pub usage_report_period: u32,
    /// How long, in seconds, an SSC mode 3 session goes on once the UE is
    /// told to move to another anchor: its address lifetime (ADR 0018).
    pub ssc_mode_3_lifetime: u16,
    /// T3591 and T3592 (TS 24.501 §10.3): how long, in seconds, the UE has
    /// to answer a PDU SESSION MODIFICATION COMMAND or RELEASE COMMAND
    /// before it is sent again.
    pub t3591: u32,
    pub t3592: u32,
    /// T3590 (TS 24.501 §10.3): how long, in seconds, the UE has to answer
    /// a PDU SESSION AUTHENTICATION COMMAND before it is sent again.
    pub t3590: u32,
    /// How long, in seconds, the SMF waits for AFs to acknowledge an
    /// early notification of a UP path change (`afAckInd`) before it
    /// changes the path anyway.
    pub up_path_ack_wait: u32,
    /// Where the SMF takes Disconnect-Requests from its DN-AAAs (RADIUS
    /// dynamic authorization, RFC 5176; port 3799 by custom), if anywhere.
    pub radius_disconnect: Option<std::net::SocketAddr>,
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
            upfs: vec![UpfConfig::default()],
            dnns: vec![DnnConfig::default()],
            amf_api_root: None,
            udm_api_root: None,
            pcf_api_root: None,
            chf_api_root: None,
            udsf_api_root: None,
            charging_failure_handling: FailureHandling::default(),
            usage_report_period: 60,
            ssc_mode_3_lifetime: 60,
            default_rating_group: 1,
            t3591: 16,
            t3592: 16,
            t3590: 16,
            up_path_ack_wait: 2,
            radius_disconnect: None,
            redundant_5qis: Vec::new(),
            atsss: false,
            atsss_steering_mode: SteeringMode::default(),
            atsss_pmf: true,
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
            heartbeat_interval: 10,
            gtpu_port: corus_gtpu::PORT,
        }
    }
}

/// A UPF, and what it is selected for (TS 23.501 §6.3.3): the DNNs,
/// slices and tracking areas it serves, each all if none are listed. Of
/// the UPFs that serve a session, the one with the fewest sessions is
/// chosen.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct UpfConfig {
    /// The UPF's PFCP address.
    pub n4: SocketAddr,
    /// The UPF's N3 address, needed only for a UPF that does not allocate
    /// F-TEIDs itself (no FTUP in its UP Function Features).
    pub n3: Option<Ipv4Addr>,
    pub dnns: Vec<String>,
    pub slices: Vec<SliceConfig>,
    /// Tracking area codes, as in a TAI (`000001`).
    pub tacs: Vec<String>,
    /// UE address pools of its own, by DNN (`a.b.c.d/len`), for a DNN whose
    /// addresses are routed to each UPF on N6; else the DNN's pool.
    pub pools: std::collections::BTreeMap<String, String>,
    /// The DNAIs it has local access to (TS 23.501 §5.6.7; `upfInfo`'s
    /// `dnaiList`, TS 29.510): traffic routed to one of them breaks out
    /// here, at an uplink classifier (ADR 0016).
    pub dnais: Vec<String>,
}

impl Default for UpfConfig {
    fn default() -> Self {
        UpfConfig {
            n4: SocketAddr::from(([127, 0, 0, 2], corus_pfcp::PORT)),
            n3: None,
            dnns: Vec::new(),
            slices: Vec::new(),
            tacs: Vec::new(),
            pools: Default::default(),
            dnais: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct SliceConfig {
    pub sst: u8,
    pub sd: Option<String>,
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
    /// P-CSCF addresses, for UEs that ask (IMS): IPv4 and IPv6.
    pub p_cscf: Vec<Ipv4Addr>,
    pub p_cscf6: Vec<Ipv6Addr>,
    /// Whether to find the DNN's P-CSCFs through the NRF (by the DNNs of
    /// their `PcscfInfo`), giving out their Gm addresses; the configured
    /// ones are given when it finds none.
    pub p_cscf_discovery: bool,
    /// The IPv4 link MTU for UEs that ask: room left for GTP-U on N3.
    pub mtu: Option<u16>,
    /// UE IPv6 /64 prefixes, as `a:b:c::/len` (ADR 0007).
    pub ipv6_pool: Option<String>,
    pub dns6: Vec<std::net::Ipv6Addr>,
    /// Prefixes to delegate to UEs that ask over DHCPv6 (F1b), as
    /// `a:b::/len`, and their length (`ipv6-delegated-length`, default 56).
    pub ipv6_delegation_pool: Option<String>,
    pub ipv6_delegated_length: u8,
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
    /// Whether this DNN's settings stand in for the UE's subscription when
    /// no UDM can be asked. Without it, such a session is rejected (TS
    /// 23.502 §4.3.2.2.1 step 4).
    pub local_subscription: bool,
    /// Whether the DNN is a local area data network, served only in the
    /// service area the AMF holds for it (TS 23.501 §5.6.5).
    pub ladn: bool,
    /// Whether the DNN is the emergency DNN, for emergency sessions only
    /// (TS 23.501 §5.16.4).
    pub emergency: bool,
    /// Secondary authentication by this DN-AAA (TS 23.502 §4.3.2.3): the
    /// UE's EAP exchange relayed to it over RADIUS before the session is
    /// set up.
    pub dn_aaa: Option<DnAaaConfig>,
    /// User plane integrity protection and ciphering (TS 33.501 §6.6.1),
    /// when the subscription does not say.
    pub up_integrity: crate::security::Protection,
    pub up_confidentiality: crate::security::Protection,
}

/// A DN-AAA server, reached over RADIUS (TS 29.561).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct DnAaaConfig {
    /// Its address and RADIUS authentication port.
    pub server: std::net::SocketAddr,
    /// The RADIUS shared secret.
    pub secret: String,
    /// How long to wait for an answer before sending again (three tries).
    #[serde(default = "DnAaaConfig::default_timeout_ms")]
    pub timeout_ms: u64,
    /// Its RADIUS accounting address (RFC 2866), if the sessions it
    /// authenticates are accounted to it.
    #[serde(default)]
    pub accounting: Option<std::net::SocketAddr>,
}

impl DnAaaConfig {
    fn default_timeout_ms() -> u64 {
        3000
    }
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
            p_cscf6: Vec::new(),
            p_cscf_discovery: false,
            mtu: Some(1400),
            ipv6_pool: None,
            dns6: Vec::new(),
            ipv6_delegation_pool: None,
            ipv6_delegated_length: 56,
            ethernet: false,
            unstructured: false,
            unstructured_server: None,
            proxying: false,
            ethernet_inactivity: 0,
            tsc: false,
            ambr_uplink_kbps: 1_000_000,
            ambr_downlink_kbps: 1_000_000,
            local_subscription: false,
            ladn: false,
            emergency: false,
            dn_aaa: None,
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
