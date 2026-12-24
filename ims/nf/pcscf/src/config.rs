//! P-CSCF configuration.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use corus_sbi::nrf::NrfConfig;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    /// The P-CSCF's SIP URI, such as `sip:pcscf.ims.example.org:5060`: in
    /// Path and Record-Route.
    pub name: String,
    pub sip: SipConfig,
    /// The NRF to register with.
    pub nrf: Option<NrfConfig>,
    /// The home network's entry point, an I-CSCF's SIP URI. If unset,
    /// REGISTERs go to the home domain of their Request-URI by RFC 3263.
    pub icscf: Option<String>,
    /// This network's identifier for P-Visited-Network-ID (TS 24.229
    /// §5.2.2.1), such as `ims.mnc001.mcc001.3gppnetwork.org`.
    pub visited_network_id: Option<String>,
    /// IPsec with UEs (TS 33.203 §7). Without it, REGISTERs go through
    /// unprotected and the S-CSCF challenges each.
    pub ipsec: Option<IpsecConfig>,
    /// What the NRF publishes about this P-CSCF (TS 29.510 `PcscfInfo`,
    /// as JSON): the DNNs and access types it serves, which the SMF
    /// selects it by. Its Gm addresses, which UEs are told, default to
    /// the address UEs reach it at.
    pub pcscf_info: Option<corus_sbi_models::NnrfNfManagementPcscfInfo>,
    /// N5 to the PCF (TS 29.514): QoS for the media of UEs' sessions.
    /// Without it, the P-CSCF asks for none.
    pub n5: Option<N5Config>,
    /// The IMS-AGW: media of UEs' sessions relayed through this P-CSCF
    /// ([`crate::agw`]). Without it, media goes between the parties.
    pub media: Option<MediaConfig>,
    /// Where UEs reach this P-CSCF when SIP listens on all addresses
    /// without IPsec: a VNF's managed `sip.bind` address (its Gm), which
    /// the NRF then publishes.
    #[serde(skip)]
    pub address: Option<IpAddr>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct N5Config {
    /// Where the PCF's notifications come (HTTP); with no specific
    /// address, the PCF is given the one UEs reach this P-CSCF at.
    pub bind: SocketAddr,
    /// A fixed BSF apiRoot; else the BSF is discovered through the NRF.
    pub bsf: Option<String>,
    /// A fixed PCF apiRoot, asked without the BSF (one PCF for all).
    pub pcf: Option<String>,
    /// The DNN of the UEs' IMS PDU sessions (default `ims`).
    pub dnn: Option<String>,
    /// Where the PCF reaches the notifications when `bind` names no
    /// address: a VNF's managed `n5.bind` address (its n5 Service's).
    #[serde(skip)]
    pub address: Option<IpAddr>,
}

impl Default for N5Config {
    fn default() -> Self {
        N5Config {
            bind: SocketAddr::from(([127, 0, 0, 1], 7796)),
            bsf: None,
            pcf: None,
            dnn: None,
            address: None,
        }
    }
}

/// Which sessions' media the IMS-AGW relays.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Anchor {
    /// None.
    Never,
    /// Those that need it: of UEs behind a NAT (whose registered contact
    /// is not the address their requests come from), whose IP version is
    /// not the network's side's, or whose offer asks for media security
    /// with the access edge.
    #[default]
    Needed,
    /// All.
    Always,
}

/// One of the relay's addresses.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct MediaAddress {
    /// The address bound.
    pub bind: IpAddr,
    /// The address SDP gives, if not `bind`: when it binds every
    /// address, its address on the network the media comes over.
    pub address: Option<IpAddr>,
    /// The interface its media comes in and leaves by, for the fast
    /// path; without, its streams stay in user space.
    pub interface: Option<String>,
}

impl MediaAddress {
    pub fn new(bind: IpAddr) -> MediaAddress {
        MediaAddress {
            bind,
            address: None,
            interface: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct MediaConfig {
    pub anchor: Anchor,
    /// The relay's addresses towards UEs, at most one for each IP
    /// version: a UE's side takes the one of the UE's version. An access
    /// address that binds every address of the version the UEs reach
    /// this P-CSCF at, and names none, gives that one.
    pub access: Vec<MediaAddress>,
    /// Towards the network, at most one for each IP version; if none,
    /// the access ones. The network's side takes the version of the
    /// network's SDP when that comes first, else the first address.
    pub core: Vec<MediaAddress>,
    /// The first RTP port; each stream takes an even one and the next
    /// (RTCP), on each side.
    pub port_min: u16,
    /// The last port.
    pub port_max: u16,
    /// The fast path's program (the object of ims/crates/media-ebpf), on
    /// the addresses' interfaces: RTP of settled streams forwarded in the
    /// kernel. Linux, with `CAP_BPF` and `CAP_NET_ADMIN`.
    pub fast_path: Option<std::path::PathBuf>,
}

impl Default for MediaConfig {
    fn default() -> Self {
        MediaConfig {
            anchor: Anchor::default(),
            access: vec![MediaAddress::new(IpAddr::from([127, 0, 0, 1]))],
            core: Vec::new(),
            port_min: 40000,
            port_max: 49999,
            fast_path: None,
        }
    }
}

impl MediaConfig {
    /// Whether the addresses make sense: some access address, and at most
    /// one of each IP version on each side.
    pub fn check(&self) -> Result<(), String> {
        if self.access.is_empty() {
            return Err("media.access: an address is needed".into());
        }
        for (name, side) in [("access", &self.access), ("core", &self.core)] {
            for v6 in [false, true] {
                if side.iter().filter(|a| a.bind.is_ipv6() == v6).count() > 1 {
                    let version = if v6 { "IPv6" } else { "IPv4" };
                    return Err(format!("media.{name}: more than one {version} address"));
                }
            }
            if let Some(a) = side
                .iter()
                .find(|a| a.address.is_some_and(|ip| ip.is_ipv6() != a.bind.is_ipv6()))
            {
                return Err(format!(
                    "media.{name}: {} gives an address of another IP version",
                    a.bind
                ));
            }
        }
        if self.port_min > self.port_max {
            return Err("media: port-min is above port-max".into());
        }
        Ok(())
    }
}

/// Where the security associations live.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KernelKind {
    /// Linux XFRM, through `ip xfrm`; needs `CAP_NET_ADMIN`.
    Xfrm,
    /// None: agreements are made but nothing protects the packets. For
    /// tests and systems without XFRM.
    None,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct IpsecConfig {
    /// The protected server port (`port_ps`), the same for all UEs.
    pub port_s: u16,
    /// The protected client ports (`port_pc`), used in turn: each
    /// authentication changes it (§7.4). At least one; two to alternate.
    pub port_c: Vec<u16>,
    /// Whether to encrypt, when the UE can (§7.2). Off, only integrity
    /// algorithms are offered.
    pub confidentiality: bool,
    pub kernel: KernelKind,
    /// The address the UEs reach this P-CSCF at, for the SAs; the SIP
    /// bind address if unset (which must then be a specific one).
    pub address: Option<IpAddr>,
    /// How long a UE has to answer the challenge over the new SAs, in
    /// seconds.
    pub auth_timeout: u32,
}

impl Default for IpsecConfig {
    fn default() -> Self {
        IpsecConfig {
            port_s: 5100,
            port_c: vec![5101, 5102],
            confidentiality: true,
            kernel: KernelKind::Xfrm,
            address: None,
            auth_timeout: 270,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            name: "sip:pcscf.ims.example.org:5060".into(),
            sip: SipConfig::default(),
            nrf: None,
            icscf: None,
            visited_network_id: None,
            ipsec: None,
            pcscf_info: None,
            n5: None,
            media: None,
            address: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SipConfig {
    /// The UDP and TCP address to listen on.
    pub bind: SocketAddr,
    /// Other `host[:port]`s that name this P-CSCF.
    pub aliases: Vec<String>,
    /// The trust domain (TS 24.229 §4.4): the other CSCFs and IMS nodes,
    /// as address prefixes. Requests from outside it that do not come
    /// from a registered UE are refused, except REGISTER.
    pub trusted: Vec<String>,
    /// Static host entries for SIP names, for labs without DNS.
    pub hosts: HashMap<String, Vec<IpAddr>>,
}

impl Default for SipConfig {
    fn default() -> Self {
        SipConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 5060)),
            aliases: Vec::new(),
            trusted: Vec::new(),
            hosts: HashMap::new(),
        }
    }
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }
}
