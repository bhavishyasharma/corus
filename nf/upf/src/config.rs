//! UPF configuration, read from a TOML file.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub n4: N4Config,
    pub n3: N3Config,
    pub n6: N6Config,
    pub datapath: DatapathConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct N4Config {
    /// The PFCP address.
    pub bind: SocketAddr,
}

impl Default for N4Config {
    fn default() -> Self {
        N4Config {
            bind: SocketAddr::from(([127, 0, 0, 2], corus_pfcp::PORT)),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct N3Config {
    /// The N3 address gNBs send GTP-U to, given in the F-TEIDs the UPF chooses.
    pub address: Ipv4Addr,
    /// The interface GTP-U arrives on (for the eBPF datapath).
    pub interface: String,
}

impl Default for N3Config {
    fn default() -> Self {
        N3Config {
            address: Ipv4Addr::LOCALHOST,
            interface: "lo".into(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct N6Config {
    /// The interface downlink traffic from the data network arrives on.
    pub interface: String,
    /// The data network's gateway: if set, uplink packets go to it on
    /// `interface` whatever the host's other routes ([`crate::routing`]).
    pub gateway: Option<Ipv4Addr>,
}

impl Default for N6Config {
    fn default() -> Self {
        N6Config {
            interface: "eth0".into(),
            gateway: None,
        }
    }
}

/// How packets are forwarded.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum DatapathConfig {
    /// Rules are kept but no packet is forwarded: for tests and for running
    /// the control plane without eBPF.
    #[default]
    None,
    /// XDP programs on the N3 and N6 interfaces (Linux).
    #[serde(rename_all = "kebab-case")]
    Ebpf {
        /// The compiled eBPF object (from nf/upf/ebpf).
        object: PathBuf,
        /// Attach in generic (skb) mode rather than native (driver) mode.
        #[serde(default)]
        skb_mode: bool,
    },
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }
}
