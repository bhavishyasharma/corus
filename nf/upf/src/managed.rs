//! The UPF run from its managed objects (ADR 0006): a `UpfFunction`
//! (TS 28.541) under its `ManagedElement`.
//!
//! - N4: `EP_N4`'s `localAddress` (PFCP's port, TS 29.244, if none).
//! - N3: `EP_N3`'s `localAddress`, the GTP-U address; the N3 interface is
//!   the one with that address.
//! - N6: the interface with `EP_N6`'s `localAddress`; uplink packets go to
//!   its `remoteAddress`, the data network's gateway ([`crate::routing`]).
//! - Vendor data `corus-upf`: the N3 or N6 interface by name, only where
//!   no interface has the managed address (an address on another host, as
//!   in the lab's network namespaces).
//! - The bootstrap's `[deployment]`: the datapath, i.e. where this host's
//!   eBPF programs are and how they attach. It belongs to the host, not to
//!   the managed objects.
//!
//! The UPF does not register with the NRF: the SMF is configured with it.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, vsdata};
use serde::Deserialize;

use crate::config::{Config, DatapathConfig, N3Config, N4Config, N6Config};

/// `vsData` of the `corus-upf` container.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The network interface N3 is on, if none has `EP_N3`'s address.
    pub n3_interface: Option<String>,
    /// The network interface N6 is on, if none has `EP_N6`'s address.
    pub n6_interface: Option<String>,
}

/// The bootstrap's `[deployment]`.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Deployment {
    pub datapath: DatapathConfig,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Upf;

/// The interface of this host with `address`.
pub fn interface_with(address: IpAddr) -> Option<String> {
    if_addrs::get_if_addrs()
        .ok()?
        .into_iter()
        .find(|i| i.ip() == address)
        .map(|i| i.name)
}

fn bad(attribute: &str, why: impl std::fmt::Display) -> MnsError {
    MnsError::validation(format!("{attribute}: {why}")).with_bad("badAttributes", vec![attribute.to_string()])
}

impl Function for Upf {
    type Config = Config;
    const CLASS: &'static str = "UpfFunction";
    const NF: &'static str = "upf";
    const USES_NRF: bool = false;

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let deployment: Deployment = ctx.deployment()?;
        let defaults = Config::default();
        // Interfaces matter only to a datapath that forwards packets.
        let forwarding = !matches!(deployment.datapath, DatapathConfig::None);
        let n4 = host::endpoint(ctx.function, "EP_N4")?.ok_or_else(|| MnsError::validation("an EP_N4 is needed"))?;
        let n3 = host::endpoint(ctx.function, "EP_N3")?.ok_or_else(|| MnsError::validation("an EP_N3 is needed"))?;
        let IpAddr::V4(n3_address) = n3.ip() else {
            return Err(bad("EP_N3", "this UPF has IPv4 N3 only"));
        };
        let n3_interface = match vs.n3_interface.or_else(|| interface_with(n3.ip())) {
            Some(i) => i,
            None if forwarding => {
                return Err(bad(
                    "EP_N3",
                    format!("no interface of this UPF has the address {n3_address}"),
                ));
            }
            None => defaults.n3.interface,
        };
        let n6 = host::endpoint(ctx.function, "EP_N6")?;
        let n6_interface = match vs.n6_interface.or_else(|| n6.and_then(|a| interface_with(a.ip()))) {
            Some(i) => i,
            None if forwarding => {
                return Err(match n6 {
                    Some(a) => bad("EP_N6", format!("no interface of this UPF has the address {}", a.ip())),
                    None => MnsError::validation("an EP_N6 is needed"),
                });
            }
            None => defaults.n6.interface,
        };
        let gateway = match host::remote(ctx.function, "EP_N6")? {
            None => None,
            Some(IpAddr::V4(a)) => Some(a),
            Some(IpAddr::V6(_)) => return Err(bad("EP_N6", "this UPF routes to an IPv4 data network only")),
        };
        let n4 = if n4.port() == 0 {
            SocketAddr::new(n4.ip(), corus_pfcp::PORT)
        } else {
            n4
        };
        Ok(Config {
            n4: N4Config {
                bind: ctx.listen("n4", "EP_N4", n4)?,
                // Bound to any address in a VNF: the managed one is how
                // SMFs reach it.
                address: match n4.ip() {
                    IpAddr::V4(a) if !a.is_unspecified() => Some(a),
                    _ => None,
                },
                ..defaults.n4
            },
            n3: N3Config {
                address: n3_address,
                interface: n3_interface,
            },
            n6: N6Config {
                interface: n6_interface,
                gateway: gateway.filter(|g| *g != Ipv4Addr::UNSPECIFIED),
            },
            datapath: deployment.datapath,
        })
    }

    fn run(&self, config: Config, stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(crate::run(config, stop))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The lab's seed (lab/nrm/upf.json) is valid NRM and runs this NF.
    #[test]
    fn lab_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../lab/nrm/upf.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#""#).unwrap();
        let config = corus_mns::host::derive_seed(Upf, &me, &deployment).unwrap();
        println!("{config:?}");
    }

    /// The benchmark's seed (lab/bench/corus/nrm/upf.json) runs this NF.
    #[test]
    fn bench_seed() {
        let me: serde_json::Value =
            serde_json::from_str(include_str!("../../../lab/bench/corus/nrm/upf.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#""#).unwrap();
        corus_mns::host::derive_seed(Upf, &me, &deployment).unwrap();
    }
}
