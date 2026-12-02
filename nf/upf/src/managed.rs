//! The UPF run from its managed objects (ADR 0006): a `UpfFunction`
//! (TS 28.541) under its `ManagedElement`.
//!
//! - N4: `EP_N4`'s `localAddress` (PFCP's port, TS 29.244, if none).
//! - N3: `EP_N3`'s `localAddress`, the GTP-U address.
//! - Vendor data `corus-upf`: the N3 and N6 network interfaces and the
//!   datapath (the NRM has no attributes for them).
//!
//! The UPF does not register with the NRF: the SMF is configured with it.

use std::net::{IpAddr, SocketAddr};

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, vsdata};
use serde::Deserialize;

use crate::config::{Config, DatapathConfig, N3Config, N4Config, N6Config};

/// `vsData` of the `corus-upf` container.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The network interface N3 is on.
    pub n3_interface: Option<String>,
    /// The network interface N6 is on.
    pub n6_interface: Option<String>,
    pub datapath: DatapathConfig,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Upf;

impl Function for Upf {
    type Config = Config;
    const CLASS: &'static str = "UpfFunction";
    const NF: &'static str = "upf";
    const USES_NRF: bool = false;

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let defaults = Config::default();
        let n4 = host::endpoint(ctx.function, "EP_N4")?.ok_or_else(|| MnsError::validation("an EP_N4 is needed"))?;
        let n3 = host::endpoint(ctx.function, "EP_N3")?.ok_or_else(|| MnsError::validation("an EP_N3 is needed"))?;
        let IpAddr::V4(n3_address) = n3.ip() else {
            return Err(MnsError::validation("EP_N3: this UPF has IPv4 N3 only")
                .with_bad("badAttributes", vec!["localAddress".into()]));
        };
        Ok(Config {
            n4: N4Config {
                bind: if n4.port() == 0 {
                    SocketAddr::new(n4.ip(), corus_pfcp::PORT)
                } else {
                    n4
                },
            },
            n3: N3Config {
                address: n3_address,
                interface: vs.n3_interface.unwrap_or(defaults.n3.interface),
            },
            n6: N6Config {
                interface: vs.n6_interface.unwrap_or(defaults.n6.interface),
            },
            datapath: vs.datapath,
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
