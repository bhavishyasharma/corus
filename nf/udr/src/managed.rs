//! The UDR run from its managed objects (ADR 0006): a `UdrFunction`
//! (TS 28.541) under its `ManagedElement`.
//!
//! - SBI: the `sAP` of its `ManagedNFService`s.
//! - The NRF: found from `pLMNInfoList` (TS 23.003 §28.3.2.3).
//! - Vendor data `corus-udr`: a serving SCP, and the NF group serving its
//!   subscribers per NF type (`Nudr_GroupIDmap`), and how long consumers may
//!   keep provisioned data (`cache-max-age`).
//! - Where subscriber data is kept is not a managed object but the UDR's
//!   own deployment: the bootstrap's `[deployment.store]`. So is Ud for the
//!   HSS (`[deployment.ud]`), whose bind passwords are secrets.

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, vsdata};
use serde::Deserialize;

use crate::config::{Config, SbiConfig, StoreConfig, UdConfig};

/// `vsData` of the `corus-udr` container.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The serving SCP's API root (TS 23.501 §6.3.16).
    pub scp: Option<String>,
    /// The NF group serving this UDR's subscribers, by NF type
    /// (`Nudr_GroupIDmap`).
    pub group_ids: std::collections::BTreeMap<String, String>,
    /// How long consumers may keep provisioned data, in seconds.
    pub cache_max_age: u64,
}

/// The bootstrap's `[deployment]` table.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Deployment {
    pub store: StoreConfig,
    pub ud: Option<UdConfig>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Udr;

impl Function for Udr {
    type Config = Config;
    const CLASS: &'static str = "UdrFunction";
    const NF: &'static str = "udr";

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let deployment: Deployment = ctx.deployment()?;
        let sap = host::sbi_sap(ctx.function)?;
        Ok(Config {
            sbi: SbiConfig {
                bind: ctx.listen("sbi", "ManagedNFService", sap)?,
            },
            nrf: host::nrf_config(ctx, sap.ip(), vs.scp)?,
            store: deployment.store,
            ud: deployment.ud,
            group_ids: vs.group_ids,
            cache_max_age: vs.cache_max_age,
        })
    }

    fn run(&self, config: Config, stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(crate::run(config, stop))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test seed (deploy/test/nrm/udr.json) is valid NRM and runs this NF.
    #[test]
    fn test_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../deploy/test/nrm/udr.json")).unwrap();
        // A bootstrap's [deployment], with Ud for the HSS.
        let bootstrap: toml::Table = toml::from_str(
            "[deployment.ud]\nbind = \"127.0.0.1:3890\"\n\
             front-ends = [{ name = \"cn=hss-1\", password = \"test-hss-secret\" }]\n",
        )
        .unwrap();
        let deployment = bootstrap["deployment"].as_table().unwrap();
        let config = corus_mns::host::derive_seed(Udr, &me, deployment).unwrap();
        let ud = config.ud.expect("Ud for the HSS");
        assert_eq!(ud.front_ends[0].name, "cn=hss-1");
    }

    /// The benchmark's seed (bench/corus/nrm/udr.json) runs this NF.
    #[test]
    fn bench_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../bench/corus/nrm/udr.json")).unwrap();
        let deployment: toml::Table = toml::from_str(
            r#"[store]
kind = "postgres"
url = "postgres://corus:corus@127.0.0.1/corus""#,
        )
        .unwrap();
        corus_mns::host::derive_seed(Udr, &me, &deployment).unwrap();
    }
}
