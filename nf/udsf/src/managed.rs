//! The UDSF run from its managed objects (ADR 0006): a `UdsfFunction`
//! (TS 28.541) under its `ManagedElement`.
//!
//! - SBI: the `sAP` of its `ManagedNFService`s.
//! - The NRF: found from `plmnInfoList` (TS 23.003 §28.3.2.3).
//! - Vendor data `corus-udsf`: a serving SCP.
//! - Where records are kept is not a managed object but the UDSF's own
//!   deployment: the bootstrap's `[deployment.store]`.

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, vsdata};
use serde::Deserialize;

use crate::config::{Config, SbiConfig};
use crate::store::StoreConfig;

/// `vsData` of the `corus-udsf` container.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The serving SCP's API root (TS 23.501 §6.3.16).
    pub scp: Option<String>,
}

/// The bootstrap's `[deployment]` table.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Deployment {
    pub store: StoreConfig,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Udsf;

impl Function for Udsf {
    type Config = Config;
    const CLASS: &'static str = "UdsfFunction";
    const NF: &'static str = "udsf";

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
        })
    }

    fn run(&self, config: Config, stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(crate::run(config, stop))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test seed (deploy/test/nrm/udsf.json) is valid NRM and runs this NF.
    #[test]
    fn test_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../deploy/test/nrm/udsf.json")).unwrap();
        let deployment: toml::Table = toml::from_str(
            r#"[store]
kind = "postgres"
url = "postgres://corus:corus@127.0.0.1/corus""#,
        )
        .unwrap();
        let config = corus_mns::host::derive_seed(Udsf, &me, &deployment).unwrap();
        println!("{config:?}");
    }
}
