//! The 5G-EIR run from its managed objects (ADR 0006): an `NgeirFunction`
//! (TS 28.541) under its `ManagedElement`.
//!
//! - SBI: the `sAP` of its `ManagedNFService`s.
//! - The NRF: found from `plmnIdList` (TS 23.003 §28.3.2.3).
//! - Vendor data `corus-eir`: a serving SCP, the equipment list and the
//!   answer for unknown equipment.

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, vsdata};
use serde::Deserialize;

use crate::config::{Config, Equipment, SbiConfig, Unknown};

/// `vsData` of the `corus-eir` container.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The serving SCP's API root (TS 23.501 §6.3.16).
    pub scp: Option<String>,
    pub unknown: Unknown,
    pub equipment: Vec<Equipment>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Eir;

impl Function for Eir {
    type Config = Config;
    const CLASS: &'static str = "NgeirFunction";
    const NF: &'static str = "eir";

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let sap = host::sbi_sap(ctx.function)?;
        let config = Config {
            sbi: SbiConfig {
                bind: ctx.listen("sbi", "ManagedNFService", sap)?,
            },
            nrf: host::nrf_config(ctx, sap.ip(), vs.scp)?,
            unknown: vs.unknown,
            equipment: vs.equipment,
        };
        config.validate().map_err(|e| MnsError::validation(e.to_string()))?;
        Ok(config)
    }

    fn run(&self, config: Config, stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(crate::run(config, stop))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test seed (deploy/test/nrm/eir.json) is valid NRM and runs this NF.
    #[test]
    fn test_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../deploy/test/nrm/eir.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#""#).unwrap();
        let config = corus_mns::host::derive_seed(Eir, &me, &deployment).unwrap();
        println!("{config:?}");
    }
}
