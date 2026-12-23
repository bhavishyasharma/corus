//! The CHF run from its managed objects (ADR 0006): a `ChfFunction`
//! (TS 28.541) under its `ManagedElement`.
//!
//! - SBI: the `sAP` of its `ManagedNFService`s.
//! - The NRF: found from `pLMNInfoList` (TS 23.003 §28.3.2.3).
//! - Vendor data `corus-chf`: a serving SCP, online charging (grants,
//!   balances) and policy counters.
//! - Where charging records are written is not a managed object but the
//!   CHF's own deployment: the bootstrap's `[deployment]` `cdr-file`.

use std::path::PathBuf;

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, vsdata};
use serde::Deserialize;

use crate::config::{Config, OnlineConfig, PolicyCounter, SbiConfig};

/// `vsData` of the `corus-chf` container.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The serving SCP's API root (TS 23.501 §6.3.16).
    pub scp: Option<String>,
    pub online: Option<OnlineConfig>,
    pub policy_counters: Vec<PolicyCounter>,
}

/// The bootstrap's `[deployment]` table.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Deployment {
    pub cdr_file: Option<PathBuf>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Chf;

impl Function for Chf {
    type Config = Config;
    const CLASS: &'static str = "ChfFunction";
    const NF: &'static str = "chf";

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let deployment: Deployment = ctx.deployment()?;
        let sap = host::sbi_sap(ctx.function)?;
        let config = Config {
            sbi: SbiConfig {
                bind: ctx.listen("sbi", "ManagedNFService", sap)?,
            },
            nrf: host::nrf_config(ctx, sap.ip(), vs.scp)?,
            cdr_file: deployment.cdr_file,
            online: vs.online,
            policy_counters: vs.policy_counters,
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

    /// The test seed (deploy/test/nrm/chf.json) is valid NRM and runs this NF.
    #[test]
    fn test_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../deploy/test/nrm/chf.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#"cdr-file = "/tmp/cdrs.jsonl""#).unwrap();
        let config = corus_mns::host::derive_seed(Chf, &me, &deployment).unwrap();
        println!("{config:?}");
    }
}
