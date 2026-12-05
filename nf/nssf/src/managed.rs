//! The NSSF run from its managed objects (ADR 0006): an `NssfFunction`
//! (TS 28.541) under its `ManagedElement`.
//!
//! - PLMN: the first of `pLMNInfoList`.
//! - SBI: the `sAP` of its `ManagedNFService`s.
//! - The NRF: found from the PLMN (TS 23.003 §28.3.2.3).
//! - Vendor data `corus-nssf`: a serving SCP, and the slices with the
//!   tracking areas they are available in (the NRM has no attribute for
//!   S-NSSAI availability per TA).

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, vsdata};
use serde::Deserialize;

use crate::config::{Config, PlmnConfig, SbiConfig, SliceConfig};

/// `vsData` of the `corus-nssf` container.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The serving SCP's API root (TS 23.501 §6.3.16).
    pub scp: Option<String>,
    pub slices: Vec<SliceConfig>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Nssf;

impl Function for Nssf {
    type Config = Config;
    const CLASS: &'static str = "NssfFunction";
    const NF: &'static str = "nssf";

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let sap = host::sbi_sap(ctx.function)?;
        let (mcc, mnc) = host::plmn(ctx.function).ok_or_else(|| {
            MnsError::validation("pLMNInfoList is needed").with_bad("badAttributes", vec!["pLMNInfoList".into()])
        })?;
        let config = Config {
            sbi: SbiConfig {
                bind: ctx.listen("sbi", "ManagedNFService", sap)?,
            },
            nrf: host::nrf_config(ctx, sap.ip(), vs.scp)?,
            plmn: PlmnConfig { mcc, mnc },
            slices: vs.slices,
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

    /// The lab's seed (lab/nrm/nssf.json) is valid NRM and runs this NF.
    #[test]
    fn lab_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../lab/nrm/nssf.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#""#).unwrap();
        let config = corus_mns::host::derive_seed(Nssf, &me, &deployment).unwrap();
        println!("{config:?}");
    }

    /// The benchmark's seed (lab/bench/corus/nrm/nssf.json) runs this NF.
    #[test]
    fn bench_seed() {
        let me: serde_json::Value =
            serde_json::from_str(include_str!("../../../lab/bench/corus/nrm/nssf.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#""#).unwrap();
        corus_mns::host::derive_seed(Nssf, &me, &deployment).unwrap();
    }
}
