//! The SCP run from its managed objects (ADR 0006): an `ScpFunction`
//! (TS 28.541) under its `ManagedElement`.
//!
//! - SBI: the `sAP` of its `ManagedNFService`s.
//! - The NRF: `ScpFunction` has no PLMN to construct the NRF's FQDN from
//!   (TS 23.003 §28.3.2.3), so the NRF is provisioned: in the bootstrap,
//!   or vendor data `corus-scp` (`nrf-api-root`).
//! - Event exposure (TS 29.570): how often reports are sent, vendor data
//!   `event-report-period` (seconds; a minute without).
//! - Its workers share the NF's store: event exposure subscriptions and
//!   what each counted.

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, vsdata};
use serde::Deserialize;

use crate::config::{Config, SbiConfig};

/// `vsData` of the `corus-scp` container.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The NRF's API root, provisioned into the SCP (TS 23.003
    /// §28.3.2.3.1), when the bootstrap has none.
    pub nrf_api_root: Option<String>,
    /// How often event exposure reports are sent, in seconds.
    pub event_report_period: Option<u64>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Scp;

impl Function for Scp {
    type Config = Config;
    const CLASS: &'static str = "ScpFunction";
    const NF: &'static str = "scp";

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let sap = host::sbi_sap(ctx.function)?;
        let mut ctx = ctx.clone();
        if ctx.nrf_api_root.is_none() {
            ctx.nrf_api_root = vs.nrf_api_root;
        }
        Ok(Config {
            sbi: SbiConfig {
                bind: ctx.listen("sbi", "ManagedNFService", sap)?,
            },
            nrf: host::nrf_config(&ctx, sap.ip(), None)?,
            worker: ctx.listen.worker,
            worker_name: ctx.listen.worker_name.clone(),
            event_report_period_ms: vs.event_report_period.map(|s| s.saturating_mul(1000)),
        })
    }

    fn run(&self, config: Config, stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(crate::run(config, stop))
    }

    fn run_on(&self, config: Config, stop: BoxFuture<()>, store: corus_mns::Store) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(crate::run_on(config, stop, store))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The lab's seed (lab/nrm/scp.json) is valid NRM and runs this NF.
    #[test]
    fn lab_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../lab/nrm/scp.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#""#).unwrap();
        let config = corus_mns::host::derive_seed(Scp, &me, &deployment).unwrap();
        println!("{config:?}");
    }
}
