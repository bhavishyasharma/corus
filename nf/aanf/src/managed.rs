//! The AAnF run from its managed objects (ADR 0006): an `AanfFunction`
//! (TS 28.541) under its `ManagedElement`.
//!
//! - SBI: the `sAP` of its `ManagedNFService`s.
//! - The NRF: found from `pLMNInfoList` (TS 23.003 §28.3.2.3).
//! - Vendor data `corus-aanf`: a serving SCP, the AKMA policy.

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, vsdata};
use serde::Deserialize;

use crate::config::{Config, Policy, SbiConfig};

/// `vsData` of the `corus-aanf` container.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The serving SCP's API root (TS 23.501 §6.3.16).
    pub scp: Option<String>,
    pub policy: Policy,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Aanf;

impl Function for Aanf {
    type Config = Config;
    const CLASS: &'static str = "AanfFunction";
    const NF: &'static str = "aanf";

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let sap = host::sbi_sap(ctx.function)?;
        Ok(Config {
            sbi: SbiConfig {
                bind: ctx.listen("sbi", "ManagedNFService", sap)?,
            },
            nrf: host::nrf_config(ctx, sap.ip(), vs.scp)?,
            policy: vs.policy,
        })
    }

    fn run(&self, config: Config, stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(crate::run(config, stop))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed() {
        let me = serde_json::json!({
            "id": "aanf-0",
            "AanfFunction": [{
                "id": "1",
                "attributes": {
                    "pLMNInfoList": [{ "plmnId": { "mcc": "001", "mnc": "01" }, "snssai": { "sst": 1 } }]
                },
                "ManagedNFService": [{
                    "id": "sbi",
                    "attributes": {
                        "nFServiceType": "OTHERS",
                        "sAP": { "host": "127.0.0.1", "port": 7797 },
                        "administrativeState": "UNLOCKED"
                    }
                }],
                "VsDataContainer": [{
                    "id": "corus",
                    "attributes": {
                        "vsDataType": "corus-aanf",
                        "vsDataFormatVersion": "corus-aanf/1",
                        "vsData": { "policy": { "afs": ["xcap.ims.example.org"], "kaf-lifetime": 600 } }
                    }
                }]
            }]
        });
        let deployment: toml::Table = toml::from_str("").unwrap();
        let config = corus_mns::host::derive_seed(Aanf, &me, &deployment).unwrap();
        assert_eq!(config.sbi.bind.port(), 7797);
        assert_eq!(config.policy.kaf_lifetime, 600);
    }

    /// The test seed (deploy/test/nrm/aanf.json) is valid NRM and runs this NF.
    #[test]
    fn test_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../deploy/test/nrm/aanf.json")).unwrap();
        corus_mns::validate::check_class("AanfFunction", &me["AanfFunction"][0]).unwrap();
        let config = corus_mns::host::derive_seed(Aanf, &me, &toml::Table::new()).unwrap();
        assert_eq!(config.sbi.bind.port(), 7797);
        assert!(config.nrf.is_some(), "the NRF from the PLMN");
    }
}
