//! The SMSF run from its managed objects (ADR 0006): an `SmsfFunction`
//! (TS 28.541) under its `ManagedElement`.
//!
//! - SBI: the `sAP` of its `ManagedNFService`s.
//! - The NRF: found from `plmnIdList` (TS 23.003 §28.3.2.3).
//! - Vendor data `corus-smsf`: a serving SCP, the SMS service centre
//!   address, peers' addresses, the store size.

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, vsdata};
use serde::Deserialize;

use crate::config::{Config, SbiConfig};

/// `vsData` of the `corus-smsf` container.
#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The serving SCP's API root (TS 23.501 §6.3.16).
    pub scp: Option<String>,
    pub sc_address: String,
    pub udm_api_root: Option<String>,
    pub amf_api_root: Option<String>,
    pub max_stored: usize,
}

impl Default for VsData {
    fn default() -> Self {
        let c = Config::default();
        VsData {
            scp: None,
            sc_address: c.sc_address,
            udm_api_root: c.udm_api_root,
            amf_api_root: c.amf_api_root,
            max_stored: c.max_stored,
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Smsf;

impl Function for Smsf {
    type Config = Config;
    const CLASS: &'static str = "SmsfFunction";
    const NF: &'static str = "smsf";

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let sap = host::sbi_sap(ctx.function)?;
        let config = Config {
            sbi: SbiConfig {
                bind: ctx.listen("sbi", "ManagedNFService", sap)?,
            },
            nrf: host::nrf_config(ctx, sap.ip(), vs.scp)?,
            sc_address: vs.sc_address,
            udm_api_root: vs.udm_api_root,
            amf_api_root: vs.amf_api_root,
            max_stored: vs.max_stored,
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

    /// The test seed (deploy/test/nrm/smsf.json) is valid NRM and runs this NF.
    #[test]
    fn test_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../deploy/test/nrm/smsf.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#""#).unwrap();
        let config = corus_mns::host::derive_seed(Smsf, &me, &deployment).unwrap();
        println!("{config:?}");
    }
}
