//! The NEF run from its managed objects (ADR 0006): a `NefFunction`
//! (TS 28.541) under its `ManagedElement`.
//!
//! - SBI: the `sAP` of its `ManagedNFService`s.
//! - The NRF: found from `managedNFProfile.plmnList` (TS 23.003
//!   §28.3.2.3).
//! - CAPIF: used when `isCAPIFSup` is true, with the CAPIF core
//!   function's settings from vendor data `corus-nef` (`capif`).
//! - Vendor data `corus-nef`: a serving SCP, peers' addresses.

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, attributes, vsdata};
use serde::Deserialize;
use serde_json::Value;

use crate::config::{BsfConfig, CapifConfig, Config, SbiConfig, UdmConfig};

/// `vsData` of the `corus-nef` container.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The serving SCP's API root (TS 23.501 §6.3.16).
    pub scp: Option<String>,
    pub udm: UdmConfig,
    pub bsf: BsfConfig,
    pub capif: Option<CapifConfig>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Nef;

impl Function for Nef {
    type Config = Config;
    const CLASS: &'static str = "NefFunction";
    const NF: &'static str = "nef";

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let sap = host::sbi_sap(ctx.function)?;
        let capif_supported = attributes(ctx.function).get("isCAPIFSup").and_then(Value::as_bool) == Some(true);
        let capif = match (capif_supported, vs.capif) {
            (true, Some(c)) => Some(c),
            (true, None) => {
                return Err(MnsError::validation(
                    "isCAPIFSup is true, but vendor data corus-nef has no capif settings",
                ));
            }
            (false, _) => None,
        };
        Ok(Config {
            sbi: SbiConfig {
                bind: ctx.listen("sbi", "ManagedNFService", sap)?,
            },
            nrf: host::nrf_config(ctx, sap.ip(), vs.scp)?,
            udm: vs.udm,
            bsf: vs.bsf,
            capif,
        })
    }

    fn run(&self, config: Config, stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(crate::run(config, stop))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test seed (deploy/test/nrm/nef.json) is valid NRM and runs this NF.
    #[test]
    fn test_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../deploy/test/nrm/nef.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#""#).unwrap();
        let config = corus_mns::host::derive_seed(Nef, &me, &deployment).unwrap();
        println!("{config:?}");
    }
}
