//! The AUSF run from its managed objects (ADR 0006): an `AusfFunction`
//! (TS 28.541) under its `ManagedElement`.
//!
//! - PLMNs: `plmnInfoList`, the serving networks it authenticates for.
//! - SBI: the `sAP` of its `ManagedNFService`s.
//! - The NRF: found from `plmnInfoList` (TS 23.003 §28.3.2.3).
//! - The home network, named in A-KIDs: the first PLMN of `plmnInfoList`.
//! - Vendor data `corus-ausf`: a serving SCP, the UDM's and AAnF's
//!   addresses.

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, attributes, vsdata};
use serde::Deserialize;

use crate::config::{AanfConfig, Config, HomeNetwork, Plmn, SbiConfig, UdmConfig};

/// `vsData` of the `corus-ausf` container.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The serving SCP's API root (TS 23.501 §6.3.16).
    pub scp: Option<String>,
    pub udm: UdmConfig,
    pub aanf: AanfConfig,
    /// Seconds an authentication waits for the UE's answer.
    pub auth_context_lifetime: Option<u64>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Ausf;

/// The PLMN IDs of a `plmnInfoList`, each once.
fn plmns(list: Option<&serde_json::Value>) -> Result<Vec<Plmn>, MnsError> {
    let mut out: Vec<Plmn> = Vec::new();
    for info in list.and_then(serde_json::Value::as_array).into_iter().flatten() {
        let id = &info["plmnId"];
        let (Some(mcc), Some(mnc)) = (id["mcc"].as_str(), id["mnc"].as_str()) else {
            return Err(MnsError::validation("plmnInfoList: a plmnId without mcc and mnc"));
        };
        let plmn = Plmn {
            mcc: mcc.to_string(),
            mnc: mnc.to_string(),
        };
        if !out.contains(&plmn) {
            out.push(plmn);
        }
    }
    Ok(out)
}

impl Function for Ausf {
    type Config = Config;
    const CLASS: &'static str = "AusfFunction";
    const NF: &'static str = "ausf";

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let sap = host::sbi_sap(ctx.function)?;
        Ok(Config {
            plmn_list: plmns(attributes(ctx.function).get("plmnInfoList"))?,
            sbi: SbiConfig {
                bind: ctx.listen("sbi", "ManagedNFService", sap)?,
            },
            nrf: host::nrf_config(ctx, sap.ip(), vs.scp)?,
            udm: vs.udm,
            aanf: vs.aanf,
            home_network: host::plmn(ctx.function).map(|(mcc, mnc)| HomeNetwork { mcc, mnc }),
            auth_context_lifetime: vs.auth_context_lifetime,
        })
    }

    fn run(&self, config: Config, stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(crate::run(config, stop))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test seed (deploy/test/nrm/ausf.json) is valid NRM and runs this NF.
    #[test]
    fn test_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../deploy/test/nrm/ausf.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#""#).unwrap();
        let config = corus_mns::host::derive_seed(Ausf, &me, &deployment).unwrap();
        assert_eq!(
            config.plmn_list,
            [Plmn {
                mcc: "001".into(),
                mnc: "01".into()
            }]
        );
    }

    /// The benchmark's seed (bench/corus/nrm/ausf.json) runs this NF.
    #[test]
    fn bench_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../bench/corus/nrm/ausf.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#""#).unwrap();
        corus_mns::host::derive_seed(Ausf, &me, &deployment).unwrap();
    }
}
