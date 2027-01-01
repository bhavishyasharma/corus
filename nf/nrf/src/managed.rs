//! The NRF run from its managed objects (ADR 0006): an `NrfFunction`
//! (TS 28.541) under its `ManagedElement`.
//!
//! - PLMNs: `plmnInfoList`; with the NID of an SNPN in vendor data (`nid`).
//! - SBI: the `sAP` of its `ManagedNFService`s.
//! - Timers, and other PLMNs' NRFs that are not at TS 23.003's FQDN:
//!   vendor data `corus-nrf` (`nf-management`, `discovery`, `partners`).

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, attributes, vsdata};
use corus_sbi::interconnect::Plmn;
use serde::Deserialize;
use serde_json::Value;

use crate::config::{Config, DiscoveryConfig, NfManagementConfig, PartnerNrf, SbiConfig};

/// `vsData` of the `corus-nrf` container.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The NID, with the PLMN IDs of `plmnInfoList`, if the NRF is an SNPN's.
    pub nid: Option<String>,
    pub nf_management: NfManagementConfig,
    pub discovery: DiscoveryConfig,
    pub partners: Vec<PartnerNrf>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Nrf;

/// The PLMN IDs of a `plmnInfoList`, or with `nid` the SNPN's.
pub fn plmns(list: Option<&Value>, nid: Option<&str>) -> Result<Vec<Plmn>, MnsError> {
    let mut out: Vec<Plmn> = Vec::new();
    for info in list.and_then(Value::as_array).into_iter().flatten() {
        let id: Plmn =
            serde_json::from_value(info["plmnId"].clone()).map_err(|e| MnsError::validation(format!("plmnId: {e}")))?;
        let id = Plmn {
            nid: nid.map(str::to_string),
            ..id
        };
        if !out.contains(&id) {
            out.push(id);
        }
    }
    Ok(out)
}

impl Function for Nrf {
    type Config = Config;
    const CLASS: &'static str = "NrfFunction";
    const NF: &'static str = "nrf";
    const USES_NRF: bool = false;

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let sap = host::sbi_sap(ctx.function)?;
        let config = Config {
            plmn_list: plmns(attributes(ctx.function).get("plmnInfoList"), vs.nid.as_deref())?,
            sbi: SbiConfig {
                bind: ctx.listen("sbi", "ManagedNFService", sap)?,
                api_root: None,
            },
            nf_management: vs.nf_management,
            discovery: vs.discovery,
            partners: vs.partners,
        };
        config.check().map_err(|e| MnsError::validation(e.to_string()))?;
        Ok(config)
    }

    fn run(&self, config: Config, stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(crate::run(config, stop))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test seed (deploy/test/nrm/nrf.json) is valid NRM and runs this NF.
    #[test]
    fn test_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../deploy/test/nrm/nrf.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#""#).unwrap();
        let config = corus_mns::host::derive_seed(Nrf, &me, &deployment).unwrap();
        println!("{config:?}");
        // An SNPN's.
        let mut of_snpn = me.clone();
        let nrf = &mut of_snpn["NrfFunction"][0];
        nrf["VsDataContainer"] = serde_json::json!([{ "id": "1", "attributes": {
            "vsDataType": "corus-nrf", "vsDataFormatVersion": "corus-nrf/1", "vsData": { "nid": "000007ed9d5" },
        } }]);
        let of_snpn = corus_mns::host::derive_seed(Nrf, &of_snpn, &deployment).unwrap();
        assert_eq!(of_snpn.plmn_list.len(), config.plmn_list.len());
        assert!(
            of_snpn
                .plmn_list
                .iter()
                .all(|p| p.nid.as_deref() == Some("000007ed9d5"))
        );
    }

    /// The benchmark's seed (bench/corus/nrm/nrf.json) runs this NF.
    #[test]
    fn bench_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../bench/corus/nrm/nrf.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#""#).unwrap();
        corus_mns::host::derive_seed(Nrf, &me, &deployment).unwrap();
    }
}
