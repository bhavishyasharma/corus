//! The UDM run from its managed objects (ADR 0006): a `UdmFunction`
//! (TS 28.541) under its `ManagedElement`.
//!
//! - SBI: the `sAP` of its `ManagedNFService`s.
//! - `udmInfo`: the subscribers it serves, in its NF profile.
//! - The NRF: found from `pLMNInfoList` (TS 23.003 §28.3.2.3); with the NID
//!   of an SNPN in vendor data (`nid`).
//! - Vendor data `corus-udm`: a serving SCP, the UDR's and AUSF's
//!   addresses, the files of the home network private keys for SUCIs
//!   (`suci`) and of the keys that subscribers' keys are protected with
//!   (`key-protection`), parameters of TUAK (`tuak`), and the policy for AMF registrations (`uecm`) and for
//!   consumers' caches (`sdm`).

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, attributes, vsdata};
use serde::Deserialize;

use crate::config::{
    AusfConfig, Config, KeyProtection, SbiConfig, SdmConfig, SuciKey, TuakParameters, UdrConfig, UecmConfig,
};

/// `vsData` of the `corus-udm` container.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The serving SCP's API root (TS 23.501 §6.3.16).
    pub scp: Option<String>,
    pub udr: UdrConfig,
    /// Home network private keys (TS 33.501 Annex C), by file.
    pub suci: Vec<SuciKey>,
    /// The keys that protect subscribers' keys, by file.
    pub key_protection: Vec<KeyProtection>,
    /// Parameters of TUAK, by `algorithmId`.
    pub tuak: Vec<TuakParameters>,
    pub ausf: AusfConfig,
    /// Roaming partners and whether a registration needs a successful
    /// authentication.
    pub uecm: UecmConfig,
    /// How long consumers may keep subscription data.
    pub sdm: SdmConfig,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Udm;

impl Function for Udm {
    type Config = Config;
    const CLASS: &'static str = "UdmFunction";
    const NF: &'static str = "udm";

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let sap = host::sbi_sap(ctx.function)?;
        Ok(Config {
            sbi: SbiConfig {
                bind: ctx.listen("sbi", "ManagedNFService", sap)?,
            },
            nrf: host::nrf_config(ctx, sap.ip(), vs.scp)?,
            nid: vsdata::nid(ctx.function).map(str::to_string),
            udr: vs.udr,
            suci: vs.suci,
            key_protection: vs.key_protection,
            tuak: vs.tuak,
            ausf: vs.ausf,
            uecm: vs.uecm,
            sdm: vs.sdm,
            udm_info: attributes(ctx.function)
                .get("udmInfo")
                .map(|info| serde_json::from_value(info.clone()))
                .transpose()
                .map_err(|e| MnsError::validation(format!("udmInfo: {e}")))?,
        })
    }

    fn run(&self, config: Config, stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(crate::run(config, stop))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test seed (deploy/test/nrm/udm.json) is valid NRM and runs this NF.
    #[test]
    fn test_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../deploy/test/nrm/udm.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#""#).unwrap();
        let config = corus_mns::host::derive_seed(Udm, &me, &deployment).unwrap();
        println!("{config:?}");
    }

    /// The keys' files, in the vendor data as deploy/README.md has them.
    #[test]
    fn keys() {
        let mut me: serde_json::Value =
            serde_json::from_str(include_str!("../../../deploy/test/nrm/udm.json")).unwrap();
        let vs = &mut me["UdmFunction"][0]["VsDataContainer"][0]["attributes"]["vsData"];
        vs["suci"] = serde_json::json!([{ "id": 1, "scheme": 1, "private-key-file": "/etc/corus-keys/suci-1" }]);
        vs["key-protection"] =
            serde_json::json!([{ "id": "subscribers-1", "key-file": "/etc/corus-keys/subscribers-1" }]);
        vs["tuak"] = serde_json::json!([{ "id": "tuak-128", "res-bits": 128 }]);
        let config = corus_mns::host::derive_seed(Udm, &me, &toml::Table::new()).unwrap();
        assert_eq!((config.tuak[0].res_bits, config.tuak[0].keccak_iterations), (128, 1));
        assert_eq!((config.suci[0].id, config.suci[0].scheme), (1, 1));
        assert_eq!(config.key_protection[0].id, "subscribers-1");
        assert!(config.key_protection[0].key_file.ends_with("subscribers-1"));
    }

    /// The benchmark's seed (bench/corus/nrm/udm.json) runs this NF.
    #[test]
    fn bench_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../bench/corus/nrm/udm.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#""#).unwrap();
        corus_mns::host::derive_seed(Udm, &me, &deployment).unwrap();
    }
}
