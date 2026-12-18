//! The PCF run from its managed objects (ADR 0006): a `PcfFunction`
//! (TS 28.541) under its `ManagedElement`.
//!
//! - SBI: the `sAP` of its `ManagedNFService`s.
//! - The NRF: found from `pLMNInfoList` (TS 23.003 §28.3.2.3).
//! - Vendor data `corus-pcf`: a serving SCP, peers' addresses, and the
//!   PCF's policy: defaults, SM and AM policy rules, PCC rules, URSP rules
//!   and QoS references. (The NRM's `PredefinedPccRuleSet` is the SMF's
//!   set of predefined rules, not PCF policy.)

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, vsdata};
use serde::Deserialize;

use crate::config::{
    AmPolicyRule, AmfConfig, BsfConfig, ChfConfig, Config, Defaults, PccRuleConfig, QosReferenceConfig, SbiConfig,
    SmPolicyRule, UdrConfig, UrspRuleConfig,
};

/// `vsData` of the `corus-pcf` container.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The serving SCP's API root (TS 23.501 §6.3.16).
    pub scp: Option<String>,
    pub udr: UdrConfig,
    pub amf: AmfConfig,
    pub chf: ChfConfig,
    pub bsf: BsfConfig,
    pub defaults: Defaults,
    pub sm_policies: Vec<SmPolicyRule>,
    pub am_policies: Vec<AmPolicyRule>,
    pub pcc_rules: Vec<PccRuleConfig>,
    pub ursp_rules: Vec<UrspRuleConfig>,
    pub qos_references: Vec<QosReferenceConfig>,
    pub media: crate::config::MediaConfig,
    pub ue_requests: crate::config::UeRequestConfig,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Pcf;

impl Function for Pcf {
    type Config = Config;
    const CLASS: &'static str = "PcfFunction";
    const NF: &'static str = "pcf";

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let sap = host::sbi_sap(ctx.function)?;
        let config = Config {
            sbi: SbiConfig {
                bind: ctx.listen("sbi", "ManagedNFService", sap)?,
            },
            nrf: host::nrf_config(ctx, sap.ip(), vs.scp)?,
            udr: vs.udr,
            amf: vs.amf,
            chf: vs.chf,
            bsf: vs.bsf,
            defaults: vs.defaults,
            sm_policies: vs.sm_policies,
            am_policies: vs.am_policies,
            pcc_rules: vs.pcc_rules,
            ursp_rules: vs.ursp_rules,
            qos_references: vs.qos_references,
            media: vs.media,
            ue_requests: vs.ue_requests,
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

    /// The lab's seed (lab/nrm/pcf.json) is valid NRM and runs this NF.
    #[test]
    fn lab_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../lab/nrm/pcf.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#""#).unwrap();
        let config = corus_mns::host::derive_seed(Pcf, &me, &deployment).unwrap();
        println!("{config:?}");
    }

    /// The benchmark's seed (lab/bench/corus/nrm/pcf.json) runs this NF.
    #[test]
    fn bench_seed() {
        let me: serde_json::Value =
            serde_json::from_str(include_str!("../../../lab/bench/corus/nrm/pcf.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#""#).unwrap();
        corus_mns::host::derive_seed(Pcf, &me, &deployment).unwrap();
    }
}
