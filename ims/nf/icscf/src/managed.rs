//! The I-CSCF run from its managed objects (ADR 0006): an `ICSCFFunction`
//! (TS 28.705 §4.3.6, see `corus_mns::ims_nrm`) under its
//! `ManagedElement`.
//!
//! - The NRF (to register, and to discover the HSS): found from
//!   `managedNFProfile.plmnList` (TS 23.003 §28.3.2.3).
//! - Vendor data `corus-icscf`: its name, where it listens for SIP, a
//!   serving SCP, a fixed HSS, the home domains, the S-CSCFs it knows
//!   with their capabilities, and the BGCF for numbers the HSS does not
//!   know.

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, vsdata};
use serde::Deserialize;

use crate::config::{Config, HssConfig, KnownScscf, SipConfig};

/// `vsData` of the `corus-icscf` container.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The I-CSCF's SIP URI.
    pub name: Option<String>,
    pub sip: SipConfig,
    /// The serving SCP's API root (TS 23.501 §6.3.16).
    pub scp: Option<String>,
    pub hss: HssConfig,
    pub domains: Vec<String>,
    pub scscfs: Vec<KnownScscf>,
    pub bgcf: Option<String>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Icscf;

impl Function for Icscf {
    type Config = Config;
    const CLASS: &'static str = "ICSCFFunction";
    const NF: &'static str = "icscf";

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let name = vs
            .name
            .ok_or_else(|| MnsError::validation("vsData corus-icscf: name (the I-CSCF's SIP URI) is needed"))?;
        if vs.domains.is_empty() {
            return Err(MnsError::validation(
                "vsData corus-icscf: domains (the home domains it serves) is needed",
            ));
        }
        if let Some(bgcf) = &vs.bgcf
            && !matches!(corus_sip::Uri::parse(bgcf), Ok(corus_sip::Uri::Sip(_)))
        {
            return Err(MnsError::validation(format!(
                "vsData corus-icscf: bgcf: {bgcf} is not a SIP URI"
            )));
        }
        let managed = vs.sip.bind;
        let mut sip = vs.sip;
        sip.bind = ctx.listen("sip", "vsData corus-icscf sip.bind", managed)?;
        Ok(Config {
            name,
            sip,
            nrf: host::nrf_config(ctx, managed.ip(), vs.scp)?,
            hss: vs.hss,
            domains: vs.domains,
            scscfs: vs.scscfs,
            bgcf: vs.bgcf,
        })
    }

    fn run(&self, config: Config, stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(crate::run(config, stop))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test seed (deploy/test/nrm/icscf.json) is valid NRM and runs this NF.
    #[test]
    fn test_seed() {
        let me: serde_json::Value =
            serde_json::from_str(include_str!("../../../../deploy/test/nrm/icscf.json")).unwrap();
        let config = corus_mns::host::derive_seed(Icscf, &me, &toml::Table::new()).unwrap();
        assert_eq!(config.sip.bind.port(), 4060);
        assert!(config.nrf.is_some(), "the NRF from the PLMN");
        assert_eq!(config.scscfs.len(), 1);
    }
}
