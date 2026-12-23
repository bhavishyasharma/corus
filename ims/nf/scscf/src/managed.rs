//! The S-CSCF run from its managed objects (ADR 0006): an `SCSFFunction`
//! (TS 28.705 §4.3.13, see `corus_mns::ims_nrm`) under its
//! `ManagedElement`.
//!
//! - SBI (the HSS's deregistration notifications): the `sAP` of its
//!   `ManagedNFService`s.
//! - The NRF: found from `managedNFProfile.plmnList` (TS 23.003 §28.3.2.3).
//! - Vendor data `corus-scscf`: its name (the SIP URI the HSS and the
//!   I-CSCFs know it by), where it listens for SIP, a serving SCP, a fixed
//!   HSS, the I-CSCF for originating requests, the home domains and the
//!   registration timers, P-CSCF restoration, the shared iFC sets and
//!   ISC timing.

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, vsdata};
use serde::Deserialize;

use crate::config::{
    Config, HssConfig, IfcSet, IscConfig, RegistrationConfig, RestorationConfig, SbiConfig, SipConfig,
};

/// `vsData` of the `corus-scscf` container.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The S-CSCF's SIP URI (`cscfServerName`).
    pub name: Option<String>,
    pub sip: SipConfig,
    /// The serving SCP's API root (TS 23.501 §6.3.16).
    pub scp: Option<String>,
    pub hss: HssConfig,
    pub icscf: Option<String>,
    pub bgcf: Option<String>,
    pub domains: Vec<String>,
    pub registration: RegistrationConfig,
    pub restoration: RestorationConfig,
    pub ifc_sets: Vec<IfcSet>,
    pub isc: IscConfig,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Scscf;

impl Function for Scscf {
    type Config = Config;
    const CLASS: &'static str = "SCSFFunction";
    const NF: &'static str = "scscf";

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let name = vs
            .name
            .ok_or_else(|| MnsError::validation("vsData corus-scscf: name (the S-CSCF's SIP URI) is needed"))?;
        if vs.domains.is_empty() {
            return Err(MnsError::validation(
                "vsData corus-scscf: domains (the home domains it registers users of) is needed",
            ));
        }
        let sap = host::sbi_sap(ctx.function)?;
        let mut sip = vs.sip;
        sip.bind = ctx.listen("sip", "vsData corus-scscf sip.bind", sip.bind)?;
        Ok(Config {
            name,
            sip,
            sbi: SbiConfig {
                bind: ctx.listen("sbi", "ManagedNFService", sap)?,
            },
            nrf: host::nrf_config(ctx, sap.ip(), vs.scp)?,
            hss: vs.hss,
            icscf: vs.icscf,
            bgcf: vs.bgcf,
            domains: vs.domains,
            registration: vs.registration,
            restoration: vs.restoration,
            ifc_sets: vs.ifc_sets,
            isc: vs.isc,
        })
    }

    fn run(&self, config: Config, stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(crate::run(config, stop))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test seed (deploy/test/nrm/scscf.json) is valid NRM and runs this NF.
    #[test]
    fn test_seed() {
        let me: serde_json::Value =
            serde_json::from_str(include_str!("../../../../deploy/test/nrm/scscf.json")).unwrap();
        let config = corus_mns::host::derive_seed(Scscf, &me, &toml::Table::new()).unwrap();
        assert_eq!(config.name, "sip:scscf.ims.mnc001.mcc001.3gppnetwork.org:6060");
        assert_eq!(config.sip.bind.port(), 6060);
        assert_eq!(config.sbi.bind.port(), 7795);
        assert!(config.nrf.is_some(), "the NRF from the PLMN");
        assert_eq!(config.domains, ["ims.mnc001.mcc001.3gppnetwork.org"]);
        assert_eq!(config.ifc_sets.len(), 1, "the MMTel AS's iFCs");
    }
}
