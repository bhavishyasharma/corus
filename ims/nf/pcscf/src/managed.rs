//! The P-CSCF run from its managed objects (ADR 0006): a `PCSCFFunction`
//! (TS 28.705 §4.3.12, see `corus_mns::ims_nrm`) under its
//! `ManagedElement`.
//!
//! - The NRF: found from `managedNFProfile.plmnList` (TS 23.003 §28.3.2.3).
//! - Vendor data `corus-pcscf`: its name, where it listens for SIP and
//!   its trust domain, a serving SCP, the home network's I-CSCF, and the
//!   P-Visited-Network-ID it adds, IPsec with UEs, and its `PcscfInfo`
//!   for the NRF (the DNNs it serves), and N5 to the PCF.

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, vsdata};
use serde::Deserialize;

use crate::config::{Config, SipConfig};

/// `vsData` of the `corus-pcscf` container.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The P-CSCF's SIP URI.
    pub name: Option<String>,
    pub sip: SipConfig,
    /// The serving SCP's API root (TS 23.501 §6.3.16).
    pub scp: Option<String>,
    pub icscf: Option<String>,
    pub visited_network_id: Option<String>,
    /// IPsec with UEs (TS 33.203 §7).
    pub ipsec: Option<crate::config::IpsecConfig>,
    /// What the NRF publishes about it (TS 29.510 `PcscfInfo`, as JSON).
    pub pcscf_info: Option<corus_sbi_models::NnrfNfManagementPcscfInfo>,
    /// N5 to the PCF: where its notifications come, and the BSF.
    pub n5: Option<crate::config::N5Config>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Pcscf;

impl Function for Pcscf {
    type Config = Config;
    const CLASS: &'static str = "PCSCFFunction";
    const NF: &'static str = "pcscf";

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let name = vs
            .name
            .ok_or_else(|| MnsError::validation("vsData corus-pcscf: name (the P-CSCF's SIP URI) is needed"))?;
        let managed = vs.sip.bind;
        let mut sip = vs.sip;
        sip.bind = ctx.listen("sip", "vsData corus-pcscf sip.bind", managed)?;
        let n5 = match vs.n5 {
            Some(mut n5) => {
                n5.bind = ctx.listen("n5", "vsData corus-pcscf n5.bind", n5.bind)?;
                Some(n5)
            }
            None => None,
        };
        Ok(Config {
            name,
            sip,
            nrf: host::nrf_config(ctx, managed.ip(), vs.scp)?,
            icscf: vs.icscf,
            visited_network_id: vs.visited_network_id,
            ipsec: vs.ipsec,
            pcscf_info: vs.pcscf_info,
            n5,
        })
    }

    fn run(&self, config: Config, stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(crate::run(config, stop))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The lab's seed (lab/nrm/pcscf.json) is valid NRM and runs this NF.
    #[test]
    fn lab_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../../lab/nrm/pcscf.json")).unwrap();
        let config = corus_mns::host::derive_seed(Pcscf, &me, &toml::Table::new()).unwrap();
        assert_eq!(config.sip.bind.port(), 5060);
        assert!(config.nrf.is_some(), "the NRF from the PLMN");
        assert!(config.icscf.is_some());
        let info = config.pcscf_info.expect("PcscfInfo");
        assert_eq!(info.dnn_list.iter().map(|d| d.as_str()).collect::<Vec<_>>(), ["ims"]);
    }
}
