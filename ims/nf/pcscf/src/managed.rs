//! The P-CSCF run from its managed objects (ADR 0006): a `PCSCFFunction`
//! (TS 28.705 §4.3.12, see `corus_mns::ims_nrm`) under its
//! `ManagedElement`.
//!
//! - The NRF: found from `managedNFProfile.plmnList` (TS 23.003 §28.3.2.3).
//! - Vendor data `corus-pcscf`: its name, where it listens for SIP and
//!   its trust domain, a serving SCP, the home network's I-CSCF, and the
//!   P-Visited-Network-ID it adds, IPsec with UEs, and its `PcscfInfo`
//!   for the NRF (the DNNs it serves), N5 to the PCF, and the IMS-AGW.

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
    /// The IMS-AGW: which sessions' media it relays, and its addresses.
    pub media: Option<crate::config::MediaConfig>,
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
        if let Some(media) = &vs.media {
            media
                .check()
                .map_err(|e| MnsError::validation(format!("vsData corus-pcscf {e}")))?;
        }
        let managed = vs.sip.bind;
        let mut sip = vs.sip;
        sip.bind = ctx.listen("sip", "vsData corus-pcscf sip.bind", managed)?;
        // The NRF's profile names its SBI's address, where the PCF's
        // notifications come; without N5, its SIP address. Its Gm address is
        // in PcscfInfo.
        let advertise = vs.n5.as_ref().map_or(managed.ip(), |n5| n5.bind.ip());
        let n5 = match vs.n5 {
            Some(mut n5) => {
                let managed = n5.bind;
                // N5 notifications are the P-CSCF's SBI (deploy/vnf/pcscf).
                n5.bind = ctx.listen("sbi", "vsData corus-pcscf n5.bind", managed)?;
                n5.address = (n5.bind != managed && !managed.ip().is_unspecified()).then_some(managed.ip());
                Some(n5)
            }
            None => None,
        };
        // Listening on all the pod's addresses, it is still reached at the
        // managed one.
        let address = (sip.bind != managed && !managed.ip().is_unspecified()).then_some(managed.ip());
        Ok(Config {
            name,
            sip,
            nrf: host::nrf_config(ctx, advertise, vs.scp)?,
            icscf: vs.icscf,
            visited_network_id: vs.visited_network_id,
            ipsec: vs.ipsec,
            pcscf_info: vs.pcscf_info,
            n5,
            media: vs.media,
            address,
        })
    }

    fn run(&self, config: Config, stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(crate::run(config, stop))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test seed (deploy/test/nrm/pcscf.json) is valid NRM and runs this NF.
    #[test]
    fn test_seed() {
        let me: serde_json::Value =
            serde_json::from_str(include_str!("../../../../deploy/test/nrm/pcscf.json")).unwrap();
        let config = corus_mns::host::derive_seed(Pcscf, &me, &toml::Table::new()).unwrap();
        assert_eq!(config.sip.bind.port(), 5060);
        assert!(config.nrf.is_some(), "the NRF from the PLMN");
        assert!(config.icscf.is_some());
        let info = config.pcscf_info.expect("PcscfInfo");
        assert_eq!(info.dnn_list.iter().map(|d| d.as_str()).collect::<Vec<_>>(), ["ims"]);
        // The IMS-AGW, relaying every call on Gm, with its fast path.
        let media = config.media.expect("media");
        assert_eq!(media.anchor, crate::config::Anchor::Always);
        assert_eq!(media.access[0].interface.as_deref(), Some("gm"));
        assert!(media.fast_path.is_some());
    }

    /// In its VNF's pod (deploy/vnf/pcscf), the P-CSCF listens on all
    /// addresses, at the ports the VNFD declares, but UEs are still told
    /// its managed SIP address (its Gm) and the PCF its managed N5 address.
    #[test]
    fn in_a_pod() {
        use corus_mns::host::{Listen, Settings, derive_seed_with};
        let me: serde_json::Value =
            serde_json::from_str(include_str!("../../../../deploy/test/nrm/pcscf.json")).unwrap();
        let settings = Settings {
            listen: Listen {
                any: true,
                ports: [("sip".to_string(), 5060), ("sbi".to_string(), 7796)].into(),
            },
            ..Settings::default()
        };
        let config = derive_seed_with(Pcscf, &me, settings).unwrap();
        assert!(config.sip.bind.ip().is_unspecified());
        assert_eq!(config.address, Some("10.201.0.1".parse().unwrap()));
        let n5 = config.n5.as_ref().unwrap();
        assert!(n5.bind.ip().is_unspecified());
        assert_eq!(n5.address, Some("127.0.0.1".parse().unwrap()));
        let info = crate::pcscf_info(&config, config.address.unwrap()).unwrap();
        assert_eq!(info.gm_ipv4_addresses.len(), 1);
        // Its SBI's address to the NRF, its Gm address in PcscfInfo.
        assert_eq!(config.nrf.unwrap().advertise, Some("127.0.0.1".parse().unwrap()));

        // Outside a pod, it listens on the managed addresses themselves.
        let config = corus_mns::host::derive_seed(Pcscf, &me, &toml::Table::new()).unwrap();
        assert_eq!(config.address, None);
        assert_eq!(config.n5.unwrap().address, None);
    }
}
