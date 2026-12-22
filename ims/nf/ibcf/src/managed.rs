//! The IBCF run from its managed objects (ADR 0006): an `IBCFFunction`
//! under its `ManagedElement`. TS 28.705 has no IBCF class; this one is
//! corus's, in the shape of TS 28.705's (see `corus_mns::ims_nrm`).
//!
//! The IBCF has no NF type in TS 29.510, so it does not register with
//! the NRF: the BGCF names it by its SIP URI.
//!
//! - Vendor data `corus-ibcf`: its name, where it listens for SIP, the
//!   home network's addresses, the I-CSCF, and its peers.

use corus_mns::host::{BoxFuture, Context, Function};
use corus_mns::{MnsError, vsdata};
use serde::Deserialize;

use crate::config::{Config, Peer, SipConfig};

/// `vsData` of the `corus-ibcf` container.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The IBCF's SIP URI.
    pub name: Option<String>,
    pub sip: SipConfig,
    pub home: Vec<String>,
    pub icscf: Option<String>,
    pub record_route: Option<bool>,
    pub peers: Vec<Peer>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Ibcf;

impl Function for Ibcf {
    type Config = Config;
    const CLASS: &'static str = "IBCFFunction";
    const NF: &'static str = "ibcf";
    const USES_NRF: bool = false;

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let invalid = |what: String| MnsError::validation(format!("vsData corus-ibcf: {what}"));
        let name = vs
            .name
            .ok_or_else(|| invalid("name (the IBCF's SIP URI) is needed".into()))?;
        let icscf = vs
            .icscf
            .ok_or_else(|| invalid("icscf (where requests from peers go) is needed".into()))?;
        if vs.home.is_empty() {
            return Err(invalid("home (the home network's addresses) is needed".into()));
        }
        let mut sip = vs.sip;
        sip.bind = ctx.listen("sip", "vsData corus-ibcf sip.bind", sip.bind)?;
        let config = Config {
            name,
            sip,
            home: vs.home,
            icscf,
            record_route: vs.record_route.unwrap_or(true),
            peers: vs.peers,
        };
        config.check().map_err(invalid)?;
        Ok(config)
    }

    fn run(&self, config: Config, stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(crate::run(config, stop))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn function(peers: serde_json::Value) -> serde_json::Value {
        json!({
            "id": "ibcf-0",
            "IBCFFunction": [{
                "id": "1",
                "VsDataContainer": [{ "id": "corus", "attributes": {
                    "vsDataType": "corus-ibcf",
                    "vsDataFormatVersion": "corus-ibcf/1",
                    "vsData": {
                        "name": "sip:ibcf.ims.mnc001.mcc001.3gppnetwork.org:5060",
                        "sip": { "bind": "127.0.0.1:5060" },
                        "home": ["10.0.0.0/8"],
                        "icscf": "sip:icscf.ims.mnc001.mcc001.3gppnetwork.org:5060",
                        "peers": peers,
                    },
                }}],
            }],
        })
    }

    #[test]
    fn ibcf_function() {
        let me = function(json!([{
            "name": "trunk", "uri": "sip:192.0.2.10:5060", "addresses": ["192.0.2.0/24"],
            "numbers": ["+"], "screen": ["User-Agent"],
        }]));
        let config = corus_mns::host::derive_seed(Ibcf, &me, &toml::Table::new()).unwrap();
        assert!(config.record_route);
        assert_eq!(config.peers[0].name, "trunk");
        assert!(!config.peers[0].trusted);
    }

    #[test]
    fn peers_are_checked() {
        let screened = function(json!([{
            "name": "trunk", "uri": "sip:192.0.2.10", "addresses": ["192.0.2.0/24"], "screen": ["authorization"],
        }]));
        assert!(corus_mns::host::derive_seed(Ibcf, &screened, &toml::Table::new()).is_err());
        let nowhere = function(json!([{ "name": "trunk", "uri": "sip:192.0.2.10", "addresses": [] }]));
        assert!(corus_mns::host::derive_seed(Ibcf, &nowhere, &toml::Table::new()).is_err());
    }
}
