//! The BGCF run from its managed objects (ADR 0006): a `BGCFFunction`
//! (TS 28.705 §4.3.2, see `corus_mns::ims_nrm`) under its
//! `ManagedElement`.
//!
//! The BGCF has no NF type in TS 29.510, so it does not register with
//! the NRF: the CSCFs name it by its SIP URI.
//!
//! - Vendor data `corus-bgcf`: its name, where it listens for SIP, and
//!   its routes.

use corus_mns::host::{BoxFuture, Context, Function};
use corus_mns::{MnsError, vsdata};
use serde::Deserialize;

use crate::config::{Config, Route, SipConfig};

/// `vsData` of the `corus-bgcf` container.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The BGCF's SIP URI.
    pub name: Option<String>,
    pub sip: SipConfig,
    pub routes: Vec<Route>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Bgcf;

impl Function for Bgcf {
    type Config = Config;
    const CLASS: &'static str = "BGCFFunction";
    const NF: &'static str = "bgcf";
    const USES_NRF: bool = false;

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let name = vs
            .name
            .ok_or_else(|| MnsError::validation("vsData corus-bgcf: name (the BGCF's SIP URI) is needed"))?;
        for (i, route) in vs.routes.iter().enumerate() {
            if route.numbers.is_empty() && route.domains.is_empty() {
                return Err(MnsError::validation(format!(
                    "vsData corus-bgcf: routes[{i}] takes nothing: give numbers or domains"
                )));
            }
            if !matches!(corus_sip::Uri::parse(&route.next_hop), Ok(corus_sip::Uri::Sip(_))) {
                return Err(MnsError::validation(format!(
                    "vsData corus-bgcf: routes[{i}].next-hop: {} is not a SIP URI",
                    route.next_hop
                )));
            }
        }
        let mut sip = vs.sip;
        sip.bind = ctx.listen("sip", "vsData corus-bgcf sip.bind", sip.bind)?;
        Ok(Config {
            name,
            sip,
            routes: vs.routes,
        })
    }

    fn run(&self, config: Config, stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(crate::run(config, stop))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn function(routes: serde_json::Value) -> serde_json::Value {
        json!({
            "id": "bgcf-0",
            "BGCFFunction": [{
                "id": "1",
                "VsDataContainer": [{ "id": "corus", "attributes": {
                    "vsDataType": "corus-bgcf",
                    "vsDataFormatVersion": "corus-bgcf/1",
                    "vsData": {
                        "name": "sip:bgcf.ims.mnc001.mcc001.3gppnetwork.org:5060",
                        "sip": { "bind": "127.0.0.1:5060" },
                        "routes": routes,
                    },
                }}],
            }],
        })
    }

    #[test]
    fn bgcf_function() {
        let me = function(json!([
            { "numbers": ["+"], "next-hop": "sip:ibcf.ims.mnc001.mcc001.3gppnetwork.org", "kind": "ibcf" },
        ]));
        let config = corus_mns::host::derive_seed(Bgcf, &me, &toml::Table::new()).unwrap();
        assert_eq!(config.sip.bind.port(), 5060);
        assert_eq!(config.routes.len(), 1);
    }

    #[test]
    fn routes_are_checked() {
        let empty = function(json!([{ "next-hop": "sip:ibcf.example", "kind": "ibcf" }]));
        assert!(corus_mns::host::derive_seed(Bgcf, &empty, &toml::Table::new()).is_err());
        let tel = function(json!([{ "numbers": ["+"], "next-hop": "tel:+1", "kind": "ibcf" }]));
        assert!(corus_mns::host::derive_seed(Bgcf, &tel, &toml::Table::new()).is_err());
    }
}
