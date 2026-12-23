//! The IBCF run from its managed objects (ADR 0006): an `IBCFFunction`
//! under its `ManagedElement`. TS 28.705 has no IBCF class; this one is
//! corus's, in the shape of TS 28.705's (see `corus_mns::ims_nrm`).
//!
//! The IBCF has no NF type in TS 29.510, so it does not register with
//! the NRF: the BGCF names it by its SIP URI.
//!
//! - Vendor data `corus-ibcf`: its name, where it listens for SIP, the
//!   home network's addresses, the I-CSCF, its peers, and topology
//!   hiding's network and domains (`thig`).
//! - The bootstrap's `[deployment.thig]`: topology hiding's key, `key`
//!   (hexadecimal) or `key-file` (a file holding it, such as a mounted
//!   Secret). A secret, so not in the managed objects.

use corus_mns::host::{BoxFuture, Context, Function};
use corus_mns::{MnsError, vsdata};
use serde::Deserialize;

use crate::config::{Config, Peer, SipConfig, Thig};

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
    pub thig: Option<VsThig>,
}

/// Topology hiding in `vsData`: all but its key.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsThig {
    pub network: String,
    #[serde(default)]
    pub domains: Vec<String>,
}

/// The NF's own deployment.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct Deployment {
    thig: Option<ThigKey>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct ThigKey {
    key: Option<String>,
    key_file: Option<std::path::PathBuf>,
}

impl ThigKey {
    fn read(&self) -> Result<String, String> {
        match (&self.key, &self.key_file) {
            // An empty key: a deployment that left its setting out.
            (Some(key), None) if key.is_empty() => Err("its key is empty".into()),
            (Some(key), None) => Ok(key.clone()),
            (None, Some(path)) => std::fs::read_to_string(path)
                .map(|k| k.trim().to_string())
                .map_err(|e| format!("{}: {e}", path.display())),
            _ => Err("one of key and key-file is needed".into()),
        }
    }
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
        let thig = match vs.thig {
            Some(VsThig { network, domains }) => {
                let deployment: Deployment = ctx.deployment()?;
                let key = deployment
                    .thig
                    .ok_or_else(|| {
                        MnsError::limitation("topology hiding needs its key in the bootstrap's [deployment.thig]")
                    })?
                    .read()
                    .map_err(|e| MnsError::limitation(format!("the bootstrap's [deployment.thig]: {e}")))?;
                Some(Thig { network, domains, key })
            }
            None => None,
        };
        let config = Config {
            name,
            sip,
            home: vs.home,
            icscf,
            record_route: vs.record_route.unwrap_or(true),
            peers: vs.peers,
            thig,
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
    fn topology_hiding_takes_its_key_from_the_deployment() {
        let mut me = function(json!([]));
        me["IBCFFunction"][0]["VsDataContainer"][0]["attributes"]["vsData"]["thig"] =
            json!({ "network": "ims.mnc001.mcc001.3gppnetwork.org", "domains": ["ims.mnc001.mcc001.3gppnetwork.org"] });
        assert!(corus_mns::host::derive_seed(Ibcf, &me, &toml::Table::new()).is_err());
        let deployment: toml::Table = toml::from_str(&format!("[thig]\nkey = \"{}\"", "ab".repeat(32))).unwrap();
        let config = corus_mns::host::derive_seed(Ibcf, &me, &deployment).unwrap();
        let thig = config.thig.unwrap();
        assert_eq!(thig.network, "ims.mnc001.mcc001.3gppnetwork.org");
        assert_eq!(thig.key, "ab".repeat(32));
        let short: toml::Table = toml::from_str("[thig]\nkey = \"abcd\"").unwrap();
        assert!(corus_mns::host::derive_seed(Ibcf, &me, &short).is_err());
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
