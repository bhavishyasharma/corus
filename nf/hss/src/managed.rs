//! The HSS run from its managed objects (ADR 0006): an `HSSFunction`
//! (TS 28.705, see `corus_mns::ims_nrm`) under its `ManagedElement`.
//!
//! - SBI: the `sAP` of its `ManagedNFService`s.
//! - The NRF: found from `managedNFProfile.plmnList` (TS 23.003 §28.3.2.3).
//! - Vendor data `corus-hss`: a serving SCP, the UDM's address, the UDR's
//!   Ud address and this front end's bind name, S-CSCF selection
//!   assistance, and the subscribers it serves (`hss-info`).
//! - The Ud bind password is a secret: the bootstrap's
//!   `[deployment.ud]`.

use std::net::SocketAddr;

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, vsdata};
use serde::Deserialize;

use crate::config::{Config, SbiConfig, ScscfSelection, UdConfig, UdmConfig};

/// `vsData` of the `corus-hss` container.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The serving SCP's API root (TS 23.501 §6.3.16).
    pub scp: Option<String>,
    pub udm: UdmConfig,
    pub ud: Option<UdPeer>,
    pub scscf_selection: ScscfSelection,
    /// The subscribers this HSS serves (TS 29.510 `HssInfo`, as JSON).
    pub hss_info: Option<corus_sbi_models::NnrfNfManagementHssInfo>,
}

/// The UDR's Ud server and the name this HSS binds with.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct UdPeer {
    pub addr: SocketAddr,
    pub name: String,
}

/// The bootstrap's `[deployment]` table.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Deployment {
    pub ud: Option<UdSecret>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct UdSecret {
    pub password: String,
}

impl std::fmt::Debug for UdSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdSecret").finish_non_exhaustive()
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Hss;

impl Function for Hss {
    type Config = Config;
    const CLASS: &'static str = "HSSFunction";
    const NF: &'static str = "hss";

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let deployment: Deployment = ctx.deployment()?;
        let sap = host::sbi_sap(ctx.function)?;
        let ud = vs
            .ud
            .ok_or_else(|| MnsError::validation("vsData corus-hss: ud (the UDR's Ud address) is needed"))?;
        let password = deployment
            .ud
            .map(|ud| ud.password)
            .filter(|p| !p.is_empty())
            .ok_or_else(|| MnsError::limitation("the bootstrap's [deployment.ud] password is needed"))?;
        Ok(Config {
            sbi: SbiConfig {
                bind: ctx.listen("sbi", "ManagedNFService", sap)?,
            },
            nrf: host::nrf_config(ctx, sap.ip(), vs.scp)?,
            udm: vs.udm,
            ud: UdConfig {
                addr: ud.addr,
                name: ud.name,
                password,
            },
            scscf_selection: vs.scscf_selection,
            hss_info: vs.hss_info,
        })
    }

    fn run(&self, config: Config, stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(crate::run(config, stop))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HSS_BOOTSTRAP: &str = "[deployment.ud]\npassword = \"test-hss-secret\"\n";
    const UDR_BOOTSTRAP: &str = "[deployment.ud]\nbind = \"127.0.0.1:3890\"\n\
        front-ends = [{ name = \"cn=hss-1\", password = \"test-hss-secret\" }]\n";

    /// The test seed (deploy/test/nrm/hss.json) is valid NRM and runs this NF.
    #[test]
    fn test_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../deploy/test/nrm/hss.json")).unwrap();
        // A bootstrap's [deployment], whose password the UDR's takes.
        let bootstrap: toml::Table = toml::from_str(HSS_BOOTSTRAP).unwrap();
        let deployment = bootstrap["deployment"].as_table().unwrap();
        let config = corus_mns::host::derive_seed(Hss, &me, deployment).unwrap();
        assert_eq!(config.ud.name, "cn=hss-1");
        let udr: toml::Table = toml::from_str(UDR_BOOTSTRAP).unwrap();
        let front_end = &udr["deployment"]["ud"]["front-ends"][0];
        assert_eq!(front_end["name"].as_str(), Some(config.ud.name.as_str()));
        assert_eq!(front_end["password"].as_str(), Some(config.ud.password.as_str()));
        assert_eq!(
            udr["deployment"]["ud"]["bind"].as_str(),
            Some(config.ud.addr.to_string().as_str())
        );
        assert!(config.nrf.is_some(), "the NRF from the PLMN");
        assert!(
            !format!("{config:?}").contains("test-hss-secret"),
            "the password is not logged"
        );

        let none: toml::Table = toml::Table::new();
        assert!(corus_mns::host::derive_seed(Hss, &me, &none).is_err(), "no password");
        // A VNF's bootstrap before its udPassword is set (deploy/vnf/hss).
        let empty: toml::Table = toml::from_str("[ud]\npassword = \"\"").unwrap();
        assert!(
            corus_mns::host::derive_seed(Hss, &me, &empty).is_err(),
            "an empty password"
        );
    }
}
