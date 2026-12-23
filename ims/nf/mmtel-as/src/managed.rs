//! The MMTel AS run from its managed objects (ADR 0006): an `ASFunction`
//! (TS 28.705 §4.3.1, see `corus_mns::ims_nrm`) under its
//! `ManagedElement`.
//!
//! - SBI (the HSS's notifications): the `sAP` of its `ManagedNFService`.
//! - The NRF: found from `managedNFProfile.plmnList` (TS 23.003 §28.3.2.3).
//! - Vendor data `corus-mmtel-as`: its name (the SIP URI the iFCs name),
//!   where it listens for SIP, a serving SCP, a fixed HSS, the
//!   services' defaults, and Ut (its address, FQDN, certificate and a
//!   fixed AAnF).

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, vsdata};
use serde::Deserialize;

use crate::config::{ConferenceConfig, Config, HssConfig, SbiConfig, ServicesConfig, SipConfig, UtConfig};

/// `vsData` of the `corus-mmtel-as` container.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The AS's SIP URI (`asUri`).
    pub name: Option<String>,
    pub sip: SipConfig,
    /// The serving SCP's API root (TS 23.501 §6.3.16).
    pub scp: Option<String>,
    pub hss: HssConfig,
    pub services: ServicesConfig,
    pub ut: UtConfig,
    pub conference: ConferenceConfig,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct MmtelAs;

impl Function for MmtelAs {
    type Config = Config;
    const CLASS: &'static str = "ASFunction";
    const NF: &'static str = "mmtel-as";

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let name = vs
            .name
            .ok_or_else(|| MnsError::validation("vsData corus-mmtel-as: name (the AS's SIP URI) is needed"))?;
        let sap = host::sbi_sap(ctx.function)?;
        for (what, uri) in [
            ("conference.mrf", &vs.conference.mrf),
            ("conference.outbound", &vs.conference.outbound),
        ] {
            if let Some(uri) = uri
                && !matches!(corus_sip::Uri::parse(uri), Ok(corus_sip::Uri::Sip(_)))
            {
                return Err(MnsError::validation(format!(
                    "vsData corus-mmtel-as: {what}: {uri} is not a SIP URI"
                )));
            }
        }
        if let Some(a) = &vs.services.barred_announcement
            && !matches!(corus_sip::Uri::parse(a), Ok(corus_sip::Uri::Sip(_)))
        {
            return Err(MnsError::validation(format!(
                "vsData corus-mmtel-as: services.barred-announcement: {a} is not a SIP URI"
            )));
        }
        let mut sip = vs.sip;
        sip.bind = ctx.listen("sip", "vsData corus-mmtel-as sip.bind", sip.bind)?;
        let mut ut = vs.ut;
        if let Some(bind) = ut.bind {
            ut.bind = Some(ctx.listen("ut", "vsData corus-mmtel-as ut.bind", bind)?);
        }
        // The VNF's certificate for Ut, if its vendor data names none.
        if ut.tls.is_none() {
            ut.tls = ctx.tls.get("ut").cloned();
        }
        Ok(Config {
            name,
            sip,
            sbi: SbiConfig {
                bind: ctx.listen("sbi", "ManagedNFService", sap)?,
            },
            nrf: host::nrf_config(ctx, sap.ip(), vs.scp)?,
            hss: vs.hss,
            services: vs.services,
            ut,
            conference: vs.conference,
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

    fn element(vs: serde_json::Value) -> serde_json::Value {
        json!({
            "id": "mmtel-as-0",
            "ASFunction": [{
                "id": "1",
                "attributes": { "managedNFProfile": { "plmnList": [{ "mcc": "001", "mnc": "01" }] } },
                "ManagedNFService": [{ "id": "sbi", "attributes": {
                    "nFServiceType": "OTHERS",
                    "sAP": { "host": "127.0.0.1", "port": 7794 },
                    "administrativeState": "UNLOCKED",
                }}],
                "VsDataContainer": [{ "id": "corus", "attributes": {
                    "vsDataType": "corus-mmtel-as",
                    "vsDataFormatVersion": "corus-mmtel-as/1",
                    "vsData": vs,
                }}],
            }],
        })
    }

    #[test]
    fn as_function() {
        let me = element(json!({
            "name": "sip:mmtel.ims.mnc001.mcc001.3gppnetwork.org:7060",
            "sip": { "bind": "127.0.0.1:7060" },
            "services": { "barred-announcement": "sip:annc@mrf.ims.mnc001.mcc001.3gppnetwork.org:9160;play=barred" },
        }));
        let config = corus_mns::host::derive_seed(MmtelAs, &me, &toml::Table::new()).unwrap();
        assert_eq!(config.sip.bind.port(), 7060);
        assert_eq!(config.sbi.bind.port(), 7794);
        assert!(config.nrf.is_some(), "the NRF from the PLMN");
        assert_eq!(config.hss.service_indication, crate::services::SERVICE_INDICATION);
        assert!(config.services.barred_announcement.is_some());
        let bad = element(json!({
            "name": "sip:mmtel.ims:7060",
            "services": { "barred-announcement": "tel:+15550100" },
        }));
        assert!(corus_mns::host::derive_seed(MmtelAs, &bad, &toml::Table::new()).is_err());
        let conferencing = element(json!({
            "name": "sip:mmtel.ims:7060",
            "conference": { "mrf": "sip:mrf.ims:9160", "outbound": "sip:icscf.ims:6060" },
        }));
        let config = corus_mns::host::derive_seed(MmtelAs, &conferencing, &toml::Table::new()).unwrap();
        assert_eq!(config.conference.mrf.as_deref(), Some("sip:mrf.ims:9160"));
        assert_eq!(config.conference.factory_user, "conference-factory");
        let bad = element(json!({ "name": "sip:mmtel.ims:7060", "conference": { "mrf": "mrf.ims" } }));
        assert!(corus_mns::host::derive_seed(MmtelAs, &bad, &toml::Table::new()).is_err());
    }

    /// The test seed (deploy/test/nrm/mmtel-as.json) runs this NF, with Ut.
    #[test]
    fn test_seed() {
        let me: serde_json::Value =
            serde_json::from_str(include_str!("../../../../deploy/test/nrm/mmtel-as.json")).unwrap();
        let config = corus_mns::host::derive_seed(MmtelAs, &me, &toml::Table::new()).unwrap();
        assert_eq!(config.sip.bind.port(), 7060);
        assert_eq!(config.ut.bind.map(|b| b.port()), Some(7798));
        assert_eq!(config.services.home_country_code.as_deref(), Some("1"));
        assert!(config.ut.tls.is_none(), "cleartext without a certificate");
    }

    /// In a VNF, Ut's certificate is the bootstrap's (`[tls.ut]`).
    #[test]
    fn ut_takes_the_vnfs_certificate() {
        let me: serde_json::Value =
            serde_json::from_str(include_str!("../../../../deploy/test/nrm/mmtel-as.json")).unwrap();
        let bootstrap = corus_mns::host::Bootstrap::from_toml(
            r#"
            [mns]
            bind = "127.0.0.1:0"
            [mns.store]
            kind = "kubernetes"
            config-map = "corus-mmtel-as-nrm"
            [tls.ut]
            certificate = "/etc/corus-tls/ut/tls.crt"
            private-key = "/etc/corus-tls/ut/tls.key"
            trust-anchors = "/etc/corus-tls/ut/ca.crt"
            "#,
        )
        .unwrap();
        let config = corus_mns::host::derive_seed_with(MmtelAs, &me, bootstrap.settings()).unwrap();
        let tls = config.ut.tls.expect("Ut's certificate");
        assert_eq!(tls.certificate, std::path::Path::new("/etc/corus-tls/ut/tls.crt"));
    }
}
