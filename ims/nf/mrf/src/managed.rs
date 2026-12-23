//! The MRF run from its managed objects (ADR 0006): an `MRFCFunction`
//! (TS 28.705, see `corus_mns::ims_nrm`) under its `ManagedElement`. The
//! MRFP is in the same NF, so its media settings are the MRFC's vendor
//! data rather than an `MRFPFunction` of its own.
//!
//! - The NRF: found from `managedNFProfile.plmnList` (TS 23.003
//!   §28.3.2.3); it registers there as `MRF`, at its SIP address.
//! - Vendor data `corus-mrf`: its name (the SIP URI its services are
//!   named under), where it listens for SIP, its media address and
//!   ports, its announcements, and conference limits.

use std::collections::BTreeMap;

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, vsdata};
use serde::Deserialize;

use crate::config::{Announcement, ConferenceConfig, Config, MediaConfig, SipConfig};

/// `vsData` of the `corus-mrf` container.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The MRF's SIP URI.
    pub name: Option<String>,
    pub sip: SipConfig,
    pub media: MediaConfig,
    pub announcements: BTreeMap<String, Announcement>,
    pub conferences: ConferenceConfig,
    /// The serving SCP's API root (TS 23.501 §6.3.16).
    pub scp: Option<String>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Mrf;

impl Function for Mrf {
    type Config = Config;
    const CLASS: &'static str = "MRFCFunction";
    const NF: &'static str = "mrf";

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let name = vs
            .name
            .ok_or_else(|| MnsError::validation("vsData corus-mrf: name (the MRF's SIP URI) is needed"))?;
        if !matches!(corus_sip::Uri::parse(&name), Ok(corus_sip::Uri::Sip(_))) {
            return Err(MnsError::validation(format!(
                "vsData corus-mrf: name: {name} is not a SIP URI"
            )));
        }
        if vs.media.port_min >= vs.media.port_max {
            return Err(MnsError::validation(
                "vsData corus-mrf: media.port-min must be below media.port-max",
            ));
        }
        for (n, a) in &vs.announcements {
            a.source()
                .map_err(|e| MnsError::validation(format!("vsData corus-mrf: announcements.{n}: {e}")))?;
        }
        let mut sip = vs.sip;
        let managed = sip.bind;
        sip.bind = ctx.listen("sip", "vsData corus-mrf sip.bind", sip.bind)?;
        let mut media = vs.media;
        // Listening on every address, SDP still gives the managed one.
        if ctx.listen.any && media.address.is_none() {
            media.address = Some(media.bind);
            media.bind = match media.bind {
                std::net::IpAddr::V4(_) => std::net::Ipv4Addr::UNSPECIFIED.into(),
                std::net::IpAddr::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
            };
        }
        Ok(Config {
            name,
            sip,
            media,
            announcements: vs.announcements,
            conferences: vs.conferences,
            nrf: host::nrf_config(ctx, managed.ip(), vs.scp)?,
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

    fn me(vs: serde_json::Value) -> serde_json::Value {
        json!({
            "id": "mrf-0",
            "MRFCFunction": [{
                "id": "1",
                "attributes": { "managedNFProfile": { "plmnList": [{ "mcc": "001", "mnc": "01" }] } },
                "VsDataContainer": [{ "id": "corus", "attributes": {
                    "vsDataType": "corus-mrf",
                    "vsDataFormatVersion": "corus-mrf/1",
                    "vsData": vs,
                }}],
            }],
        })
    }

    #[test]
    fn mrfc_function() {
        let me = me(json!({
            "name": "sip:mrf.ims.mnc001.mcc001.3gppnetwork.org:9160",
            "sip": { "bind": "127.0.0.1:9160" },
            "media": { "bind": "127.0.0.1", "port-min": 31000, "port-max": 31999 },
            "announcements": { "beep": { "tone": { "frequency": 1000, "duration-ms": 500 } } },
        }));
        let config = corus_mns::host::derive_seed(Mrf, &me, &toml::Table::new()).unwrap();
        assert_eq!(config.sip.bind.port(), 9160);
        assert_eq!(config.media.port_min, 31000);
        assert!(config.announcements.contains_key("beep"));
        assert!(config.nrf.is_some(), "the NRF from the PLMN");
    }

    #[test]
    fn checked() {
        let no_name = me(json!({ "sip": { "bind": "127.0.0.1:9160" } }));
        assert!(corus_mns::host::derive_seed(Mrf, &no_name, &toml::Table::new()).is_err());
        let ports = me(json!({
            "name": "sip:mrf.ims:9160",
            "media": { "bind": "127.0.0.1", "port-min": 31000, "port-max": 31000 },
        }));
        assert!(corus_mns::host::derive_seed(Mrf, &ports, &toml::Table::new()).is_err());
        let accept = me(json!({
            "name": "sip:mrf.ims:9160",
            "announcements": { "barred": { "tone": { "frequency": 425, "duration-ms": 500 }, "reject": 200 } },
        }));
        assert!(corus_mns::host::derive_seed(Mrf, &accept, &toml::Table::new()).is_err());
    }

    /// The test seed (deploy/test/nrm/mrf.json) runs this NF.
    #[test]
    fn test_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../../deploy/test/nrm/mrf.json")).unwrap();
        let config = corus_mns::host::derive_seed(Mrf, &me, &toml::Table::new()).unwrap();
        assert_eq!(config.sip.bind.port(), 9160);
        assert_eq!(config.announcements["barred"].reject, Some(603));
    }
}
