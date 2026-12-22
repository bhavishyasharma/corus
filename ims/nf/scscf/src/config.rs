//! S-CSCF configuration.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use corus_sbi::nrf::NrfConfig;
use corus_sbi_models::Ifc;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    /// The S-CSCF's name: its SIP URI, as the HSS and I-CSCFs know it
    /// (`cscfServerName`), such as `sip:scscf1.ims.example.org:6060`.
    pub name: String,
    pub sip: SipConfig,
    /// The SBI server, for the HSS's deregistration notifications.
    pub sbi: SbiConfig,
    /// The NRF to register with and discover the HSS through.
    pub nrf: Option<NrfConfig>,
    pub hss: HssConfig,
    /// Where originating requests to users of the home domains (and tel
    /// URIs) go: an I-CSCF's SIP URI. If unset, they go by RFC 3263.
    pub icscf: Option<String>,
    /// Where originating requests to numbers go that are not the home
    /// network's users (TS 24.229 §5.4.3.2 step 10): a BGCF's SIP URI.
    /// Local numbers go there, and international ones when no I-CSCF is
    /// configured to ask the HSS. If unset, they are answered 404.
    pub bgcf: Option<String>,
    /// The home network domains this S-CSCF registers users of (the
    /// REGISTER Request-URI, and the Digest realm).
    pub domains: Vec<String>,
    pub registration: RegistrationConfig,
    pub restoration: RestorationConfig,
    /// The shared iFC sets (TS 29.228 §6.6.6) the profiles name by
    /// `cscfFilterSetIdList`.
    pub ifc_sets: Vec<IfcSet>,
    pub isc: IscConfig,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            name: "sip:scscf.ims.example.org:6060".into(),
            sip: SipConfig::default(),
            sbi: SbiConfig::default(),
            nrf: None,
            hss: HssConfig::default(),
            icscf: None,
            bgcf: None,
            domains: Vec::new(),
            registration: RegistrationConfig::default(),
            restoration: RestorationConfig::default(),
            ifc_sets: Vec::new(),
            isc: IscConfig::default(),
        }
    }
}

/// A shared iFC set: its `cscfFilterSetId` and its iFCs, as TS 29.562
/// models them (`Ifc`, in camelCase).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct IfcSet {
    pub id: u64,
    pub ifcs: Vec<Ifc>,
}

/// Requests to application servers ([`crate::isc`]).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct IscConfig {
    /// How long an AS may stay silent to an INVITE, in milliseconds,
    /// before it is passed over (or the request fails, by the iFC's
    /// default handling).
    pub no_answer_ms: u64,
}

impl Default for IscConfig {
    fn default() -> Self {
        IscConfig { no_answer_ms: 3000 }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SipConfig {
    /// The UDP and TCP address to listen on.
    pub bind: SocketAddr,
    /// Other `host[:port]`s that name this S-CSCF.
    pub aliases: Vec<String>,
    /// Peers inside the trust domain (TS 24.229 §4.4), as address
    /// prefixes: their `integrity-protected` is believed.
    pub trusted: Vec<String>,
    /// Static host entries for SIP names, for labs without DNS.
    pub hosts: HashMap<String, Vec<IpAddr>>,
}

impl Default for SipConfig {
    fn default() -> Self {
        SipConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 6060)),
            aliases: Vec::new(),
            trusted: Vec::new(),
            hosts: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SbiConfig {
    pub bind: SocketAddr,
}

impl Default for SbiConfig {
    fn default() -> Self {
        SbiConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 7795)),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct HssConfig {
    /// A fixed HSS apiRoot. If unset, the HSS serving the user is
    /// discovered through the NRF by the user's identity.
    pub api_root: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct RegistrationConfig {
    /// The shortest registration accepted, in seconds (RFC 3261 §10.3
    /// step 7: shorter ones are answered 423).
    pub min_expires: u32,
    /// The longest; longer ones are shortened.
    pub max_expires: u32,
    /// When neither the Contact nor the request says.
    pub default_expires: u32,
    /// How long a challenge may be answered, in seconds (TS 24.229
    /// reg-await-auth).
    pub auth_timeout: u32,
}

impl Default for RegistrationConfig {
    fn default() -> Self {
        RegistrationConfig {
            min_expires: 60,
            max_expires: 600_000,
            default_expires: 600_000,
            auth_timeout: 240,
        }
    }
}

/// P-CSCF restoration (TS 23.380 §5.4.2; see [`crate::restoration`]).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct RestorationConfig {
    /// UDM/HSS based restoration: a P-CSCF that lost or cannot reach a
    /// UE has the HSS restore it.
    pub hss_based: bool,
    /// How long a P-CSCF may stay silent to an INVITE, in milliseconds,
    /// before it is taken to be unreachable: shorter than timer B.
    pub no_answer_ms: u64,
    /// PCF based restoration: the SIP URI of the alternative P-CSCF that
    /// INVITEs for the UEs of a failed P-CSCF go to, with the UE's IMSI.
    /// When set, it is used for INVITEs instead of the HSS.
    pub alternative_pcscf: Option<String>,
}

impl Default for RestorationConfig {
    fn default() -> Self {
        RestorationConfig {
            hss_based: true,
            no_answer_ms: 4000,
            alternative_pcscf: None,
        }
    }
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Shared iFC sets in TOML: the iFCs as TS 29.562 has them.
    #[test]
    fn ifc_sets() {
        let config = Config::from_toml(
            r#"
            name = "sip:scscf.ims.example:6060"

            [isc]
            no-answer-ms = 1000

            [[ifc-sets]]
            id = 1

            [[ifc-sets.ifcs]]
            priority = 10
            appServer = { asUri = "sip:tas.ims.example", sessionContinue = false }
            trigger = { conditionType = "CNF", sptList = [
                { conditionNegated = false, sptGroup = [0], sipMethod = "INVITE" },
            ] }
            "#,
        )
        .unwrap();
        assert_eq!(config.isc.no_answer_ms, 1000);
        assert_eq!(config.ifc_sets[0].id, 1);
        let ifc = &config.ifc_sets[0].ifcs[0];
        assert_eq!(ifc.app_server.as_uri, "sip:tas.ims.example");
        assert_eq!(ifc.app_server.session_continue, Some(false));
    }
}
