//! MMTel AS configuration.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use corus_sbi::nrf::NrfConfig;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    /// The AS's SIP URI, as the iFCs name it (`asUri`), such as
    /// `sip:mmtel.ims.example.org:7060`.
    pub name: String,
    pub sip: SipConfig,
    /// The SBI server, for the HSS's notifications.
    pub sbi: SbiConfig,
    /// The NRF to register with and discover the HSS through.
    pub nrf: Option<NrfConfig>,
    pub hss: HssConfig,
    pub services: ServicesConfig,
    pub ut: UtConfig,
    pub conference: ConferenceConfig,
}

/// Conferencing (TS 24.605): the AS is the focus, the MRF mixes.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct ConferenceConfig {
    /// The MRF that mixes: its SIP URI, such as
    /// `sip:mrf.ims.example.org:9160`. Unset: no conferencing.
    pub mrf: Option<String>,
    /// The user part of the conference factory URI, a PSI at the AS's
    /// own host: `sip:<factory-user>@<AS>`.
    pub factory_user: String,
    /// Where the focus sends the INVITEs that bring in the participants
    /// it is asked to invite, such as the I-CSCF. Unset: by their URIs.
    pub outbound: Option<String>,
}

impl Default for ConferenceConfig {
    fn default() -> Self {
        ConferenceConfig {
            mrf: None,
            factory_user: "conference-factory".into(),
            outbound: None,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            name: "sip:mmtel.ims.example.org:7060".into(),
            sip: SipConfig::default(),
            sbi: SbiConfig::default(),
            nrf: None,
            hss: HssConfig::default(),
            services: ServicesConfig::default(),
            ut: UtConfig::default(),
            conference: ConferenceConfig::default(),
        }
    }
}

/// Ut: XCAP for the users' settings, authenticated with AKMA.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct UtConfig {
    /// The address to serve Ut on; none: no Ut.
    pub bind: Option<SocketAddr>,
    /// The AS's FQDN on Ut: the digest realm's, and in its AF_ID.
    pub fqdn: String,
    /// The server certificate. Unset: cleartext.
    pub tls: Option<corus_sbi::tls::TlsConfig>,
    pub aanf: AanfConfig,
}

impl Default for UtConfig {
    fn default() -> Self {
        UtConfig {
            bind: None,
            fqdn: "xcap.ims.example.org".into(),
            tls: None,
            aanf: AanfConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct AanfConfig {
    /// A fixed AAnF apiRoot. If unset, the AAnF is discovered through the
    /// NRF.
    pub api_root: Option<String>,
}

/// How the services behave where the settings do not say.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct ServicesConfig {
    /// The home country code, such as `1` or `44`: calls to numbers of
    /// other countries are international, for outgoing barring. Unset:
    /// none is.
    pub home_country_code: Option<String>,
    /// How many times a call may be diverted (TS 24.604 lets the operator limit it).
    pub max_diversions: usize,
    /// How long a call rings before it is forwarded on no reply, in
    /// seconds, when the settings give no `NoReplyTimer`.
    pub no_reply_timer: u32,
    /// What a barred call hears (TS 24.611): an MRF's announcement
    /// (RFC 4240), such as `sip:annc@mrf.ims.example.org;play=barred`,
    /// that the MRF plays as early media before it refuses the call. The
    /// AS sends a barred INVITE there instead of refusing it. Unset:
    /// refused with 603 at once.
    pub barred_announcement: Option<String>,
}

impl Default for ServicesConfig {
    fn default() -> Self {
        ServicesConfig {
            home_country_code: None,
            max_diversions: 5,
            no_reply_timer: 20,
            barred_announcement: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SipConfig {
    /// The UDP and TCP address to listen on.
    pub bind: SocketAddr,
    /// Other `host[:port]`s that name this AS.
    pub aliases: Vec<String>,
    /// The S-CSCFs that may send requests, as address prefixes. Empty:
    /// any.
    pub trusted: Vec<String>,
    /// Static host entries for SIP names, for labs without DNS.
    pub hosts: HashMap<String, Vec<IpAddr>>,
}

impl Default for SipConfig {
    fn default() -> Self {
        SipConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 7060)),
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
            bind: SocketAddr::from(([127, 0, 0, 1], 7794)),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct HssConfig {
    /// A fixed HSS apiRoot. If unset, the HSS serving the user is
    /// discovered through the NRF by the user's identity.
    pub api_root: Option<String>,
    /// The service indication the users' service settings are kept under
    /// as repository data.
    pub service_indication: String,
}

impl Default for HssConfig {
    fn default() -> Self {
        HssConfig {
            api_root: None,
            service_indication: crate::services::SERVICE_INDICATION.into(),
        }
    }
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }
}
