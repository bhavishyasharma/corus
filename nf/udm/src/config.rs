//! UDM configuration, read from a TOML file.

use std::net::SocketAddr;
use std::path::PathBuf;

use corus_sbi::nrf::NrfConfig;
use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub sbi: SbiConfig,
    /// The NRF to register with and discover the UDR through.
    pub nrf: Option<NrfConfig>,
    /// The NID, if the UDM is an SNPN's (ADR 0027): its subscribers are at
    /// home there, and not in the PLMN with its PLMN ID.
    pub nid: Option<String>,
    pub udr: UdrConfig,
    pub ausf: AusfConfig,
    /// The subscribers this UDM serves, in its NF profile (`udmInfo`, TS
    /// 29.510): for AUSFs and other NFs to select it by SUPI, routing
    /// indicator or group. None: it serves any.
    pub udm_info: Option<corus_sbi_models::NnrfNfManagementUdmInfo>,
    /// The home network private keys that de-conceal SUCIs (TS 33.501
    /// Annex C), one `[[suci]]` table each.
    pub suci: Vec<SuciKey>,
    /// The keys that subscribers' K and OPc are protected with in the UDR,
    /// one `[[key-protection]]` table each.
    pub key_protection: Vec<KeyProtection>,
    /// Parameters of TUAK besides the ones every UDM has (`tuak`), one
    /// `[[tuak]]` table each.
    pub tuak: Vec<TuakParameters>,
    pub uecm: UecmConfig,
    pub sdm: SdmConfig,
}

/// What an operator chose for the TUAK of some of its USIMs (TS 35.231
/// §7.2), which subscribers name with their `algorithmId`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TuakParameters {
    /// The `algorithmId` of the subscribers with these parameters (TS
    /// 29.505 `AuthenticationSubscription`). `tuak` changes the default.
    pub id: String,
    /// The length of RES: 32, 64 or 128 bits.
    #[serde(default = "default_res_bits")]
    pub res_bits: u16,
    /// How often the Keccak permutation is applied.
    #[serde(default = "default_iterations")]
    pub keccak_iterations: u8,
}

fn default_res_bits() -> u16 {
    corus_crypto::tuak::Parameters::default().res_bits
}

fn default_iterations() -> u8 {
    corus_crypto::tuak::Parameters::default().iterations
}

/// Operator policy for subscriber data management.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SdmConfig {
    /// How long, in seconds, a consumer may use subscription data without
    /// asking whether it still holds (`Cache-Control` `max-age`, TS 29.503
    /// §6.1.2.2.3). By default it is to ask each time, which a conditional
    /// request makes cheap.
    pub cache_max_age: u64,
}

impl SdmConfig {
    pub fn max_age(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.cache_max_age)
    }
}

/// Operator policy for AMF registrations (TS 29.503 §5.3.2.2.2 step 2c).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct UecmConfig {
    /// The visited PLMNs the subscribers may roam into, and the SNPNs, with
    /// a `nid`, that serve them. If given, an AMF
    /// of any other PLMN than these and the subscriber's home PLMN is
    /// refused with `ROAMING_NOT_ALLOWED`; if not, roaming is not checked.
    pub roaming_partners: Option<Vec<Plmn>>,
    /// Refuse an AMF registration with `REAUTHENTICATION_REQUIRED` unless
    /// the UE's latest authentication, for the AMF's serving network,
    /// succeeded (TS 33.501 §6.1.4.2).
    pub require_authentication: bool,
}

pub use corus_sbi::interconnect::Plmn;

/// A home network private key for SUCI de-concealment.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct SuciKey {
    /// The Home Network Public Key Identifier (0–255) USIMs give in the
    /// SUCI with this key's public key.
    pub id: u8,
    /// The Protection Scheme Identifier: 1 for Profile A (X25519), 2 for
    /// Profile B (P-256).
    pub scheme: u8,
    /// A file holding the private key, 32 octets in hex (for Profile B, the
    /// scalar). Kept out of the configuration: mount it from a secret.
    pub private_key_file: PathBuf,
}

/// A key that decrypts subscribers' keys (`corus_crypto::protection`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct KeyProtection {
    /// The `protectionParameterId` of the subscribers whose keys it
    /// protects (TS 29.505 `AuthenticationSubscription`).
    pub id: String,
    /// A file holding the key, 32 octets in hex. Kept out of the
    /// configuration: mount it from a secret.
    pub key_file: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SbiConfig {
    /// Address to listen on.
    pub bind: SocketAddr,
}

impl Default for SbiConfig {
    fn default() -> Self {
        SbiConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 7779)),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct UdrConfig {
    /// A fixed UDR apiRoot, such as `http://127.0.0.1:7780`. If unset, the
    /// UDR is discovered through the NRF.
    pub api_root: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct AusfConfig {
    /// A fixed AUSF apiRoot, to protect steering of roaming information and
    /// UE parameters updates with. If unset, the AUSF that authenticated
    /// the UE is found through the NRF, else one that serves the UE.
    pub api_root: Option<String>,
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }
}
