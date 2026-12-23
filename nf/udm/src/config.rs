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
    pub udr: UdrConfig,
    pub ausf: AusfConfig,
    /// The subscribers this UDM serves, in its NF profile (`udmInfo`, TS
    /// 29.510): for AUSFs and other NFs to select it by SUPI, routing
    /// indicator or group. None: it serves any.
    pub udm_info: Option<corus_sbi_models::NnrfNfManagementUdmInfo>,
    /// The home network private keys that de-conceal SUCIs (TS 33.501
    /// Annex C), one `[[suci]]` table each.
    pub suci: Vec<SuciKey>,
}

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
