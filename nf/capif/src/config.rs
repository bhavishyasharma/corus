//! CAPIF core function configuration, read from a TOML file.

use std::net::SocketAddr;

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub sbi: SbiConfig,
    /// The issuer (`iss`) of the access tokens.
    pub ccf_id: String,
    /// The private key access tokens are signed with (ES256), in hex: its
    /// 32-octet scalar. `corus-capif keygen` makes one, with the public key
    /// for the API exposing functions to check tokens with.
    pub signing_key: String,
    /// How long an access token lasts, in seconds.
    pub token_lifetime: u64,
    /// The credentials API invokers onboard with (TS 33.122 §6.1): Bearer
    /// tokens an operator hands to the AFs it lets in.
    pub onboarding_credentials: Vec<String>,
    /// The registration secrets (`regSec`) API providers register with.
    pub provider_secrets: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            sbi: SbiConfig::default(),
            ccf_id: "corus-capif".into(),
            signing_key: String::new(),
            token_lifetime: 3600,
            onboarding_credentials: Vec::new(),
            provider_secrets: Vec::new(),
        }
    }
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
            bind: SocketAddr::from(([127, 0, 0, 1], 7792)),
        }
    }
}

impl Config {
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        Ok(toml::from_str(text)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses() {
        let c = Config::from_toml("signing-key = \"ab\"\nonboarding-credentials = [\"x\"]").unwrap();
        assert_eq!(c.sbi.bind.port(), 7792);
        assert_eq!(c.onboarding_credentials, ["x"]);
        assert!(Config::from_toml("bindings = 1").is_err());
    }
}
