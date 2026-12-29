//! Console configuration, read from a TOML file.

use std::net::SocketAddr;
use std::path::PathBuf;

use corus_subscriber_store::StoreConfig;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    /// Address to listen on. Put a TLS-terminating proxy in front of it
    /// for anything but a loopback address.
    pub bind: SocketAddr,
    /// The subscriber store: the same one the UDR serves.
    pub store: StoreConfig,
    /// The key to protect subscribers' K and OPc with in the store. The
    /// UDM needs it too. Without it they are stored in the clear.
    pub key_protection: Option<KeyProtection>,
    /// A directory of 3GPP OpenAPI files to load the data models from,
    /// instead of the ones embedded in this build. Documents valid under a
    /// newer spec are still refused if this build's UDR could not read
    /// them.
    pub spec_dir: Option<PathBuf>,
    /// The TS 29.505 and TS 29.519 resources operators may provision, by
    /// name (such as `am-data`, or `policy-am-data` for TS 29.519's
    /// `am-data`). Defaults to the ones the UDR serves.
    pub resources: Vec<String>,
    /// Static files of the web GUI, served at `/`.
    pub gui_dir: Option<PathBuf>,
    /// Operators allowed to use the API. Without any, the console only
    /// listens on a loopback address and does not authenticate.
    pub operators: Vec<Operator>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct KeyProtection {
    /// The `protectionParameterId` of the subscribers it protects.
    pub id: String,
    /// A file holding the key, 32 octets in hex.
    pub key_file: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Operator {
    pub name: String,
    /// SHA-256 of the operator's bearer token, in hex (`corus-console
    /// token` makes one).
    pub token_sha256: String,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            bind: SocketAddr::from(([127, 0, 0, 1], 7790)),
            store: StoreConfig::default(),
            key_protection: None,
            spec_dir: None,
            resources: corus_subscriber_store::resource::SERVED
                .iter()
                .map(|r| r.to_string())
                .collect(),
            gui_dir: None,
            operators: Vec::new(),
        }
    }
}

impl Config {
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        let config: Config = toml::from_str(text)?;
        config.check()?;
        Ok(config)
    }

    pub fn check(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.operators.is_empty() || self.bind.ip().is_loopback(),
            "without [[operators]] the console must bind a loopback address"
        );
        for op in &self.operators {
            anyhow::ensure!(
                op.token_sha256.len() == 64 && op.token_sha256.bytes().all(|b| b.is_ascii_hexdigit()),
                "operator {}: token-sha256 must be 64 hex digits",
                op.name
            );
        }
        for r in &self.resources {
            anyhow::ensure!(
                !r.is_empty()
                    && r.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                "resource {r:?} is not a TS 29.505 or TS 29.519 resource name"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_checks() {
        let c = Config::from_toml("").unwrap();
        assert_eq!(c.resources.len(), 13);
        assert!(
            Config::from_toml(r#"bind = "0.0.0.0:7790""#).is_err(),
            "no operators, not loopback"
        );
        let ok = format!(
            "bind = \"0.0.0.0:7790\"\n[[operators]]\nname = \"a\"\ntoken-sha256 = \"{}\"",
            "0".repeat(64)
        );
        assert!(Config::from_toml(&ok).is_ok());
        assert!(Config::from_toml(r#"resources = ["context-data/amf"]"#).is_err());
    }
}
