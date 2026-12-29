//! UDR configuration, read from a TOML file.

use std::net::SocketAddr;

use corus_sbi::nrf::NrfConfig;
use serde::Deserialize;

pub use corus_subscriber_store::StoreConfig;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub sbi: SbiConfig,
    /// The NRF to register with.
    pub nrf: Option<NrfConfig>,
    pub store: StoreConfig,
    /// Ud for the HSS (TS 29.335, ADR 0020); off when absent.
    pub ud: Option<UdConfig>,
    /// The NF group serving this UDR's subscribers, by NF type, such as
    /// `HSS = "hss-group-1"` (`Nudr_GroupIDmap`).
    pub group_ids: std::collections::BTreeMap<String, String>,
    /// How long, in seconds, a consumer may use provisioned data without
    /// asking whether it still holds (`Cache-Control` `max-age`). By
    /// default it is to ask each time.
    pub cache_max_age: u64,
}

/// Ud's LDAP server. Part of the UDR's deployment, like the store: the
/// passwords are secrets, not managed data.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct UdConfig {
    /// Address to listen on (LDAP's port is 389).
    pub bind: SocketAddr,
    /// The front ends that may bind (TS 29.335 §6.1.1).
    #[serde(default)]
    pub front_ends: Vec<FrontEnd>,
    /// Address for SOAP subscriptions (TS 29.335 §6.6); none, none taken.
    pub soap_bind: Option<SocketAddr>,
}

/// A front end's simple-bind credentials.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct FrontEnd {
    /// The bind name, such as `cn=hss-1`, which is also the SOAP
    /// UsernameToken's Username (TS 29.335 §5.5).
    pub name: String,
    pub password: String,
    /// Its `frontEndID` in SOAP subscriptions; the name when absent.
    pub id: Option<String>,
    /// Where its SOAP notifications go (TS 29.335 §6.7), an http: URI.
    pub notify_uri: Option<String>,
}

impl FrontEnd {
    pub fn front_end_id(&self) -> &str {
        self.id.as_deref().unwrap_or(&self.name)
    }
}

impl std::fmt::Debug for FrontEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrontEnd")
            .field("name", &self.name)
            .field("id", &self.id)
            .field("notify_uri", &self.notify_uri)
            .finish_non_exhaustive()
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
            bind: SocketAddr::from(([127, 0, 0, 1], 7780)),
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

    #[test]
    fn parses_store_kinds() {
        let config = Config::from_toml(
            r#"
            [store]
            kind = "postgres"
            url = "postgres://corus@localhost/corus"
            "#,
        )
        .unwrap();
        assert!(matches!(
            config.store,
            StoreConfig::Postgres {
                max_connections: 10,
                ..
            }
        ));
        assert!(matches!(Config::default().store, StoreConfig::Memory));
        assert!(Config::from_toml("[store]\nkind = \"mysql\"").is_err());
        let config = Config::from_toml(
            r#"
            [ud]
            bind = "127.0.0.1:3890"
            front-ends = [{ name = "cn=hss-1", password = "secret" }]
            "#,
        )
        .unwrap();
        let ud = config.ud.unwrap();
        assert_eq!(ud.front_ends[0].name, "cn=hss-1");
        assert!(!format!("{ud:?}").contains("secret"), "passwords stay out of logs");
    }
}
