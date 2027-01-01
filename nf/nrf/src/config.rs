//! NRF configuration, read from a TOML file.

use std::net::SocketAddr;
use std::num::NonZeroU64;

use corus_sbi::interconnect::Plmn;
use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    /// The PLMN IDs of the PLMN this NRF serves, or with NIDs the IDs of its
    /// SNPN (ADR 0027). NFs that register without a `plmnList` or `snpnList`
    /// are taken to belong to these (TS 29.510 §6.1.6.2.2).
    pub plmn_list: Vec<Plmn>,
    pub sbi: SbiConfig,
    pub nf_management: NfManagementConfig,
    pub discovery: DiscoveryConfig,
    /// Other PLMNs' NRFs that are not where TS 23.003 §28.3.2.3 has them.
    pub partners: Vec<PartnerNrf>,
}

/// The NRF of another PLMN, reached through a SEPP.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct PartnerNrf {
    pub plmn: Plmn,
    /// Its apiRoot, by an FQDN that names its PLMN.
    pub api_root: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SbiConfig {
    /// Address to listen on.
    pub bind: SocketAddr,
    /// The `apiRoot` (scheme and authority) other NFs reach this NRF at, used
    /// in `Location` headers and links. If unset, the request's authority is
    /// used.
    pub api_root: Option<String>,
}

impl Default for SbiConfig {
    fn default() -> Self {
        SbiConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 7777)),
            api_root: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct NfManagementConfig {
    /// Heartbeat timer, in seconds, given to NFs that register without one.
    pub default_heartbeat_timer: NonZeroU64,
    /// Smallest heartbeat timer an NF may ask for; smaller requests are raised to it.
    pub min_heartbeat_timer: NonZeroU64,
    /// Seconds past the heartbeat timer before an NF is marked `SUSPENDED`,
    /// to absorb network delay.
    pub heartbeat_grace: u64,
    /// Longest validity, in seconds, of a subscription to NF status
    /// notifications (TS 29.510 §5.2.2.5): the NRF's when the subscriber
    /// suggests none or a longer one.
    pub max_subscription_validity: NonZeroU64,
}

impl Default for NfManagementConfig {
    fn default() -> Self {
        NfManagementConfig {
            default_heartbeat_timer: NonZeroU64::new(10).unwrap(),
            min_heartbeat_timer: NonZeroU64::new(1).unwrap(),
            heartbeat_grace: 3,
            max_subscription_validity: NonZeroU64::new(86400).unwrap(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct DiscoveryConfig {
    /// Seconds an NF may cache a discovery result (`validityPeriod`).
    pub validity_period: u32,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        DiscoveryConfig { validity_period: 3600 }
    }
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }

    /// Whether the NRF can run with it.
    pub fn check(&self) -> anyhow::Result<()> {
        for p in self.plmn_list.iter().chain(self.partners.iter().map(|p| &p.plmn)) {
            anyhow::ensure!(p.domain().is_some(), "{p} is not a PLMN's or an SNPN's ID");
        }
        let snpns = self.plmn_list.iter().filter(|p| p.nid.is_some()).count();
        anyhow::ensure!(
            snpns == 0 || snpns == self.plmn_list.len(),
            "an NRF is of a PLMN or of an SNPN, not both"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_full_file() {
        let config = Config::from_toml(
            r#"
            plmn-list = [{ mcc = "001", mnc = "01" }]

            [sbi]
            bind = "0.0.0.0:80"
            api-root = "http://nrf.5gc.mnc001.mcc001.3gppnetwork.org"

            [nf-management]
            default-heartbeat-timer = 30
            heartbeat-grace = 5
            "#,
        )
        .unwrap();
        assert_eq!(config.sbi.bind.port(), 80);
        assert_eq!(config.nf_management.default_heartbeat_timer.get(), 30);
        assert_eq!(config.nf_management.min_heartbeat_timer.get(), 1);
        assert_eq!(config.plmn_list.len(), 1);
        assert_eq!(config.discovery.validity_period, 3600);
    }

    #[test]
    fn rejects_unknown_keys() {
        assert!(Config::from_toml("[sbi]\nbnid = \"0.0.0.0:80\"").is_err());
    }
}
