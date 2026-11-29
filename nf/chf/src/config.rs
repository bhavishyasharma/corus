//! CHF configuration, read from a TOML file: where it serves, where its
//! charging records go, and, for online charging, the subscribers'
//! balances and how much volume each grant gives.

use std::net::SocketAddr;
use std::path::PathBuf;

use corus_sbi::nrf::NrfConfig;
use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub sbi: SbiConfig,
    /// The NRF to register with.
    pub nrf: Option<NrfConfig>,
    /// A file the CHF appends a charging record to (one JSON object a
    /// line) as each charging session closes: the file-based transfer of
    /// charging data (TS 32.297) a billing domain collects.
    pub cdr_file: Option<PathBuf>,
    /// Online charging: quota from the subscriber's balance. Without it,
    /// charging is offline: usage is recorded, no quota is granted.
    pub online: Option<OnlineConfig>,
    /// Policy counters (TS 23.503 §6.1.3.17) the PCF can subscribe to
    /// (Nchf_SpendingLimitControl): each is `normal` until a subscriber's
    /// charged usage reaches its limit, then `exceeded`.
    pub policy_counters: Vec<PolicyCounter>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct PolicyCounter {
    pub id: String,
    /// The volume of charged usage that exceeds it, as `10 GB`.
    pub limit: String,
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
            bind: SocketAddr::from(([127, 0, 0, 1], 7785)),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct OnlineConfig {
    /// The volume of each grant, as `100 MB` (or in octets).
    pub grant: String,
    /// A subscriber's balance when the CHF first sees it.
    pub default_balance: String,
    /// Balances of particular subscribers.
    pub accounts: Vec<Account>,
}

impl Default for OnlineConfig {
    fn default() -> Self {
        OnlineConfig {
            grant: "100 MB".into(),
            default_balance: "1 GB".into(),
            accounts: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Account {
    pub supi: String,
    pub balance: String,
}

/// A volume in octets: a number, or a number and `B`, `KB`, `MB`, `GB` or
/// `TB` (powers of 1000).
pub fn volume(s: &str) -> Option<u64> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (number, unit) = s.split_at(split);
    let number: u64 = number.parse().ok()?;
    let factor: u64 = match unit.trim() {
        "" | "B" => 1,
        "KB" => 1_000,
        "MB" => 1_000_000,
        "GB" => 1_000_000_000,
        "TB" => 1_000_000_000_000,
        _ => return None,
    };
    number.checked_mul(factor)
}

impl Config {
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        let config: Config = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        let mut ids = std::collections::HashSet::new();
        for (i, c) in self.policy_counters.iter().enumerate() {
            anyhow::ensure!(!c.id.is_empty(), "policy-counters[{i}].id is empty");
            anyhow::ensure!(ids.insert(&c.id), "policy counter {:?} is defined twice", c.id);
            anyhow::ensure!(
                volume(&c.limit).is_some(),
                "policy-counters[{i}].limit: {:?} is not a volume such as \"10 GB\"",
                c.limit
            );
        }
        if let Some(online) = &self.online {
            let check = |name: &str, v: &str| {
                volume(v)
                    .map(drop)
                    .ok_or_else(|| anyhow::anyhow!("online.{name}: {v:?} is not a volume such as \"100 MB\""))
            };
            check("grant", &online.grant)?;
            anyhow::ensure!(volume(&online.grant) != Some(0), "online.grant must be more than 0");
            check("default-balance", &online.default_balance)?;
            for (i, a) in online.accounts.iter().enumerate() {
                check(&format!("accounts[{i}].balance"), &a.balance)?;
                anyhow::ensure!(!a.supi.is_empty(), "online.accounts[{i}].supi is empty");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volumes_and_validation() {
        assert_eq!(volume("100 MB"), Some(100_000_000));
        assert_eq!(volume("1GB"), Some(1_000_000_000));
        assert_eq!(volume("1500"), Some(1500));
        assert_eq!(volume("1 GiB"), None);
        let c = Config::from_toml(
            r#"
            cdr-file = "/tmp/cdrs.jsonl"
            [online]
            grant = "10 MB"
            default-balance = "50 MB"
            [[online.accounts]]
            supi = "imsi-001010000000001"
            balance = "0"
            "#,
        )
        .unwrap();
        assert_eq!(c.online.unwrap().accounts[0].balance, "0");
        assert!(Config::from_toml("[online]\ngrant = \"lots\"").is_err());
        assert!(Config::from_toml("[online]\ngrant = \"0\"").is_err());
    }
}
