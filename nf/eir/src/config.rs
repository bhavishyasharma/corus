//! 5G-EIR configuration, read from a TOML file: where it serves, and the
//! equipment it knows, by IMEI or by type allocation code.

use std::net::SocketAddr;

use corus_sbi::nrf::NrfConfig;
use corus_sbi_models::EquipmentStatus;
use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub sbi: SbiConfig,
    /// The NRF to register with.
    pub nrf: Option<NrfConfig>,
    /// The answer for equipment no entry covers: unknown (404,
    /// ERROR_EQUIPMENT_UNKNOWN, the default) or a status.
    pub unknown: Unknown,
    /// The equipment the EIR knows.
    pub equipment: Vec<Equipment>,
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
            bind: SocketAddr::from(([127, 0, 0, 1], 7787)),
        }
    }
}

/// An equipment status (TS 29.511 §6.1.6.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    /// Permitted.
    Whitelisted,
    /// Prohibited.
    Blacklisted,
    /// Permitted, but tracked.
    Greylisted,
}

impl From<Status> for EquipmentStatus {
    fn from(s: Status) -> Self {
        match s {
            Status::Whitelisted => EquipmentStatus::Whitelisted,
            Status::Blacklisted => EquipmentStatus::Blacklisted,
            Status::Greylisted => EquipmentStatus::Greylisted,
        }
    }
}

/// What equipment no entry covers gets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Unknown {
    /// 404, ERROR_EQUIPMENT_UNKNOWN.
    #[default]
    NotFound,
    Whitelisted,
    Blacklisted,
    Greylisted,
}

impl Unknown {
    pub fn status(self) -> Option<Status> {
        match self {
            Unknown::NotFound => None,
            Unknown::Whitelisted => Some(Status::Whitelisted),
            Unknown::Blacklisted => Some(Status::Blacklisted),
            Unknown::Greylisted => Some(Status::Greylisted),
        }
    }
}

/// Equipment the EIR knows: one IMEI, or every IMEI of a type allocation
/// code (TS 23.003 §6.2.1).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Equipment {
    /// An IMEI: its 14 digits (TAC and serial number), or 15 with the check
    /// digit (not compared). An IMEISV with the same 14 digits matches.
    pub imei: Option<String>,
    /// A type allocation code: 8 digits.
    pub tac: Option<String>,
    pub status: Status,
}

impl Config {
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        let config: Config = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        let digits = |s: &str, n: &[usize]| n.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
        for (i, e) in self.equipment.iter().enumerate() {
            match (&e.imei, &e.tac) {
                (Some(imei), None) => {
                    anyhow::ensure!(digits(imei, &[14, 15]), "equipment[{i}].imei must be 14 or 15 digits")
                }
                (None, Some(tac)) => anyhow::ensure!(digits(tac, &[8]), "equipment[{i}].tac must be 8 digits"),
                _ => anyhow::bail!("equipment[{i}] needs one of imei and tac"),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_validates() {
        let c = Config::from_toml(
            r#"
            unknown = "whitelisted"
            [[equipment]]
            imei = "356938035643809"
            status = "blacklisted"
            [[equipment]]
            tac = "35693803"
            status = "greylisted"
            "#,
        )
        .unwrap();
        assert_eq!(c.unknown, Unknown::Whitelisted);
        assert_eq!(c.equipment[1].status, Status::Greylisted);
        assert_eq!(Config::default().unknown, Unknown::NotFound);
        for bad in [
            "[[equipment]]\nimei = \"1234\"\nstatus = \"blacklisted\"",
            "[[equipment]]\ntac = \"1234567\"\nstatus = \"blacklisted\"",
            "[[equipment]]\nstatus = \"blacklisted\"",
            "[[equipment]]\nimei = \"35693803564380\"\ntac = \"35693803\"\nstatus = \"blacklisted\"",
            "[[equipment]]\nimei = \"35693803564380\"\nstatus = \"stolen\"",
        ] {
            assert!(Config::from_toml(bad).is_err(), "{bad}");
        }
    }
}
