//! NSSF configuration, read from a TOML file: where it serves, the PLMN,
//! and the network slices the PLMN offers in each tracking area.

use std::net::SocketAddr;

use corus_sbi::nrf::NrfConfig;
use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub sbi: SbiConfig,
    /// The NRF to register with.
    pub nrf: Option<NrfConfig>,
    pub plmn: PlmnConfig,
    /// The S-NSSAIs the PLMN supports, and where.
    pub slices: Vec<SliceConfig>,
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
            bind: SocketAddr::from(([127, 0, 0, 1], 7784)),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct PlmnConfig {
    pub mcc: String,
    pub mnc: String,
}

impl Default for PlmnConfig {
    fn default() -> Self {
        PlmnConfig {
            mcc: "001".into(),
            mnc: "01".into(),
        }
    }
}

/// An S-NSSAI the PLMN supports.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SliceConfig {
    pub sst: u8,
    /// Slice differentiator, six hex digits.
    pub sd: Option<String>,
    /// The tracking areas (TACs, in the PLMN) where it is available; every
    /// one if empty.
    pub tacs: Vec<u32>,
}

impl Config {
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        let config: Config = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        let digits = |s: &str, n: &[usize]| n.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
        anyhow::ensure!(digits(&self.plmn.mcc, &[3]), "plmn.mcc must be three digits");
        anyhow::ensure!(digits(&self.plmn.mnc, &[2, 3]), "plmn.mnc must be two or three digits");
        for (i, s) in self.slices.iter().enumerate() {
            if let Some(sd) = &s.sd {
                anyhow::ensure!(
                    sd.len() == 6 && sd.bytes().all(|b| b.is_ascii_hexdigit()),
                    "slices[{i}].sd must be six hex digits"
                );
            }
            for tac in &s.tacs {
                anyhow::ensure!(*tac <= 0xff_ffff, "slices[{i}]: TAC {tac} is over 24 bits");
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
            [plmn]
            mcc = "001"
            mnc = "01"
            [[slices]]
            sst = 1
            [[slices]]
            sst = 1
            sd = "000001"
            tacs = [2]
            "#,
        )
        .unwrap();
        assert_eq!(c.slices[1].tacs, [2]);
        assert!(Config::from_toml("[[slices]]\nsst = 1\nsd = \"1\"").is_err());
        assert!(Config::from_toml("[plmn]\nmcc = \"01\"\nmnc = \"01\"").is_err());
        assert!(Config::from_toml("[[slices]]\nsst = 1\ntacs = [16777216]").is_err());
    }
}
