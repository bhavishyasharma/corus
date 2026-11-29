//! PCF configuration, read from a TOML file: where it serves, and the
//! operator's policy.
//!
//! The PCF authorises what the UE is subscribed to (the Session-AMBR and
//! default QoS the SMF reads from the UDM, the UE-AMBR the AMF reads),
//! limited by these rules. Rules can match the subscriber categories in the
//! UE's policy data in the UDR (TS 29.519).

use std::net::SocketAddr;

use corus_sbi::nrf::NrfConfig;
use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub sbi: SbiConfig,
    /// The NRF to register with and discover the UDR through.
    pub nrf: Option<NrfConfig>,
    /// Where to read policy data.
    pub udr: UdrConfig,
    /// What a session gets when neither the subscription nor a rule says.
    pub defaults: Defaults,
    /// Session management policy rules: the first that matches a PDU
    /// session's DNN and slice applies.
    pub sm_policies: Vec<SmPolicyRule>,
    /// Access and mobility policy rules: the first that matches a UE
    /// applies.
    pub am_policies: Vec<AmPolicyRule>,
    /// PCC rules (TS 23.503 §6.3): QoS for service data flows. Every rule
    /// that matches a PDU session applies to it.
    pub pcc_rules: Vec<PccRuleConfig>,
}

/// A PCC rule: which sessions get it, the service data flows it covers,
/// and their QoS. Unset match fields match anything.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct PccRuleConfig {
    /// The PCC rule identifier, unique among the rules.
    pub id: String,
    pub subscriber_category: Option<String>,
    pub dnn: Option<String>,
    pub sst: Option<u8>,
    pub sd: Option<String>,
    /// 1 (first) to 254; the default QoS rule is last (255).
    pub precedence: u8,
    /// Flow descriptions (TS 29.214 §5.4.2), such as
    /// `permit out 17 from 10.201.0.2 5000 to assigned`.
    pub flows: Vec<String>,
    /// `BIDIRECTIONAL` (the default), `DOWNLINK` or `UPLINK`.
    pub flow_direction: Option<String>,
    #[serde(rename = "5qi")]
    pub five_qi: u8,
    /// ARP priority level; the defaults' if unset.
    pub arp_priority: Option<u8>,
    /// For a GBR 5QI: the maximum and guaranteed flow bit rates, per
    /// direction.
    pub max_bitrate_uplink: Option<String>,
    pub max_bitrate_downlink: Option<String>,
    pub guaranteed_bitrate_uplink: Option<String>,
    pub guaranteed_bitrate_downlink: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct UdrConfig {
    /// A fixed UDR apiRoot, such as `http://127.0.0.1:7780`. If unset, the
    /// UDR is discovered through the NRF; without an NRF either, the PCF
    /// decides without policy data.
    pub api_root: Option<String>,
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
            bind: SocketAddr::from(([127, 0, 0, 1], 7783)),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Defaults {
    /// Session-AMBR, as TS 29.571 bit rates (`100 Mbps`).
    pub session_ambr_uplink: String,
    pub session_ambr_downlink: String,
    #[serde(rename = "5qi")]
    pub five_qi: u8,
    pub arp_priority: u8,
}

impl Default for Defaults {
    fn default() -> Self {
        Defaults {
            session_ambr_uplink: "1 Gbps".into(),
            session_ambr_downlink: "1 Gbps".into(),
            five_qi: 9,
            arp_priority: 8,
        }
    }
}

/// A session management policy rule. Unset match fields match anything;
/// unset policy fields leave the subscribed value.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SmPolicyRule {
    /// A subscriber category the UE has for the session's slice and DNN
    /// (`subscCats` in its SM policy data).
    pub subscriber_category: Option<String>,
    pub dnn: Option<String>,
    pub sst: Option<u8>,
    /// Slice differentiator, six hex digits.
    pub sd: Option<String>,
    /// The most Session-AMBR authorised, per direction.
    pub max_session_ambr_uplink: Option<String>,
    pub max_session_ambr_downlink: Option<String>,
    /// The default QoS flow's 5QI and ARP priority level.
    #[serde(rename = "5qi")]
    pub five_qi: Option<u8>,
    pub arp_priority: Option<u8>,
}

/// An access and mobility policy rule. An unset match field matches
/// anything.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct AmPolicyRule {
    /// A subscriber category the UE has (`subscCats` in its AM policy data).
    pub subscriber_category: Option<String>,
    /// RAT/Frequency Selection Priority index for the RAN (1 to 256).
    pub rfsp: Option<u16>,
    /// The most UE-AMBR authorised, per direction.
    pub max_ue_ambr_uplink: Option<String>,
    pub max_ue_ambr_downlink: Option<String>,
}

impl Config {
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        let config: Config = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        let rate = |name: &str, value: &str| {
            corus_sbi::bitrate::parse(value)
                .map(drop)
                .ok_or_else(|| anyhow::anyhow!("{name}: {value:?} is not a bit rate such as \"100 Mbps\""))
        };
        let qos = |five_qi: u8, arp: u8| {
            anyhow::ensure!(five_qi >= 1, "5qi must be 1 to 255");
            anyhow::ensure!((1..=15).contains(&arp), "arp-priority must be 1 to 15");
            Ok(())
        };
        let d = &self.defaults;
        rate("defaults.session-ambr-uplink", &d.session_ambr_uplink)?;
        rate("defaults.session-ambr-downlink", &d.session_ambr_downlink)?;
        qos(d.five_qi, d.arp_priority)?;
        for (i, r) in self.sm_policies.iter().enumerate() {
            for v in [&r.max_session_ambr_uplink, &r.max_session_ambr_downlink]
                .into_iter()
                .flatten()
            {
                rate(&format!("sm-policies[{i}]"), v)?;
            }
            qos(r.five_qi.unwrap_or(d.five_qi), r.arp_priority.unwrap_or(d.arp_priority))?;
            if let Some(sd) = &r.sd {
                anyhow::ensure!(
                    sd.len() == 6 && sd.bytes().all(|b| b.is_ascii_hexdigit()),
                    "sm-policies[{i}].sd must be six hex digits"
                );
            }
        }
        let mut ids = std::collections::HashSet::new();
        for (i, r) in self.pcc_rules.iter().enumerate() {
            let at = format!("pcc-rules[{i}]");
            anyhow::ensure!(
                !r.id.is_empty()
                    && r.id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                "{at}.id must be letters, digits, - and _"
            );
            anyhow::ensure!(ids.insert(&r.id), "{at}: the id {:?} is used twice", r.id);
            anyhow::ensure!((1..=254).contains(&r.precedence), "{at}.precedence must be 1 to 254");
            anyhow::ensure!(!r.flows.is_empty(), "{at} has no flows");
            for f in &r.flows {
                let flow: corus_types::flow::FlowDescription = f.parse().map_err(|e| anyhow::anyhow!("{at}: {e}"))?;
                flow.datapath_supported()
                    .map_err(|e| anyhow::anyhow!("{at}: {f:?}: {e}"))?;
            }
            if let Some(d) = &r.flow_direction {
                d.parse::<corus_types::flow::FlowDirection>()
                    .map_err(|e| anyhow::anyhow!("{at}.flow-direction: {e}"))?;
            }
            qos(r.five_qi, r.arp_priority.unwrap_or(d.arp_priority))?;
            let rates = [
                &r.max_bitrate_uplink,
                &r.max_bitrate_downlink,
                &r.guaranteed_bitrate_uplink,
                &r.guaranteed_bitrate_downlink,
            ];
            for v in rates.iter().copied().flatten() {
                rate(&at, v)?;
            }
            if corus_types::qos::is_gbr(r.five_qi) {
                anyhow::ensure!(
                    rates.iter().all(|r| r.is_some()),
                    "{at}: 5QI {} is GBR: set max- and guaranteed-bitrate-uplink and -downlink",
                    r.five_qi
                );
                let bps = |v: &Option<String>| v.as_deref().and_then(corus_sbi::bitrate::parse).unwrap_or(0);
                anyhow::ensure!(
                    bps(&r.guaranteed_bitrate_uplink) <= bps(&r.max_bitrate_uplink)
                        && bps(&r.guaranteed_bitrate_downlink) <= bps(&r.max_bitrate_downlink),
                    "{at}: a guaranteed bit rate is above its maximum"
                );
            } else {
                anyhow::ensure!(
                    rates.iter().all(|r| r.is_none()),
                    "{at}: 5QI {} is not GBR: its flow has no maximum or guaranteed bit rate",
                    r.five_qi
                );
            }
        }
        for (i, am) in self.am_policies.iter().enumerate() {
            for v in [&am.max_ue_ambr_uplink, &am.max_ue_ambr_downlink].into_iter().flatten() {
                rate(&format!("am-policies[{i}]"), v)?;
            }
            if let Some(rfsp) = am.rfsp {
                anyhow::ensure!((1..=256).contains(&rfsp), "am-policies[{i}].rfsp must be 1 to 256");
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
        let config = Config::from_toml(
            r#"
            [[sm-policies]]
            dnn = "internet"
            sst = 1
            max-session-ambr-downlink = "100 Mbps"
            5qi = 8
            [[am-policies]]
            subscriber-category = "gold"
            rfsp = 3
            [udr]
            api-root = "http://127.0.0.1:7780"
            "#,
        )
        .unwrap();
        assert_eq!(config.sm_policies[0].five_qi, Some(8));
        assert_eq!(config.am_policies[0].rfsp, Some(3));
        assert_eq!(config.am_policies[0].subscriber_category.as_deref(), Some("gold"));
        assert!(Config::from_toml("[[sm-policies]]\nmax-session-ambr-uplink = \"fast\"").is_err());
        assert!(Config::from_toml("[[sm-policies]]\narp-priority = 16").is_err());
        assert!(Config::from_toml("[[am-policies]]\nrfsp = 0").is_err());
    }

    #[test]
    fn pcc_rules() {
        let voice = r#"
            [[pcc-rules]]
            id = "voice"
            precedence = 10
            flows = ["permit out 17 from 10.201.0.2 5000 to assigned"]
            5qi = 1
            max-bitrate-uplink = "128 Kbps"
            max-bitrate-downlink = "128 Kbps"
            guaranteed-bitrate-uplink = "64 Kbps"
            guaranteed-bitrate-downlink = "64 Kbps"
            "#;
        let c = Config::from_toml(voice).unwrap();
        assert_eq!(c.pcc_rules[0].five_qi, 1);
        let video =
            "[[pcc-rules]]\nid = \"v\"\nprecedence = 20\nflows = [\"permit out 6 from any 443 to assigned\"]\n5qi = 6";
        assert!(Config::from_toml(video).is_ok());
        for bad in [
            voice.replace("guaranteed-bitrate-uplink = \"64 Kbps\"", ""),
            voice.replace("64 Kbps", "1 Mbps"),
            voice.replace("5qi = 1", "5qi = 9"),
            voice.replace("10.201.0.2 5000", "10.201.0.0/24"),
            voice.replace("precedence = 10", "precedence = 255"),
            voice.replace("id = \"voice\"", "id = \"a b\""),
            format!("{voice}\n{}", voice.replace("precedence = 10", "precedence = 11")),
        ] {
            assert!(Config::from_toml(&bad).is_err(), "{bad}");
        }
    }
}
