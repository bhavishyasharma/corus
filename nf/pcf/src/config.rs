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
    /// Where to send UE policy.
    pub amf: AmfConfig,
    /// Where to follow policy counters (spending limits).
    pub chf: ChfConfig,
    /// Where to bind PDU sessions to this PCF.
    pub bsf: BsfConfig,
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
    /// URSP rules (TS 23.503 §6.6.2): which PDU session the UE puts its
    /// traffic in. Every rule that matches a UE goes to it, in one UE
    /// policy section.
    pub ursp_rules: Vec<UrspRuleConfig>,
    /// QoS references (TS 29.514 `qosReference`): the QoS an AF may ask
    /// for a service data flow by name, through Npcf_PolicyAuthorization
    /// (as the NEF does for AsSessionWithQoS).
    pub qos_references: Vec<QosReferenceConfig>,
    /// QoS for AF media components without a QoS reference (TS 29.513
    /// §7.3.3).
    pub media: MediaConfig,
    /// QoS a UE may ask for itself in a PDU session modification
    /// (`RES_MO_RE`, TS 29.512).
    pub ue_requests: UeRequestConfig,
}

/// What a UE may ask for itself: service data flows with one of `5qis`
/// (none: UE requests are not taken). A GBR one gets the bit rates it asks
/// for, up to `max-guaranteed-bitrate`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct UeRequestConfig {
    #[serde(rename = "5qis")]
    pub five_qis: Vec<u8>,
    pub arp_priority: Option<u8>,
    /// Per direction, as a bit rate string ("10 Mbps").
    pub max_guaranteed_bitrate: Option<String>,
}

/// How the PCF authorises media an AF describes without a QoS reference:
/// the 5QI from the media type, bit rates from the requested bandwidths.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct MediaConfig {
    /// The precedence of their PCC rules (default 5).
    pub precedence: u8,
    /// Their ARP priority level; the defaults' if unset.
    pub arp_priority: Option<u8>,
    /// The bit rate of a flow whose bandwidth the AF does not give, per
    /// direction (default 64 Kbps).
    pub bitrate: String,
    /// The 5QI of AF signalling flows (default 5, IMS signalling).
    #[serde(rename = "signalling-5qi")]
    pub signalling_5qi: u8,
}

impl Default for MediaConfig {
    fn default() -> Self {
        MediaConfig {
            precedence: 5,
            arp_priority: None,
            bitrate: "64 Kbps".into(),
            signalling_5qi: 5,
        }
    }
}

/// The QoS behind a QoS reference: as for a PCC rule, without its match
/// fields and flows, which the AF gives.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct QosReferenceConfig {
    pub name: String,
    /// The precedence of the PCC rules made for it, 1 to 254 (default 5:
    /// before most configured rules).
    pub precedence: Option<u8>,
    #[serde(rename = "5qi")]
    pub five_qi: u8,
    pub arp_priority: Option<u8>,
    pub max_bitrate_uplink: Option<String>,
    pub max_bitrate_downlink: Option<String>,
    pub guaranteed_bitrate_uplink: Option<String>,
    pub guaranteed_bitrate_downlink: Option<String>,
}

impl QosReferenceConfig {
    /// A PCC rule with this QoS for `flows`.
    pub fn rule(&self, id: &str, flows: Vec<String>) -> PccRuleConfig {
        PccRuleConfig {
            id: id.to_string(),
            precedence: self.precedence.unwrap_or(5),
            flows,
            five_qi: self.five_qi,
            arp_priority: self.arp_priority,
            max_bitrate_uplink: self.max_bitrate_uplink.clone(),
            max_bitrate_downlink: self.max_bitrate_downlink.clone(),
            guaranteed_bitrate_uplink: self.guaranteed_bitrate_uplink.clone(),
            guaranteed_bitrate_downlink: self.guaranteed_bitrate_downlink.clone(),
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct BsfConfig {
    /// A fixed BSF apiRoot. If unset, the BSF is discovered through the
    /// NRF; without either, sessions are not bound.
    pub api_root: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct ChfConfig {
    /// A fixed CHF apiRoot. If unset, the CHF is discovered through the
    /// NRF; without either, rules with a policy counter never match.
    pub api_root: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct AmfConfig {
    /// A fixed AMF apiRoot. If unset, the AMF is discovered through the
    /// NRF.
    pub api_root: Option<String>,
}

/// A URSP rule: the traffic it covers (all set fields must match; none set
/// is all traffic) and where that traffic goes.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct UrspRuleConfig {
    /// 0 (first) to 255.
    pub precedence: u8,
    /// A subscriber category the UE has (`subscCats` in its UE policy
    /// set); unset for every UE.
    pub subscriber_category: Option<String>,
    /// Traffic for this DNN.
    pub dnn: Option<String>,
    /// An application: `<OS UUID>/<OS App Id>`.
    pub app: Option<String>,
    /// A flow description (one remote address, a protocol, remote ports).
    pub flow: Option<String>,
    /// Route selection descriptors, in their order of precedence.
    pub routes: Vec<RouteConfig>,
}

/// A route selection descriptor: the PDU session for the traffic. Unset
/// fields leave the choice to the UE.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct RouteConfig {
    pub precedence: u8,
    pub sst: Option<u8>,
    /// Slice differentiator, six hex digits.
    pub sd: Option<String>,
    pub dnn: Option<String>,
    /// 1 to 3.
    pub ssc_mode: Option<u8>,
    /// `IPV4`, `IPV6` or `IPV4V6`.
    pub pdu_session_type: Option<String>,
}

/// An `<OS UUID>/<OS App Id>` application.
pub fn parse_app(s: &str) -> anyhow::Result<([u8; 16], String)> {
    let (os, app) = s
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("{s:?} is not <OS UUID>/<OS App Id>"))?;
    let os = uuid::Uuid::parse_str(os).map_err(|e| anyhow::anyhow!("{s:?}: OS Id: {e}"))?;
    anyhow::ensure!(
        !app.is_empty() && app.len() <= 255,
        "{s:?}: the OS App Id must be 1 to 255 octets"
    );
    Ok((*os.as_bytes(), app.to_string()))
}

/// A PDU session type's value (TS 24.501 §9.11.4.11).
pub fn pdu_session_type(s: &str) -> Option<u8> {
    match s {
        "IPV4" => Some(1),
        "IPV6" => Some(2),
        "IPV4V6" => Some(3),
        _ => None,
    }
}

/// A PCC rule: which sessions get it, the service data flows it covers,
/// and their QoS. Unset match fields match anything.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct PccRuleConfig {
    /// The PCC rule identifier, unique among the rules.
    pub id: String,
    pub subscriber_category: Option<String>,
    /// A policy counter and the status it must have, as for SM policy
    /// rules.
    pub policy_counter: Option<String>,
    pub counter_status: Option<String>,
    pub dnn: Option<String>,
    pub sst: Option<u8>,
    pub sd: Option<String>,
    /// 1 (first) to 254; the default QoS rule is last (255).
    pub precedence: u8,
    /// Flow descriptions (TS 29.214 §5.4.2), such as
    /// `permit out 17 from 10.201.0.2 5000 to assigned`, for IP sessions.
    pub flows: Vec<String>,
    /// Ethernet flows, for Ethernet sessions: a rule has these or `flows`.
    pub eth_flows: Vec<EthFlowConfig>,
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

/// An Ethernet flow of a PCC rule (TS 29.514 §5.6.2.17
/// `EthFlowDescription`), as far as the UPF matches one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct EthFlowConfig {
    /// The Ethertype, four hex digits such as `88B5`.
    pub eth_type: String,
    /// The data network side's MAC address, such as `02-00-00-00-00-5e`:
    /// the source of downlink frames and the destination of uplink ones.
    pub peer_mac: Option<String>,
    /// The VLAN ID of the frames' VLAN tag, 1 to 4094.
    pub vlan_id: Option<u16>,
}

impl EthFlowConfig {
    fn check(&self) -> anyhow::Result<()> {
        let hex = self.eth_type.strip_prefix("0x").unwrap_or(&self.eth_type);
        anyhow::ensure!(
            hex.len() == 4 && u16::from_str_radix(hex, 16).is_ok(),
            "eth-type must be four hex digits"
        );
        if let Some(mac) = &self.peer_mac {
            let octets: Vec<&str> = mac.split('-').collect();
            anyhow::ensure!(
                octets.len() == 6 && octets.iter().all(|o| o.len() == 2 && u8::from_str_radix(o, 16).is_ok()),
                "peer-mac must be six pairs of hex digits joined by -"
            );
        }
        anyhow::ensure!(
            self.vlan_id.is_none_or(|v| (1..=4094).contains(&v)),
            "vlan-id must be 1 to 4094"
        );
        Ok(())
    }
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
    /// A policy counter at the CHF (spending limits), and the status it
    /// must have, such as `exceeded`.
    pub policy_counter: Option<String>,
    pub counter_status: Option<String>,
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
        let counters = self
            .sm_policies
            .iter()
            .map(|r| (&r.policy_counter, &r.counter_status))
            .chain(self.pcc_rules.iter().map(|r| (&r.policy_counter, &r.counter_status)));
        for (counter, status) in counters {
            anyhow::ensure!(
                counter.is_some() == status.is_some(),
                "policy-counter and counter-status go together"
            );
        }
        anyhow::ensure!(
            (1..=254).contains(&self.media.precedence),
            "media.precedence must be 1 to 254"
        );
        anyhow::ensure!(
            corus_sbi::bitrate::parse(&self.media.bitrate).is_some(),
            "media.bitrate {:?} is not a bit rate",
            self.media.bitrate
        );
        let mut names = std::collections::HashSet::new();
        for (i, q) in self.qos_references.iter().enumerate() {
            anyhow::ensure!(
                !q.name.is_empty() && names.insert(&q.name),
                "qos-references[{i}]: the name must be set, and used once"
            );
        }
        // QoS references are checked as rules for any flow.
        let references: Vec<(String, PccRuleConfig)> = self
            .qos_references
            .iter()
            .enumerate()
            .map(|(i, q)| {
                (
                    format!("qos-references[{i}]"),
                    q.rule(
                        &format!("qos-reference-{i}"),
                        vec!["permit out ip from any to assigned".into()],
                    ),
                )
            })
            .collect();
        let rules = self
            .pcc_rules
            .iter()
            .enumerate()
            .map(|(i, r)| (format!("pcc-rules[{i}]"), r.clone()))
            .chain(references);
        let mut ids = std::collections::HashSet::new();
        for (at, r) in rules {
            let r = &r;
            let id = r.id.clone();
            anyhow::ensure!(
                !r.id.is_empty()
                    && r.id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                "{at}.id must be letters, digits, - and _"
            );
            anyhow::ensure!(ids.insert(id), "{at}: the id {:?} is used twice", r.id);
            anyhow::ensure!((1..=254).contains(&r.precedence), "{at}.precedence must be 1 to 254");
            anyhow::ensure!(
                r.flows.is_empty() != r.eth_flows.is_empty(),
                "{at} needs flows or eth-flows, not both"
            );
            anyhow::ensure!(r.eth_flows.len() <= 7, "{at} has more than 7 eth-flows");
            for (j, f) in r.eth_flows.iter().enumerate() {
                f.check().map_err(|e| anyhow::anyhow!("{at}.eth-flows[{j}]: {e}"))?;
            }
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
        for (i, r) in self.ursp_rules.iter().enumerate() {
            let at = format!("ursp-rules[{i}]");
            if let Some(app) = &r.app {
                parse_app(app).map_err(|e| anyhow::anyhow!("{at}.app: {e}"))?;
            }
            if let Some(f) = &r.flow {
                let flow: corus_types::flow::FlowDescription =
                    f.parse().map_err(|e| anyhow::anyhow!("{at}.flow: {e}"))?;
                anyhow::ensure!(
                    flow.local_ports.is_none() && matches!(flow.local, corus_types::flow::Local::Assigned),
                    "{at}.flow: a URSP flow is to the UE (assigned), without UE ports"
                );
            }
            anyhow::ensure!(!r.routes.is_empty(), "{at} has no routes");
            for (j, route) in r.routes.iter().enumerate() {
                let at = format!("{at}.routes[{j}]");
                anyhow::ensure!(
                    route.sst.is_some()
                        || route.dnn.is_some()
                        || route.ssc_mode.is_some()
                        || route.pdu_session_type.is_some(),
                    "{at} says nothing: set sst, dnn, ssc-mode or pdu-session-type"
                );
                anyhow::ensure!(route.sd.is_none() || route.sst.is_some(), "{at}: sd needs sst");
                if let Some(sd) = &route.sd {
                    anyhow::ensure!(
                        sd.len() == 6 && sd.bytes().all(|b| b.is_ascii_hexdigit()),
                        "{at}.sd must be six hex digits"
                    );
                }
                if let Some(m) = route.ssc_mode {
                    anyhow::ensure!((1..=3).contains(&m), "{at}.ssc-mode must be 1 to 3");
                }
                if let Some(t) = &route.pdu_session_type {
                    anyhow::ensure!(
                        pdu_session_type(t).is_some(),
                        "{at}.pdu-session-type must be IPV4, IPV6 or IPV4V6"
                    );
                }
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
    fn ursp_rules() {
        let ims = r#"
            [[ursp-rules]]
            precedence = 1
            dnn = "ims"
            [[ursp-rules.routes]]
            precedence = 1
            sst = 1
            sd = "000001"
            dnn = "ims"
            ssc-mode = 1
            pdu-session-type = "IPV4"
            "#;
        let c = Config::from_toml(ims).unwrap();
        assert_eq!(c.ursp_rules[0].routes[0].sd.as_deref(), Some("000001"));
        let app = "[[ursp-rules]]\nprecedence = 2\napp = \"97a498e3-fc92-5c94-8986-0333d06e4e47/com.example.game\"\n[[ursp-rules.routes]]\nprecedence = 1\ndnn = \"internet\"";
        assert!(Config::from_toml(app).is_ok());
        for bad in [
            ims.replace("ssc-mode = 1", "ssc-mode = 4"),
            ims.replace("\"IPV4\"", "\"ETHERNET\""),
            ims.replace("sst = 1\n", ""),
            app.replace("97a498e3", "nope"),
            "[[ursp-rules]]\nprecedence = 1".into(),
            "[[ursp-rules]]\nprecedence = 1\n[[ursp-rules.routes]]\nprecedence = 1".into(),
            "[[ursp-rules]]\nflow = \"permit out 17 from any to assigned 5000\"\n[[ursp-rules.routes]]\ndnn = \"a\""
                .into(),
        ] {
            assert!(Config::from_toml(&bad).is_err(), "{bad}");
        }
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
