//! The PCF's decisions (TS 23.503 §6.2.1): what it authorises for a PDU
//! session and for a UE, from what they are subscribed to, the subscriber
//! categories in their policy data, and the operator's rules.

use serde::{Deserialize, Serialize};

use corus_types::flow::FlowDirection;

use crate::config::{AmPolicyRule, Config, PccRuleConfig, SmPolicyRule};

/// An aggregate bit rate, per direction, in bit/s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ambr {
    pub uplink: u64,
    pub downlink: u64,
}

/// `Ambr` (TS 29.571 §5.5.2) as it travels: bit rate strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmbrJson {
    pub uplink: String,
    pub downlink: String,
}

impl Ambr {
    pub fn from_json(a: &AmbrJson) -> Option<Self> {
        Some(Ambr {
            uplink: corus_sbi::bitrate::parse(&a.uplink)?,
            downlink: corus_sbi::bitrate::parse(&a.downlink)?,
        })
    }

    pub fn to_json(self) -> AmbrJson {
        AmbrJson {
            uplink: corus_sbi::bitrate::format(self.uplink),
            downlink: corus_sbi::bitrate::format(self.downlink),
        }
    }

    /// Each direction at most `max`'s, where `max` sets one.
    fn capped(self, uplink: Option<u64>, downlink: Option<u64>) -> Self {
        Ambr {
            uplink: uplink.map_or(self.uplink, |m| self.uplink.min(m)),
            downlink: downlink.map_or(self.downlink, |m| self.downlink.min(m)),
        }
    }
}

fn rate(s: &Option<String>) -> Option<u64> {
    s.as_deref().and_then(corus_sbi::bitrate::parse)
}

/// The default QoS flow's 5QI and ARP (TS 29.571 §5.5.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefaultQos {
    pub five_qi: u8,
    pub arp_priority: u8,
    pub preempt_cap: bool,
    pub preempt_vuln: bool,
}

/// What a PDU session is: its DNN, slice, and what it is subscribed to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRequest {
    pub dnn: String,
    pub sst: u8,
    pub sd: Option<String>,
    pub subscribed_ambr: Option<Ambr>,
    pub subscribed_qos: Option<DefaultQos>,
    /// The subscriber categories in the UE's policy data for this slice and
    /// DNN.
    pub categories: Vec<String>,
    /// The status of the UE's policy counters at the CHF, by counter.
    pub counters: std::collections::HashMap<String, String>,
    /// Whether it is an Ethernet PDU session, which gets the PCC rules with
    /// Ethernet flows (and IP sessions the others).
    pub ethernet: bool,
}

/// Whether a rule's subscriber category, if it names one, is among the
/// UE's.
fn has_category(rule: Option<&str>, categories: &[String]) -> bool {
    rule.is_none_or(|c| categories.iter().any(|u| u == c))
}

/// What the PCF authorises for a session: its session rule and PCC rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionDecision {
    pub ambr: Ambr,
    pub qos: DefaultQos,
    pub pcc: Vec<PccDecision>,
}

/// A PCC rule for a session (TS 29.512 §5.6.2.6) with its QoS data
/// (§5.6.2.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PccDecision {
    pub id: String,
    pub precedence: u8,
    /// Flow descriptions, as configured (and checked).
    pub flows: Vec<String>,
    pub eth_flows: Vec<crate::config::EthFlowConfig>,
    pub direction: FlowDirection,
    /// Each flow's own direction, where they differ (a UE's packet
    /// filters); empty: `direction` for all.
    pub flow_directions: Vec<FlowDirection>,
    pub five_qi: u8,
    pub arp_priority: u8,
    /// For a GBR flow: its maximum and guaranteed bit rates.
    pub mbr: Option<Ambr>,
    pub gbr: Option<Ambr>,
    /// The traffic control data's flow status, when the rule's flows do
    /// not all pass: `ENABLED-UPLINK`, `ENABLED-DOWNLINK` or `DISABLED`.
    pub gate: Option<&'static str>,
    /// Whether the SMF is to report the rule once its resources are
    /// allocated (`SUCC_RES_ALLO`, for an AF that asked).
    pub report_allocation: bool,
}

impl PccDecision {
    /// Each flow's direction.
    pub fn directions(&self) -> Vec<FlowDirection> {
        if self.flow_directions.len() == self.flows.len() {
            self.flow_directions.clone()
        } else {
            vec![self.direction; self.flows.len()]
        }
    }
}

/// Whether a rule's match fields (unset ones match anything) fit a session.
fn matches(
    category: Option<&str>,
    counter: (Option<&str>, Option<&str>),
    dnn: Option<&str>,
    sst: Option<u8>,
    sd: Option<&str>,
    request: &SessionRequest,
) -> bool {
    let counter_matches = match counter {
        (Some(c), Some(status)) => request.counters.get(c).is_some_and(|s| s == status),
        _ => true,
    };
    counter_matches
        && has_category(category, &request.categories)
        && dnn.is_none_or(|d| d.eq_ignore_ascii_case(&request.dnn))
        && sst.is_none_or(|s| s == request.sst)
        && sd.is_none_or(|sd| request.sd.as_deref().is_some_and(|r| r.eq_ignore_ascii_case(sd)))
}

impl SmPolicyRule {
    fn matches(&self, request: &SessionRequest) -> bool {
        matches(
            self.subscriber_category.as_deref(),
            (self.policy_counter.as_deref(), self.counter_status.as_deref()),
            self.dnn.as_deref(),
            self.sst,
            self.sd.as_deref(),
            request,
        )
    }
}

impl PccRuleConfig {
    fn matches(&self, request: &SessionRequest) -> bool {
        matches(
            self.subscriber_category.as_deref(),
            (self.policy_counter.as_deref(), self.counter_status.as_deref()),
            self.dnn.as_deref(),
            self.sst,
            self.sd.as_deref(),
            request,
        )
    }

    pub(crate) fn decision(&self, default_arp: u8) -> PccDecision {
        let both = |ul: &Option<String>, dl: &Option<String>| {
            Some(Ambr {
                uplink: rate(ul)?,
                downlink: rate(dl)?,
            })
        };
        PccDecision {
            id: self.id.clone(),
            precedence: self.precedence,
            flows: self.flows.clone(),
            eth_flows: self.eth_flows.clone(),
            direction: self
                .flow_direction
                .as_deref()
                .and_then(|d| d.parse().ok())
                .unwrap_or(FlowDirection::Bidirectional),
            flow_directions: Vec::new(),
            five_qi: self.five_qi,
            arp_priority: self.arp_priority.unwrap_or(default_arp),
            mbr: both(&self.max_bitrate_uplink, &self.max_bitrate_downlink),
            gbr: both(&self.guaranteed_bitrate_uplink, &self.guaranteed_bitrate_downlink),
            gate: None,
            report_allocation: false,
        }
    }
}

/// The Session-AMBR and default QoS for a PDU session: the subscribed ones
/// (or the defaults), with the first matching rule's limits and QoS.
pub fn session(config: &Config, request: &SessionRequest) -> SessionDecision {
    let d = &config.defaults;
    let defaults = Ambr {
        uplink: corus_sbi::bitrate::parse(&d.session_ambr_uplink).unwrap_or(1_000_000_000),
        downlink: corus_sbi::bitrate::parse(&d.session_ambr_downlink).unwrap_or(1_000_000_000),
    };
    let subscribed_qos = request.subscribed_qos.unwrap_or(DefaultQos {
        five_qi: d.five_qi,
        arp_priority: d.arp_priority,
        preempt_cap: false,
        preempt_vuln: false,
    });
    let ambr = request.subscribed_ambr.unwrap_or(defaults);
    let pcc: Vec<PccDecision> = config
        .pcc_rules
        .iter()
        .filter(|r| r.matches(request) && r.eth_flows.is_empty() != request.ethernet)
        .map(|r| r.decision(d.arp_priority))
        .collect();
    match config.sm_policies.iter().find(|r| r.matches(request)) {
        Some(rule) => SessionDecision {
            ambr: ambr.capped(
                rate(&rule.max_session_ambr_uplink),
                rate(&rule.max_session_ambr_downlink),
            ),
            qos: DefaultQos {
                five_qi: rule.five_qi.unwrap_or(subscribed_qos.five_qi),
                arp_priority: rule.arp_priority.unwrap_or(subscribed_qos.arp_priority),
                ..subscribed_qos
            },
            pcc,
        },
        None => SessionDecision {
            ambr,
            qos: subscribed_qos,
            pcc,
        },
    }
}

/// The URSP rules for a UE with `categories` (TS 24.526 §5.2), in their
/// order in the configuration. The configuration was checked on load.
pub fn ursp(config: &Config, categories: &[String]) -> Vec<corus_nas::ue_policy::UrspRule> {
    use corus_nas::types::SNssai;
    use corus_nas::ue_policy::{Route, RouteSelection, Traffic, UrspRule};
    config
        .ursp_rules
        .iter()
        .filter(|r| has_category(r.subscriber_category.as_deref(), categories))
        .map(|r| {
            let mut traffic = Vec::new();
            if let Some((os, app)) = r.app.as_deref().and_then(|a| crate::config::parse_app(a).ok()) {
                traffic.push(Traffic::OsAppId { os, app });
            }
            if let Some(dnn) = &r.dnn {
                traffic.push(Traffic::Dnn(dnn.clone()));
            }
            if let Some(f) = r
                .flow
                .as_deref()
                .and_then(|f| f.parse::<corus_types::flow::FlowDescription>().ok())
            {
                match f.remote {
                    Some((std::net::IpAddr::V4(addr), len)) => {
                        let mask = if len == 0 { 0 } else { u32::MAX << (32 - u32::from(len)) };
                        traffic.push(Traffic::Ipv4Remote {
                            address: addr.octets(),
                            mask: mask.to_be_bytes(),
                        });
                    }
                    Some((std::net::IpAddr::V6(addr), len)) => traffic.push(Traffic::Ipv6Remote {
                        address: addr.octets(),
                        prefix_length: len,
                    }),
                    None => {}
                }
                if let Some(p) = f.protocol {
                    traffic.push(Traffic::Protocol(p));
                }
                match f.remote_ports {
                    Some((l, h)) if l == h => traffic.push(Traffic::RemotePort(l)),
                    Some((l, h)) => traffic.push(Traffic::RemotePortRange(l, h)),
                    None => {}
                }
            }
            if traffic.is_empty() {
                traffic.push(Traffic::MatchAll);
            }
            let routes = r
                .routes
                .iter()
                .map(|route| {
                    let mut components = Vec::new();
                    if let Some(sst) = route.sst {
                        let sd = route
                            .sd
                            .as_deref()
                            .and_then(|sd| u32::from_str_radix(sd, 16).ok())
                            .map(|sd| {
                                let [_, a, b, c] = sd.to_be_bytes();
                                [a, b, c]
                            });
                        components.push(Route::Snssai(SNssai::new(sst, sd)));
                    }
                    if let Some(dnn) = &route.dnn {
                        components.push(Route::Dnn(dnn.clone()));
                    }
                    if let Some(m) = route.ssc_mode {
                        components.push(Route::SscMode(m));
                    }
                    if let Some(t) = route
                        .pdu_session_type
                        .as_deref()
                        .and_then(crate::config::pdu_session_type)
                    {
                        components.push(Route::PduSessionType(t));
                    }
                    RouteSelection {
                        precedence: route.precedence,
                        components,
                    }
                })
                .collect();
            UrspRule {
                precedence: r.precedence,
                traffic,
                routes,
            }
        })
        .collect()
}

/// The access and mobility policy for a UE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AmDecision {
    pub rfsp: Option<u16>,
    pub ue_ambr: Option<Ambr>,
}

/// The AM policy for a UE with `categories`: the first matching rule's
/// RFSP, and the subscribed UE-AMBR within its limits; with no subscribed
/// UE-AMBR, the limits alone if both are set.
pub fn am(config: &Config, categories: &[String], subscribed: Option<Ambr>) -> AmDecision {
    let rule = config
        .am_policies
        .iter()
        .find(|r| has_category(r.subscriber_category.as_deref(), categories));
    let Some(rule) = rule else {
        return AmDecision {
            rfsp: None,
            ue_ambr: subscribed,
        };
    };
    AmDecision {
        rfsp: rule.rfsp,
        ue_ambr: ue_ambr(rule, subscribed),
    }
}

fn ue_ambr(rule: &AmPolicyRule, subscribed: Option<Ambr>) -> Option<Ambr> {
    let (uplink, downlink) = (rate(&rule.max_ue_ambr_uplink), rate(&rule.max_ue_ambr_downlink));
    match subscribed {
        Some(s) => Some(s.capped(uplink, downlink)),
        None => Some(Ambr {
            uplink: uplink?,
            downlink: downlink?,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(rules: &str) -> Config {
        Config::from_toml(rules).unwrap()
    }

    fn request(dnn: &str, sd: Option<&str>) -> SessionRequest {
        SessionRequest {
            dnn: dnn.into(),
            sst: 1,
            sd: sd.map(Into::into),
            subscribed_ambr: Some(Ambr {
                uplink: 200_000_000,
                downlink: 500_000_000,
            }),
            subscribed_qos: Some(DefaultQos {
                five_qi: 9,
                arp_priority: 8,
                preempt_cap: false,
                preempt_vuln: true,
            }),
            categories: Vec::new(),
            counters: Default::default(),
            ethernet: false,
        }
    }

    #[test]
    fn without_rules_the_subscription_is_authorised() {
        let decision = session(&Config::default(), &request("internet", None));
        assert_eq!(
            decision.ambr,
            Ambr {
                uplink: 200_000_000,
                downlink: 500_000_000
            }
        );
        assert_eq!(decision.qos.five_qi, 9);
        assert!(decision.qos.preempt_vuln);
    }

    #[test]
    fn the_first_matching_rule_limits_and_sets_qos() {
        let c = config(
            r#"
            [[sm-policies]]
            dnn = "ims"
            5qi = 5
            [[sm-policies]]
            dnn = "internet"
            sd = "000001"
            max-session-ambr-downlink = "100 Mbps"
            max-session-ambr-uplink = "1 Gbps"
            5qi = 8
            [[sm-policies]]
            max-session-ambr-uplink = "1 Mbps"
            "#,
        );
        let d = session(&c, &request("internet", Some("000001")));
        assert_eq!(
            d.ambr,
            Ambr {
                uplink: 200_000_000,
                downlink: 100_000_000
            },
            "capped, not raised"
        );
        assert_eq!((d.qos.five_qi, d.qos.arp_priority), (8, 8));
        // Another slice: the catch-all rule.
        let d = session(&c, &request("internet", None));
        assert_eq!(d.ambr.uplink, 1_000_000);
        assert_eq!(d.qos.five_qi, 9);
    }

    #[test]
    fn without_a_subscription_the_defaults_apply() {
        let mut r = request("internet", None);
        r.subscribed_ambr = None;
        r.subscribed_qos = None;
        let d = session(&Config::default(), &r);
        assert_eq!(d.ambr.uplink, 1_000_000_000);
        assert_eq!((d.qos.five_qi, d.qos.arp_priority), (9, 8));
    }

    #[test]
    fn rules_can_match_subscriber_categories() {
        let c = config(
            r#"
            [[sm-policies]]
            subscriber-category = "gold"
            5qi = 6
            [[sm-policies]]
            5qi = 8
            "#,
        );
        let mut r = request("internet", None);
        assert_eq!(session(&c, &r).qos.five_qi, 8);
        r.categories = vec!["silver".into(), "gold".into()];
        assert_eq!(session(&c, &r).qos.five_qi, 6);
    }

    #[test]
    fn rules_can_match_policy_counters() {
        let c = config(
            r#"
            [[sm-policies]]
            policy-counter = "data-cap"
            counter-status = "exceeded"
            max-session-ambr-downlink = "1 Mbps"
            "#,
        );
        let mut r = request("internet", None);
        assert_eq!(session(&c, &r).ambr.downlink, 500_000_000, "status unknown");
        r.counters.insert("data-cap".into(), "normal".into());
        assert_eq!(session(&c, &r).ambr.downlink, 500_000_000);
        r.counters.insert("data-cap".into(), "exceeded".into());
        assert_eq!(session(&c, &r).ambr.downlink, 1_000_000);
    }

    #[test]
    fn pcc_rules_that_match_apply() {
        let c = config(
            r#"
            [[pcc-rules]]
            id = "voice"
            subscriber-category = "gold"
            precedence = 10
            flows = ["permit out 17 from 10.201.0.2 5000 to assigned"]
            5qi = 1
            max-bitrate-uplink = "128 Kbps"
            max-bitrate-downlink = "128 Kbps"
            guaranteed-bitrate-uplink = "64 Kbps"
            guaranteed-bitrate-downlink = "64 Kbps"
            [[pcc-rules]]
            id = "web"
            dnn = "internet"
            precedence = 20
            flows = ["permit out 6 from any 443 to assigned"]
            flow-direction = "DOWNLINK"
            5qi = 6
            "#,
        );
        let mut r = request("internet", None);
        let d = session(&c, &r);
        assert_eq!(d.pcc.len(), 1);
        assert_eq!(d.pcc[0].id, "web");
        assert_eq!(d.pcc[0].direction, FlowDirection::Downlink);
        assert_eq!((d.pcc[0].mbr, d.pcc[0].arp_priority), (None, 8));
        r.categories = vec!["gold".into()];
        let d = session(&c, &r);
        assert_eq!(
            d.pcc.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(),
            ["voice", "web"]
        );
        assert_eq!(d.pcc[0].gbr.unwrap().downlink, 64_000);
    }

    /// PCC rules with Ethernet flows go to Ethernet sessions, the others
    /// to IP ones; a rule has one kind or the other, and its Ethernet
    /// flows are checked.
    #[test]
    fn ethernet_pcc_rules() {
        let c = config(
            r#"
            [[pcc-rules]]
            id = "plc"
            precedence = 10
            5qi = 82
            max-bitrate-uplink = "1 Mbps"
            max-bitrate-downlink = "1 Mbps"
            guaranteed-bitrate-uplink = "1 Mbps"
            guaranteed-bitrate-downlink = "1 Mbps"
            [[pcc-rules.eth-flows]]
            eth-type = "88B5"
            peer-mac = "02-00-00-00-00-5e"
            vlan-id = 7
            [[pcc-rules]]
            id = "web"
            precedence = 20
            flows = ["permit out 6 from any 443 to assigned"]
            5qi = 6
            "#,
        );
        let mut r = request("factory", None);
        assert_eq!(
            session(&c, &r).pcc.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(),
            ["web"]
        );
        r.ethernet = true;
        let d = session(&c, &r);
        assert_eq!(d.pcc.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(), ["plc"]);
        assert_eq!(d.pcc[0].eth_flows[0].vlan_id, Some(7));
        for bad in [
            "flows = [\"permit out 6 from any to assigned\"]\n[[pcc-rules.eth-flows]]\neth-type = \"0800\"",
            "[[pcc-rules.eth-flows]]\neth-type = \"IPv4\"",
            "[[pcc-rules.eth-flows]]\neth-type = \"0800\"\npeer-mac = \"02:00:00:00:00:5e\"",
            "[[pcc-rules.eth-flows]]\neth-type = \"0800\"\nvlan-id = 4095",
        ] {
            let toml = format!("[[pcc-rules]]\nid = \"x\"\nprecedence = 5\n5qi = 9\n{bad}");
            assert!(Config::from_toml(&toml).is_err(), "{bad}");
        }
    }

    #[test]
    fn ursp_for_categories() {
        use corus_nas::ue_policy::{Route, Traffic};
        let c = config(
            r#"
            [[ursp-rules]]
            precedence = 1
            subscriber-category = "gold"
            flow = "permit out 17 from 10.201.0.0/24 5000-5010 to assigned"
            [[ursp-rules.routes]]
            precedence = 1
            sst = 1
            sd = "000001"
            [[ursp-rules]]
            precedence = 255
            [[ursp-rules.routes]]
            precedence = 1
            dnn = "internet"
            pdu-session-type = "IPV4"
            "#,
        );
        let all = ursp(&c, &[]);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].traffic, [Traffic::MatchAll]);
        assert_eq!(
            all[0].routes[0].components,
            [Route::Dnn("internet".into()), Route::PduSessionType(1)]
        );
        let gold = ursp(&c, &["gold".into()]);
        assert_eq!(gold.len(), 2);
        assert_eq!(
            gold[0].traffic,
            [
                Traffic::Ipv4Remote {
                    address: [10, 201, 0, 0],
                    mask: [255, 255, 255, 0]
                },
                Traffic::Protocol(17),
                Traffic::RemotePortRange(5000, 5010),
            ]
        );
        assert_eq!(
            gold[0].routes[0].components,
            [Route::Snssai(corus_nas::types::SNssai::new(1, Some([0, 0, 1])))]
        );
    }

    #[test]
    fn am_policy() {
        let c = config(
            r#"
            [[am-policies]]
            subscriber-category = "gold"
            rfsp = 1
            [[am-policies]]
            rfsp = 5
            max-ue-ambr-downlink = "50 Mbps"
            "#,
        );
        let subscribed = Ambr {
            uplink: 100_000_000,
            downlink: 1_000_000_000,
        };
        assert_eq!(
            am(&c, &[], Some(subscribed)),
            AmDecision {
                rfsp: Some(5),
                ue_ambr: Some(Ambr {
                    uplink: 100_000_000,
                    downlink: 50_000_000
                })
            }
        );
        assert_eq!(am(&c, &[], None).ue_ambr, None, "one direction alone is no UE-AMBR");
        assert_eq!(
            am(&c, &["gold".into()], Some(subscribed)),
            AmDecision {
                rfsp: Some(1),
                ue_ambr: Some(subscribed)
            }
        );
        assert_eq!(
            am(&Config::default(), &[], Some(subscribed)),
            AmDecision {
                rfsp: None,
                ue_ambr: Some(subscribed)
            }
        );
    }
}
