//! SM policy from the PCF (Npcf_SMPolicyControl, TS 29.512; TS 23.502
//! §4.3.2.2.1 step 7): the SMF opens an SM policy association for each PDU
//! session with the subscribed Session-AMBR and default QoS, and applies
//! the session rule the PCF authorises. Without a PCF (none configured or
//! found through the NRF), or if it cannot be reached, the SMF applies its
//! local policy: the subscription (TS 23.503 §6.2.1). The PCF can change
//! the decision later (`UpdateNotify`, TS 29.512 §4.2.3.2), which the SMF
//! applies with a network-requested PDU session modification
//! ([`crate::pdu_session`]).

use corus_nas::types::SNssai;
use corus_pfcp::tsn::{CreatedBridgeInfo, TscContainer};
use serde_json::{Value, json};

use crate::Smf;
use crate::subscription::SessionPolicy;

const BASE_PATH: &str = "/npcf-smpolicycontrol/v1";

fn bitrate(kbps: u32) -> String {
    corus_sbi::bitrate::format(u64::from(kbps) * 1000)
}

fn kbps(rate: &Value) -> Option<u32> {
    let bps = corus_sbi::bitrate::parse(rate.as_str()?)?;
    Some(u32::try_from(bps / 1000).unwrap_or(u32::MAX))
}

/// What a PDU session is, for the PCF.
#[derive(Debug, Clone)]
pub struct SessionInfo<'a> {
    pub supi: &'a str,
    pub pdu_session_id: u8,
    pub dnn: &'a str,
    pub slice: SNssai,
    /// The UE's addresses, which the PCF binds to itself at the BSF.
    pub ue_ipv4: Option<std::net::Ipv4Addr>,
    /// Its IPv6 /64 prefix.
    pub ue_ipv6: Option<std::net::Ipv6Addr>,
    /// TS 29.571 PduSessionType: IPV4, IPV6 or IPV4V6.
    pub pdu_session_type: &'static str,
    /// The networks behind the UE (framed routes), which the PCF binds
    /// too.
    pub framed_routes: &'a [corus_pfcp::ies::FramedRoute],
    /// Where the PCF would notify the SMF of policy changes.
    pub notification_uri: String,
}

/// Whether an `SmPolicyDecision` asks for policy control request trigger
/// `trigger` (TS 29.512 §5.6.2.4 `policyCtrlReqTriggers`); `None` if it
/// leaves the triggers as they were.
pub fn requests(decision: &Value, trigger: &str) -> Option<bool> {
    let triggers = decision.get("policyCtrlReqTriggers")?;
    Some(
        triggers
            .as_array()
            .is_some_and(|a| a.iter().any(|t| t.as_str() == Some(trigger))),
    )
}

/// The containers in an `SmPolicyDecision` for the UPF's TSN bridge (TS
/// 29.512 §4.2.3, ADR 0015): the UMIC (`tsnBridgeManCont`) and the
/// NW-TT ports' PMICs (`tsnPortManContNwtts`). A DS-TT port's
/// (`tsnPortManContDstt`) is for the UE; without the NAS side it is logged
/// and dropped, as are containers that are not base64.
pub fn tsc_containers(decision: &Value) -> Vec<TscContainer> {
    use base64::Engine;
    let decode = |v: &Value| {
        let decoded = v.as_str().map(|s| base64::engine::general_purpose::STANDARD.decode(s));
        match decoded {
            Some(Ok(c)) => Some(c),
            _ => {
                tracing::warn!("a TSN management container from the PCF is not base64; dropped");
                None
            }
        }
    };
    let mut out = Vec::new();
    if let Some(c) = decision.get("tsnBridgeManCont").map(|c| &c["bridgeManCont"]) {
        out.extend(decode(c).map(TscContainer::Node));
    }
    for p in decision["tsnPortManContNwtts"].as_array().into_iter().flatten() {
        let port = p["portNum"].as_u64().and_then(|n| u16::try_from(n).ok());
        match (port, decode(&p["portManCont"])) {
            (Some(port), Some(container)) => out.push(TscContainer::Port { port, container }),
            (None, _) => tracing::warn!(port = %p["portNum"], "a PMIC from the PCF for no NW-TT port; dropped"),
            _ => {}
        }
    }
    if decision.get("tsnPortManContDstt").is_some() {
        tracing::info!("a DS-TT port's PMIC from the PCF (for the UE); not supported, dropped");
    }
    out
}

/// An `SmPolicyUpdateContextData` for the TSN_BRIDGE_INFO trigger (TS
/// 29.512 §4.2.4): the session's bridge and DS-TT port, and the UPF's
/// containers for the TSN AF, if any.
pub fn tsn_bridge_update(bridge: CreatedBridgeInfo, containers: &[TscContainer]) -> Value {
    use base64::Engine;
    let encode = |c: &[u8]| base64::engine::general_purpose::STANDARD.encode(c);
    let mut update = json!({
        "repPolicyCtrlReqTriggers": ["TSN_BRIDGE_INFO"],
        "tsnBridgeInfo": { "bridgeId": bridge.bridge_id, "dsttPortNum": bridge.port },
    });
    let mut ports = Vec::new();
    for c in containers {
        match c {
            TscContainer::Node(c) => update["tsnBridgeManCont"] = json!({ "bridgeManCont": encode(c) }),
            TscContainer::Port { port, container } => {
                ports.push(json!({ "portManCont": encode(container), "portNum": port }));
            }
        }
    }
    if !ports.is_empty() {
        update["tsnPortManContNwtts"] = Value::Array(ports);
    }
    update
}

/// A MAC address as TS 29.571 `MacAddr48` writes it: `02-00-00-00-00-0a`.
pub fn mac_addr48(mac: [u8; 6]) -> String {
    mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join("-")
}

/// The policy in an `SmPolicyDecision`'s session rule (TS 29.512
/// §5.6.2.7; one is expected), with `current` for what it leaves out.
pub fn decided(decision: &Value, current: SessionPolicy) -> SessionPolicy {
    let rule = decision["sessRules"]
        .as_object()
        .and_then(|rules| rules.values().next())
        .cloned()
        .unwrap_or_default();
    let ambr = &rule["authSessAmbr"];
    let qos = &rule["authDefQos"];
    SessionPolicy {
        ambr_uplink_kbps: kbps(&ambr["uplink"]).unwrap_or(current.ambr_uplink_kbps),
        ambr_downlink_kbps: kbps(&ambr["downlink"]).unwrap_or(current.ambr_downlink_kbps),
        five_qi: qos["5qi"]
            .as_u64()
            .and_then(|v| u8::try_from(v).ok())
            .unwrap_or(current.five_qi),
        arp_priority: qos["arp"]["priorityLevel"]
            .as_u64()
            .and_then(|v| u8::try_from(v).ok())
            .unwrap_or(current.arp_priority),
        atsss_allowed: current.atsss_allowed,
    }
}

impl Smf {
    /// The PCF to use: configured, or else discovered through the NRF.
    /// `None` if there is none.
    async fn pcf_api_root(&self) -> Option<String> {
        if let Some(root) = &self.config.pcf_api_root {
            return Some(root.trim_end_matches('/').to_string());
        }
        match self
            .nrf
            .as_ref()?
            .discover_api_root("PCF", "SMF", "npcf-smpolicycontrol")
            .await
        {
            Ok(root) => root,
            Err(e) => {
                tracing::warn!(error = %e, "PCF discovery failed");
                None
            }
        }
    }

    /// Open an SM policy association: its resource URI, the authorised
    /// policy and the whole decision (for its PCC rules), or `None` if the
    /// local policy applies (no PCF, or it failed).
    pub(crate) async fn create_sm_policy(
        &self,
        session: &SessionInfo<'_>,
        subscribed: Option<SessionPolicy>,
    ) -> Option<(String, SessionPolicy, Value)> {
        let root = self.pcf_api_root().await?;
        let mut slice = json!({ "sst": session.slice.sst });
        if let Some(sd) = session.slice.sd {
            slice["sd"] = json!(hex::encode(sd));
        }
        let mut context = json!({
            "supi": session.supi,
            "pduSessionId": session.pdu_session_id,
            "pduSessionType": session.pdu_session_type,
            "dnn": session.dnn,
            "notificationUri": session.notification_uri,
            "sliceInfo": slice,
            "accessType": "3GPP_ACCESS",
            "ratType": "NR",
        });
        if let Some(a) = session.ue_ipv4 {
            context["ipv4Address"] = json!(a.to_string());
        }
        if let Some(p) = session.ue_ipv6 {
            context["ipv6AddressPrefix"] = json!(format!("{p}/64"));
        }
        let routes = |v4: bool| {
            session
                .framed_routes
                .iter()
                .filter(|r| r.network.is_ipv4() == v4)
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        };
        if !routes(true).is_empty() {
            context["ipv4FrameRouteList"] = json!(routes(true));
        }
        if !routes(false).is_empty() {
            context["ipv6FrameRouteList"] = json!(routes(false));
        }
        if let Some(s) = subscribed {
            context["subsSessAmbr"] = json!({
                "uplink": bitrate(s.ambr_uplink_kbps),
                "downlink": bitrate(s.ambr_downlink_kbps),
            });
            context["subsDefQos"] = json!({
                "5qi": s.five_qi,
                "arp": {
                    "priorityLevel": s.arp_priority,
                    "preemptCap": "NOT_PREEMPT",
                    "preemptVuln": "NOT_PREEMPTABLE",
                },
            });
        }
        let url = format!("{root}{BASE_PATH}/sm-policies");
        let response = match self.client.post::<_, Value>(&url, &context).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(supi = session.supi, error = %e, "SM policy association failed; local policy applies");
                return None;
            }
        };
        let Some(location) = response
            .headers
            .get(http::header::LOCATION)
            .and_then(|l| l.to_str().ok())
            .map(str::to_string)
        else {
            tracing::warn!(supi = session.supi, "SM policy association without a Location");
            return None;
        };
        let decision = response.body.unwrap_or_default();
        let fallback = subscribed.unwrap_or(SessionPolicy {
            ambr_uplink_kbps: 1_000_000,
            ambr_downlink_kbps: 1_000_000,
            five_qi: crate::gsm::DEFAULT_5QI,
            arp_priority: 8,
            atsss_allowed: true,
        });
        let policy = decided(&decision, fallback);
        tracing::info!(
            supi = session.supi,
            psi = session.pdu_session_id,
            ambr_uplink_kbps = policy.ambr_uplink_kbps,
            ambr_downlink_kbps = policy.ambr_downlink_kbps,
            five_qi = policy.five_qi,
            "SM policy from the PCF"
        );
        Some((location, policy, decision))
    }

    /// Report to the PCF what its policy control request triggers asked
    /// for (`SmPolicyUpdateContextData`, TS 29.512 §4.2.4); its new
    /// decision, if it gave one.
    pub(crate) async fn update_sm_policy(&self, uri: &str, update: &Value) -> Option<Value> {
        let url = format!("{}/update", uri.trim_end_matches('/'));
        match self.client.post::<_, Value>(&url, update).await {
            Ok(r) => r.body.filter(Value::is_object),
            Err(e) => {
                tracing::warn!(%uri, error = %e, "updating the SM policy association failed");
                None
            }
        }
    }

    /// Delete an SM policy association (TS 29.512 §4.2.5), as the session
    /// ends.
    pub(crate) async fn delete_sm_policy(&self, uri: &str) {
        let url = format!("{}/delete", uri.trim_end_matches('/'));
        if let Err(e) = self.client.post::<_, Value>(&url, &json!({})).await {
            tracing::warn!(%uri, error = %e, "deleting the SM policy association failed");
        }
    }
}

/// TS 29.571 PduSessionType for a TS 24.501 PDU session type.
pub fn pdu_session_type_name(t: u8) -> &'static str {
    match t {
        crate::gsm::PDU_SESSION_TYPE_IPV6 => "IPV6",
        crate::gsm::PDU_SESSION_TYPE_IPV4V6 => "IPV4V6",
        crate::gsm::PDU_SESSION_TYPE_UNSTRUCTURED => "UNSTRUCTURED",
        crate::gsm::PDU_SESSION_TYPE_ETHERNET => "ETHERNET",
        _ => "IPV4",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tsn_containers() {
        let decision = json!({
            "tsnBridgeManCont": { "bridgeManCont": "AQID" },
            "tsnPortManContNwtts": [
                { "portManCont": "BAU=", "portNum": 1 },
                { "portManCont": "not base64!", "portNum": 2 },
                { "portManCont": "BAU=", "portNum": 70000 },
            ],
            "tsnPortManContDstt": { "portManCont": "BAU=", "portNum": 1000 },
        });
        let containers = tsc_containers(&decision);
        assert_eq!(
            containers,
            vec![
                TscContainer::Node(vec![1, 2, 3]),
                TscContainer::Port {
                    port: 1,
                    container: vec![4, 5]
                },
            ]
        );
        assert!(tsc_containers(&json!({})).is_empty());

        let bridge = CreatedBridgeInfo {
            port: 1000,
            bridge_id: 0x0200_0000_0001,
        };
        let update = tsn_bridge_update(bridge, &containers);
        assert_eq!(
            update,
            json!({
                "repPolicyCtrlReqTriggers": ["TSN_BRIDGE_INFO"],
                "tsnBridgeInfo": { "bridgeId": 0x0200_0000_0001_u64, "dsttPortNum": 1000 },
                "tsnBridgeManCont": { "bridgeManCont": "AQID" },
                "tsnPortManContNwtts": [{ "portManCont": "BAU=", "portNum": 1 }],
            })
        );
        // The PCF's containers, read back from the update, are the same.
        assert_eq!(tsc_containers(&update), containers);
    }

    #[test]
    fn triggers_and_macs() {
        let asked = json!({"policyCtrlReqTriggers": ["PLMN_CH", "UE_MAC_CH"]});
        assert_eq!(requests(&asked, "UE_MAC_CH"), Some(true));
        assert_eq!(
            requests(&json!({"policyCtrlReqTriggers": null}), "UE_MAC_CH"),
            Some(false)
        );
        assert_eq!(requests(&json!({}), "UE_MAC_CH"), None);
        assert_eq!(mac_addr48([2, 0, 0, 0, 0, 0x0a]), "02-00-00-00-00-0a");
    }

    #[test]
    fn bit_rates() {
        assert_eq!(bitrate(1_000_000), "1 Gbps");
        assert_eq!(kbps(&json!("100 Mbps")), Some(100_000));
        assert_eq!(kbps(&json!("fast")), None);
    }
}
