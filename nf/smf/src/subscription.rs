//! The UE's session management subscription (Nudm_SDM sm-data, TS 29.503
//! §5.2.2.2.8): whether it may use a DNN in a slice, and the Session-AMBR
//! and default QoS (5QI, ARP) to give it, the PDU session types and SSC
//! modes it may have, its static address, its charging characteristics,
//! and the networks behind it (framed routes, TS 23.501 §5.6.14).

use std::net::Ipv4Addr;

use corus_nas::types::SNssai;
use corus_sbi::client::ClientError;
use serde_json::{Value, json};

use crate::Smf;
use crate::config::DnnConfig;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionPolicy {
    pub ambr_uplink_kbps: u32,
    pub ambr_downlink_kbps: u32,
    pub five_qi: u8,
    pub arp: crate::qos::Arp,
    /// The subscription's user plane security, if it says.
    pub up_security: Option<crate::security::Policy>,
    /// Whether the UE may have an MA PDU session to the DNN (ATSSS,
    /// `atsssAllowed`); allowed when there is no subscription to ask.
    pub atsss_allowed: bool,
}

impl SessionPolicy {
    /// From the SMF's DNN configuration, when no UDM can be asked.
    pub fn configured(dnn: &DnnConfig) -> Self {
        SessionPolicy {
            ambr_uplink_kbps: dnn.ambr_uplink_kbps,
            ambr_downlink_kbps: dnn.ambr_downlink_kbps,
            five_qi: crate::gsm::DEFAULT_5QI,
            arp: crate::qos::Arp::default(),
            up_security: None,
            atsss_allowed: true,
        }
    }

    /// From a DnnConfiguration (TS 29.503 §6.1.6.2.9).
    fn from_dnn_configuration(c: &Value, fallback: &DnnConfig) -> Self {
        let kbps = |dir: &str, default: u32| {
            c["sessionAmbr"][dir]
                .as_str()
                .and_then(corus_sbi::bitrate::parse)
                .map_or(default, |bps| u32::try_from(bps / 1000).unwrap_or(u32::MAX))
        };
        let qos = &c["5gQosProfile"];
        SessionPolicy {
            ambr_uplink_kbps: kbps("uplink", fallback.ambr_uplink_kbps),
            ambr_downlink_kbps: kbps("downlink", fallback.ambr_downlink_kbps),
            five_qi: qos["5qi"]
                .as_u64()
                .and_then(|v| u8::try_from(v).ok())
                .unwrap_or(crate::gsm::DEFAULT_5QI),
            arp: crate::qos::Arp::from_json(&qos["arp"], crate::qos::Arp::default()),
            up_security: crate::security::from_subscription(&c["upSecurity"]),
            atsss_allowed: c["atsssAllowed"].as_bool().unwrap_or(false),
        }
    }
}

/// A DNN configuration of the subscription (`DnnConfiguration`, TS 29.503
/// §6.1.6.2.9): the policy, and what the SMF checks and uses besides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscription {
    pub policy: SessionPolicy,
    /// The PDU session types it may have (`pduSessionTypes`).
    pub types: SubscribedTypes,
    /// The networks behind the UE (framed routes).
    pub framed_routes: Vec<corus_pfcp::ies::FramedRoute>,
    /// The SSC modes it may have (`sscModes`), likewise.
    pub ssc_modes: Vec<String>,
    /// Its static IPv4 address (`staticIpAddress`).
    pub static_ipv4: Option<Ipv4Addr>,
    /// Its static IPv6 /64 (`staticIpAddress`: an `ipv6Prefix`, or the
    /// /64 of an `ipv6Addr`), as its first address (F1b).
    pub static_ipv6: Option<std::net::Ipv6Addr>,
    /// `3gppChargingCharacteristics`, for the CHF.
    pub charging_characteristics: Option<String>,
    /// The UE's internal group IDs (`internalGroupIds` of the session
    /// management subscription data).
    pub internal_group_ids: Vec<String>,
}

impl Subscription {
    fn from_dnn_configuration(c: &Value, fallback: &DnnConfig) -> Self {
        let listed = |set: &Value, default: &str, allowed: &str| -> Vec<String> {
            std::iter::once(&set[default])
                .chain(set[allowed].as_array().into_iter().flatten())
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        };
        Subscription {
            policy: SessionPolicy::from_dnn_configuration(c, fallback),
            types: SubscribedTypes::from_dnn_configuration(c),
            framed_routes: framed_routes(c),
            ssc_modes: listed(&c["sscModes"], "defaultSscMode", "allowedSscModes"),
            static_ipv4: c["staticIpAddress"]
                .as_array()
                .into_iter()
                .flatten()
                .find_map(|a| a["ipv4Addr"].as_str()?.parse().ok()),
            static_ipv6: static_ipv6(c),
            charging_characteristics: c["3gppChargingCharacteristics"].as_str().map(str::to_string),
            internal_group_ids: Vec::new(),
        }
    }

    /// The SSC modes it may have, as TS 24.501 numbers them, its default
    /// first; none if it does not say.
    pub fn ssc_mode_numbers(&self) -> Vec<u8> {
        self.ssc_modes
            .iter()
            .filter_map(|m| match m.as_str() {
                "SSC_MODE_1" => Some(crate::gsm::SSC_MODE_1),
                "SSC_MODE_2" => Some(crate::gsm::SSC_MODE_2),
                "SSC_MODE_3" => Some(crate::gsm::SSC_MODE_3),
                _ => None,
            })
            .collect()
    }
}

/// The internal group IDs in session management data
/// (`[SessionManagementSubscriptionData]`), each once.
pub fn internal_group_ids(sm_data: &Value) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for id in sm_data
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|e| e["internalGroupIds"].as_array().into_iter().flatten())
        .filter_map(Value::as_str)
    {
        if !ids.iter().any(|i| i == id) {
            ids.push(id.to_string());
        }
    }
    ids
}

/// The DNN configuration for `dnn` in session management data
/// (`[SessionManagementSubscriptionData]`), if there is one.
pub fn dnn_configuration(sm_data: &Value, dnn: &str) -> Option<Value> {
    sm_data
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|e| e["dnnConfigurations"].as_object())
        .flat_map(|c| c.iter())
        .find(|(name, _)| name.eq_ignore_ascii_case(dnn))
        .map(|(_, c)| c.clone())
}

/// The PDU session types a DnnConfiguration allows (TS 29.503
/// PduSessionTypes), as TS 24.501 numbers them: its default and the
/// others. A configuration without them allows any.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubscribedTypes {
    pub default: Option<u8>,
    pub allowed: Vec<u8>,
}

impl SubscribedTypes {
    fn from_dnn_configuration(c: &Value) -> Self {
        let number = |v: &Value| match v.as_str()? {
            "IPV4" => Some(crate::gsm::PDU_SESSION_TYPE_IPV4),
            "IPV6" => Some(crate::gsm::PDU_SESSION_TYPE_IPV6),
            "IPV4V6" => Some(crate::gsm::PDU_SESSION_TYPE_IPV4V6),
            "UNSTRUCTURED" => Some(crate::gsm::PDU_SESSION_TYPE_UNSTRUCTURED),
            "ETHERNET" => Some(crate::gsm::PDU_SESSION_TYPE_ETHERNET),
            _ => None,
        };
        let types = &c["pduSessionTypes"];
        let default = number(&types["defaultSessionType"]);
        let mut allowed: Vec<u8> = default.into_iter().collect();
        allowed.extend(
            types["allowedSessionTypes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(number),
        );
        SubscribedTypes { default, allowed }
    }

    /// Whether type `t` is allowed.
    pub fn allows(&self, t: u8) -> bool {
        self.allowed.is_empty() || self.allowed.contains(&t)
    }

    /// The types of `dnn` that this allows.
    pub fn of(&self, dnn: &DnnConfig, ipv4: bool, ipv6: bool) -> crate::gsm::SessionTypes {
        use crate::gsm::*;
        let dual = self.allows(PDU_SESSION_TYPE_IPV4V6);
        crate::gsm::SessionTypes {
            ipv4: ipv4 && (dual || self.allows(PDU_SESSION_TYPE_IPV4)),
            ipv6: ipv6 && (dual || self.allows(PDU_SESSION_TYPE_IPV6)),
            ipv4v6: dual,
            unstructured: dnn.unstructured && self.allows(PDU_SESSION_TYPE_UNSTRUCTURED),
            ethernet: dnn.ethernet && self.allows(PDU_SESSION_TYPE_ETHERNET),
            default: self.default,
        }
    }
}

/// A DnnConfiguration's framed routes (`ipv4FrameRouteList`,
/// `ipv6FrameRouteList`: TS 29.503 FrameRouteInfo); unreadable ones are
/// left out.
pub fn framed_routes(c: &Value) -> Vec<corus_pfcp::ies::FramedRoute> {
    let list = |key: &str, field: &str| {
        c[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| r[field].as_str())
            .filter_map(|s| {
                let route = corus_pfcp::ies::FramedRoute::parse(s);
                if route.is_none() {
                    tracing::warn!(route = s, "unreadable framed route in the subscription");
                }
                route
            })
            .collect::<Vec<_>>()
    };
    let mut routes = list("ipv4FrameRouteList", "ipv4Mask");
    routes.retain(|r| r.network.is_ipv4());
    let mut v6 = list("ipv6FrameRouteList", "ipv6Prefix");
    v6.retain(|r| r.network.is_ipv6());
    routes.extend(v6);
    routes
}

/// A DnnConfiguration's static IPv6 /64, as its first address: an
/// `ipv6Prefix` of /64 or shorter (its first /64), or an `ipv6Addr`'s /64.
fn static_ipv6(c: &Value) -> Option<std::net::Ipv6Addr> {
    let first_64 = |a: std::net::Ipv6Addr| std::net::Ipv6Addr::from(u128::from(a) & !u128::from(u64::MAX));
    c["staticIpAddress"].as_array().into_iter().flatten().find_map(|a| {
        if let Some(p) = a["ipv6Prefix"].as_str() {
            let (addr, len) = p.split_once('/')?;
            let len: u8 = len.parse().ok()?;
            if len > 64 {
                tracing::warn!(prefix = p, "a static IPv6 prefix longer than /64; ignored");
                return None;
            }
            return addr.parse().ok().map(first_64);
        }
        a["ipv6Addr"].as_str()?.parse().ok().map(first_64)
    })
}

fn snssai_json(s: &SNssai) -> Value {
    match s.sd {
        Some(sd) => json!({ "sst": s.sst, "sd": hex::encode(sd) }),
        None => json!({ "sst": s.sst }),
    }
}

fn percent(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

impl Smf {
    /// The apiRoot of `supi`'s UDM for Nudm_SDM ([`Self::udm_api_root`]).
    pub(crate) async fn udm_sdm_api_root(&self, supi: &str) -> anyhow::Result<String> {
        self.udm_api_root(supi, "nudm-sdm").await
    }

    /// The apiRoot of `supi`'s UDM for a service (TS 23.501 §6.3.8): for a
    /// roaming UE, whose session breaks out here, in its home PLMN; else
    /// configured, or else discovered.
    pub(crate) async fn udm_api_root(&self, supi: &str, service: &str) -> anyhow::Result<String> {
        let home = self.client.home_plmn(supi).await;
        if let (None, Some(root)) = (&home, &self.config.udm_api_root) {
            return Ok(root.trim_end_matches('/').to_string());
        }
        let nrf = self
            .nrf
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no UDM configured and no NRF"))?;
        let params = match &home {
            Some(plmn) => vec![corus_sbi::nrf::in_plmn(plmn), ("supi", supi.to_string())],
            None => Vec::new(),
        };
        nrf.discover_api_root_with("UDM", "SMF", service, &params)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .ok_or_else(|| anyhow::anyhow!("no UDM found through the NRF"))
    }

    /// The UE's subscription to `dnn` in `slice`: `Ok(None)` if it is not
    /// subscribed, an error if the UDM cannot be asked.
    pub(crate) async fn subscription(
        &self,
        supi: &str,
        slice: &SNssai,
        dnn: &DnnConfig,
    ) -> anyhow::Result<Option<Subscription>> {
        let data = self.sm_data(supi, slice, Some(&dnn.dnn)).await?;
        Ok(dnn_configuration(&data, &dnn.dnn).map(|c| Subscription {
            internal_group_ids: internal_group_ids(&data),
            ..Subscription::from_dnn_configuration(&c, dnn)
        }))
    }

    /// The subscription in changed session management data (from a
    /// Nudm_SDM notification): `None` if the DNN is no longer subscribed.
    pub(crate) fn subscription_in(&self, sm_data: &Value, slice: &SNssai, dnn: &str) -> Option<Subscription> {
        let config = self.dnn(dnn, slice)?;
        dnn_configuration(sm_data, dnn).map(|c| Subscription {
            internal_group_ids: internal_group_ids(sm_data),
            ..Subscription::from_dnn_configuration(&c, &config.config)
        })
    }

    /// The UE's default DNN in `slice` (`defaultDnnIndicator`, TS 29.503
    /// §6.1.6.2.9), for a request without a DNN: `Ok(None)` if it has none.
    pub(crate) async fn default_dnn(&self, supi: &str, slice: &SNssai) -> anyhow::Result<Option<String>> {
        Ok(self
            .dnn_configurations(supi, slice, None)
            .await?
            .into_iter()
            .find(|(_, c)| c["defaultDnnIndicator"] == true)
            .map(|(name, _)| name))
    }

    /// The UE's session management data in `slice` (Nudm_SDM sm-data), for
    /// `dnn` or all: `Value::Null` if there is none. For a roaming UE, that
    /// for this network as its serving PLMN.
    pub(crate) async fn sm_data(&self, supi: &str, slice: &SNssai, dnn: Option<&str>) -> anyhow::Result<Value> {
        let root = self.udm_sdm_api_root(supi).await?;
        let mut url = format!(
            "{root}/nudm-sdm/v2/{supi}/sm-data?single-nssai={}",
            percent(&snssai_json(slice).to_string())
        );
        if let Some(dnn) = dnn {
            url.push_str(&format!("&dnn={}", percent(dnn)));
        }
        if let (Some(_), Some(plmn)) = (self.client.home_plmn(supi).await, self.client.plmn()) {
            let plmn = json!({ "mcc": plmn.mcc, "mnc": plmn.mnc }).to_string();
            url.push_str(&format!("&plmn-id={}", percent(&plmn)));
        }
        match self.client.get(&url).await {
            Ok(r) => Ok(r.body.unwrap_or_default()),
            Err(ClientError::Problem(p)) if p.status == http::StatusCode::NOT_FOUND => Ok(Value::Null),
            Err(e) => anyhow::bail!("{e}"),
        }
    }

    /// The UE's DNN configurations in `slice` (Nudm_SDM sm-data), for `dnn`
    /// or all.
    async fn dnn_configurations(
        &self,
        supi: &str,
        slice: &SNssai,
        dnn: Option<&str>,
    ) -> anyhow::Result<Vec<(String, Value)>> {
        let data = self.sm_data(supi, slice, dnn).await?;
        Ok(data
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|e| e["dnnConfigurations"].as_object())
            .flat_map(|c| c.iter())
            .map(|(name, c)| (name.clone(), c.clone()))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_group_ids_once_each() {
        let data = json!([
            { "singleNssai": { "sst": 1 }, "internalGroupIds": ["0000000a-001-01-01", "0000000b-001-01-01"] },
            { "singleNssai": { "sst": 1 }, "internalGroupIds": ["0000000a-001-01-01"] },
            { "singleNssai": { "sst": 1 } },
        ]);
        assert_eq!(
            internal_group_ids(&data),
            vec!["0000000a-001-01-01".to_string(), "0000000b-001-01-01".to_string()]
        );
    }

    #[test]
    fn subscribed_framed_routes() {
        let routes = framed_routes(&json!({
            "ipv4FrameRouteList": [{ "ipv4Mask": "198.51.100.0/24" }, { "ipv4Mask": "nonsense" }],
            "ipv6FrameRouteList": [{ "ipv6Prefix": "2001:db8:100::/48" }, { "ipv6Prefix": "192.0.2.0/24" }],
        }));
        let text: Vec<String> = routes.iter().map(ToString::to_string).collect();
        assert_eq!(text, ["198.51.100.0/24", "2001:db8:100::/48"]);
        assert!(framed_routes(&json!({})).is_empty());
    }

    #[test]
    fn static_ipv6_prefixes() {
        let of = |v: Value| static_ipv6(&json!({ "staticIpAddress": v })).map(|a| a.to_string());
        assert_eq!(
            of(json!([{ "ipv4Addr": "10.45.0.9" }, { "ipv6Prefix": "2001:db8:1:2::/64" }])).as_deref(),
            Some("2001:db8:1:2::")
        );
        assert_eq!(
            of(json!([{ "ipv6Addr": "2001:db8:1:3::5" }])).as_deref(),
            Some("2001:db8:1:3::")
        );
        assert_eq!(of(json!([{ "ipv6Prefix": "2001:db8:1:4::/80" }])), None);
        assert_eq!(of(json!([{ "ipv4Addr": "10.45.0.9" }])), None);
    }

    #[test]
    fn subscribed_types() {
        let types = SubscribedTypes::from_dnn_configuration(&json!({
            "pduSessionTypes": { "defaultSessionType": "ETHERNET", "allowedSessionTypes": ["IPV4"] }
        }));
        assert_eq!(types.default, Some(5));
        assert!(types.allows(5) && types.allows(1) && !types.allows(3));
        let dnn = DnnConfig {
            ethernet: true,
            ..Default::default()
        };
        let allowed = types.of(&dnn, true, true);
        assert!(allowed.ethernet && allowed.ipv4 && !allowed.ipv6 && !allowed.ipv4v6);
        // None given: any.
        let any = SubscribedTypes::from_dnn_configuration(&json!({}));
        assert!(any.allows(4) && any.default.is_none());
        assert!(
            !any.of(&DnnConfig::default(), true, false).ethernet,
            "not an Ethernet DNN"
        );
    }
}
