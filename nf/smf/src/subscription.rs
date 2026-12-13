//! The UE's session management subscription (Nudm_SDM sm-data, TS 29.503
//! §5.2.2.2.8): whether it may use a DNN in a slice, and the Session-AMBR
//! and default QoS (5QI, ARP) to give it, the PDU session types and SSC
//! modes it may have, its static address and its charging
//! characteristics.

use std::net::Ipv4Addr;

use corus_nas::types::SNssai;
use corus_sbi::client::ClientError;
use serde_json::{Value, json};

use crate::Smf;
use crate::config::DnnConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionPolicy {
    pub ambr_uplink_kbps: u32,
    pub ambr_downlink_kbps: u32,
    pub five_qi: u8,
    pub arp: crate::qos::Arp,
    /// The subscription's user plane security, if it says.
    pub up_security: Option<crate::security::Policy>,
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
        }
    }
}

/// A DNN configuration of the subscription (`DnnConfiguration`, TS 29.503
/// §6.1.6.2.9): the policy, and what the SMF checks and uses besides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscription {
    pub policy: SessionPolicy,
    /// The PDU session types it may have (`pduSessionTypes`, default and
    /// allowed); empty if the subscription does not say.
    pub session_types: Vec<String>,
    /// The SSC modes it may have (`sscModes`), likewise.
    pub ssc_modes: Vec<String>,
    /// Its static IPv4 address (`staticIpAddress`).
    pub static_ipv4: Option<Ipv4Addr>,
    /// `3gppChargingCharacteristics`, for the CHF.
    pub charging_characteristics: Option<String>,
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
            session_types: listed(&c["pduSessionTypes"], "defaultSessionType", "allowedSessionTypes"),
            ssc_modes: listed(&c["sscModes"], "defaultSscMode", "allowedSscModes"),
            static_ipv4: c["staticIpAddress"]
                .as_array()
                .into_iter()
                .flatten()
                .find_map(|a| a["ipv4Addr"].as_str()?.parse().ok()),
            charging_characteristics: c["3gppChargingCharacteristics"].as_str().map(str::to_string),
        }
    }

    /// Whether it may have an IPv4 PDU session: IPV4, or IPV4V6 (of which
    /// the SMF gives IPv4), is allowed.
    pub fn ipv4_allowed(&self) -> bool {
        self.session_types.is_empty() || self.session_types.iter().any(|t| t == "IPV4" || t == "IPV4V6")
    }

    /// Whether it may have SSC mode 1.
    pub fn ssc_mode_1_allowed(&self) -> bool {
        self.ssc_modes.is_empty() || self.ssc_modes.iter().any(|m| m == "SSC_MODE_1")
    }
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
    /// The UDM's apiRoot for Nudm_SDM: configured, or discovered.
    pub(crate) async fn udm_sdm_api_root(&self) -> anyhow::Result<String> {
        self.udm_api_root("nudm-sdm").await
    }

    /// The UDM's apiRoot for a service: configured, or discovered.
    pub(crate) async fn udm_api_root(&self, service: &str) -> anyhow::Result<String> {
        if let Some(root) = &self.config.udm_api_root {
            return Ok(root.trim_end_matches('/').to_string());
        }
        let nrf = self
            .nrf
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no UDM configured and no NRF"))?;
        nrf.discover_api_root("UDM", "SMF", service)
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
        let config = self
            .dnn_configurations(supi, slice, Some(&dnn.dnn))
            .await?
            .into_iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(&dnn.dnn))
            .map(|(_, c)| c);
        Ok(config.map(|c| Subscription::from_dnn_configuration(&c, dnn)))
    }

    /// The subscription in changed session management data (from a
    /// Nudm_SDM notification): `None` if the DNN is no longer subscribed.
    pub(crate) fn subscription_in(&self, sm_data: &Value, slice: &SNssai, dnn: &str) -> Option<Subscription> {
        let config = self.dnn(dnn, slice)?;
        dnn_configuration(sm_data, dnn).map(|c| Subscription::from_dnn_configuration(&c, &config.config))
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
    /// `dnn` or all: `Value::Null` if there is none.
    pub(crate) async fn sm_data(&self, supi: &str, slice: &SNssai, dnn: Option<&str>) -> anyhow::Result<Value> {
        let root = self.udm_sdm_api_root().await?;
        let mut url = format!(
            "{root}/nudm-sdm/v2/{supi}/sm-data?single-nssai={}",
            percent(&snssai_json(slice).to_string())
        );
        if let Some(dnn) = dnn {
            url.push_str(&format!("&dnn={}", percent(dnn)));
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
