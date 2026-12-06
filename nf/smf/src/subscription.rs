//! The UE's session management subscription (Nudm_SDM sm-data, TS 29.503
//! §5.2.2.2.8): whether it may use a DNN in a slice, and the Session-AMBR
//! and default QoS (5QI, ARP) to give it.

use corus_nas::types::SNssai;
use corus_sbi::client::ClientError;
use serde_json::{Value, json};

use crate::Smf;
use crate::config::DnnConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionPolicy {
    pub ambr_uplink_kbps: u32,
    pub ambr_downlink_kbps: u32,
    pub five_qi: u8,
    pub arp_priority: u8,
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
            arp_priority: 8,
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
            arp_priority: qos["arp"]["priorityLevel"]
                .as_u64()
                .and_then(|v| u8::try_from(v).ok())
                .unwrap_or(8),
            up_security: crate::security::from_subscription(&c["upSecurity"]),
        }
    }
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
    async fn udm_sdm_api_root(&self) -> anyhow::Result<String> {
        if let Some(root) = &self.config.udm_api_root {
            return Ok(root.trim_end_matches('/').to_string());
        }
        let nrf = self
            .nrf
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no UDM configured and no NRF"))?;
        nrf.discover_api_root("UDM", "SMF", "nudm-sdm")
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .ok_or_else(|| anyhow::anyhow!("no UDM found through the NRF"))
    }

    /// The UE's policy for `dnn` in `slice`: `Ok(None)` if it is not
    /// subscribed, an error if the UDM cannot be asked.
    pub(crate) async fn session_policy(
        &self,
        supi: &str,
        slice: &SNssai,
        dnn: &DnnConfig,
    ) -> anyhow::Result<Option<SessionPolicy>> {
        let config = self
            .dnn_configurations(supi, slice, Some(&dnn.dnn))
            .await?
            .into_iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(&dnn.dnn))
            .map(|(_, c)| c);
        Ok(config.map(|c| SessionPolicy::from_dnn_configuration(&c, dnn)))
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

    /// The UE's DNN configurations in `slice` (Nudm_SDM sm-data), for `dnn`
    /// or all.
    async fn dnn_configurations(
        &self,
        supi: &str,
        slice: &SNssai,
        dnn: Option<&str>,
    ) -> anyhow::Result<Vec<(String, Value)>> {
        let root = self.udm_sdm_api_root().await?;
        let mut url = format!(
            "{root}/nudm-sdm/v2/{supi}/sm-data?single-nssai={}",
            percent(&snssai_json(slice).to_string())
        );
        if let Some(dnn) = dnn {
            url.push_str(&format!("&dnn={}", percent(dnn)));
        }
        let data: Value = match self.client.get(&url).await {
            Ok(r) => r.body.unwrap_or_default(),
            Err(ClientError::Problem(p)) if p.status == http::StatusCode::NOT_FOUND => return Ok(Vec::new()),
            Err(e) => anyhow::bail!("{e}"),
        };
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
