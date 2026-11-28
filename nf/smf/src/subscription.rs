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
}

impl SessionPolicy {
    /// From the SMF's DNN configuration, when no UDM can be asked.
    pub fn configured(dnn: &DnnConfig) -> Self {
        SessionPolicy {
            ambr_uplink_kbps: dnn.ambr_uplink_kbps,
            ambr_downlink_kbps: dnn.ambr_downlink_kbps,
            five_qi: crate::gsm::DEFAULT_5QI,
            arp_priority: 8,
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
    /// The UE's policy for `dnn` in `slice`: `Ok(None)` if it is not
    /// subscribed, an error if the UDM cannot be asked.
    pub(crate) async fn session_policy(
        &self,
        supi: &str,
        slice: &SNssai,
        dnn: &DnnConfig,
    ) -> anyhow::Result<Option<SessionPolicy>> {
        let root = match &self.config.udm_api_root {
            Some(root) => root.trim_end_matches('/').to_string(),
            None => {
                let nrf = self
                    .nrf
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("no UDM configured and no NRF"))?;
                nrf.discover_api_root("UDM", "SMF", "nudm-sdm")
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))?
                    .ok_or_else(|| anyhow::anyhow!("no UDM found through the NRF"))?
            }
        };
        let url = format!(
            "{root}/nudm-sdm/v2/{supi}/sm-data?single-nssai={}&dnn={}",
            percent(&snssai_json(slice).to_string()),
            percent(&dnn.dnn)
        );
        let data: Value = match self.client.get(&url).await {
            Ok(r) => r.body.unwrap_or_default(),
            Err(ClientError::Problem(p)) if p.status == http::StatusCode::NOT_FOUND => return Ok(None),
            Err(e) => anyhow::bail!("{e}"),
        };
        let config = data
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|e| e["dnnConfigurations"].as_object())
            .flat_map(|c| c.iter())
            .find(|(name, _)| name.eq_ignore_ascii_case(&dnn.dnn))
            .map(|(_, c)| c.clone());
        Ok(config.map(|c| SessionPolicy::from_dnn_configuration(&c, dnn)))
    }
}
