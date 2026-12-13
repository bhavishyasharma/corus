//! SM contexts kept in the UDSF (Nudsf_DataRepository, TS 29.598), so
//! that an SMF that restarts takes its PDU sessions up again (TS 23.527
//! §4.3): each context is a Record (`{realm}/sm-contexts/records/{ref}`)
//! in the realm of this SMF instance (`smf-{nfInstanceId}`), with the
//! context as a JSON Block, written after each change by a background
//! writer and deleted with the context.
//!
//! At start, the SMF reads its Records back before it sets up N4, and asks
//! the UPFs of the restored sessions to keep them (PFCP Session Retention
//! Information in the Association Setup Request, TS 29.244): a UPF would
//! otherwise drop the sessions of an SMF with a new Recovery Time Stamp.
//! A network command the UE had not answered is not kept.
//!
//! Only an SMF with a configured NF instance ID keeps contexts: one that
//! picks a new ID at each start could not find them again.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use anyhow::Context;
use corus_sbi::client::SbiClient;
use corus_sbi::multipart::{self, Part};
use corus_sbi::nrf::NrfClient;
use http::{Method, StatusCode, header};
use serde_json::json;

use crate::Smf;
use crate::session::SmContext;

const STORAGE: &str = "sm-contexts";
const BLOCK: &str = "smContext";

/// Serde for an S-NSSAI as `{ "sst", "sd" }` (TS 29.571 `Snssai`).
pub mod snssai {
    use corus_nas::types::SNssai;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize, Deserialize)]
    struct Snssai {
        sst: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sd: Option<String>,
    }

    pub fn serialize<S: Serializer>(s: &SNssai, ser: S) -> Result<S::Ok, S::Error> {
        Snssai {
            sst: s.sst,
            sd: s.sd.map(hex::encode),
        }
        .serialize(ser)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<SNssai, D::Error> {
        let s = Snssai::deserialize(de)?;
        let sd = match s.sd {
            Some(sd) => Some(
                hex::decode(&sd)
                    .ok()
                    .and_then(|v| <[u8; 3]>::try_from(v).ok())
                    .ok_or_else(|| serde::de::Error::custom(format!("sd {sd:?}")))?,
            ),
            None => None,
        };
        Ok(SNssai::new(s.sst, sd))
    }
}

/// Serde for a PFCP Volume Measurement.
pub mod volume {
    use corus_pfcp::ies::VolumeMeasurement;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize, Deserialize)]
    pub(super) struct Volume {
        uplink_octets: u64,
        downlink_octets: u64,
        uplink_packets: u64,
        downlink_packets: u64,
    }

    impl From<&VolumeMeasurement> for Volume {
        fn from(v: &VolumeMeasurement) -> Self {
            Volume {
                uplink_octets: v.uplink_octets,
                downlink_octets: v.downlink_octets,
                uplink_packets: v.uplink_packets,
                downlink_packets: v.downlink_packets,
            }
        }
    }

    impl From<Volume> for VolumeMeasurement {
        fn from(v: Volume) -> Self {
            VolumeMeasurement {
                uplink_octets: v.uplink_octets,
                downlink_octets: v.downlink_octets,
                uplink_packets: v.uplink_packets,
                downlink_packets: v.downlink_packets,
            }
        }
    }

    pub fn serialize<S: Serializer>(v: &VolumeMeasurement, ser: S) -> Result<S::Ok, S::Error> {
        Volume::from(v).serialize(ser)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<VolumeMeasurement, D::Error> {
        Volume::deserialize(de).map(Into::into)
    }
}

/// Serde for an optional Volume Measurement.
pub mod opt_volume {
    use corus_pfcp::ies::VolumeMeasurement;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::volume::Volume;

    pub fn serialize<S: Serializer>(v: &Option<VolumeMeasurement>, ser: S) -> Result<S::Ok, S::Error> {
        v.as_ref().map(Volume::from).serialize(ser)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Option<VolumeMeasurement>, D::Error> {
        Ok(Option::<Volume>::deserialize(de)?.map(Into::into))
    }
}

/// Serde for SDF filters: each an IP flow description (TS 29.214) as a
/// string, or an Ethernet flow, and its direction.
pub mod filters {
    use corus_types::flow::FlowDirection;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use crate::qos::{EthFlow, Filter};

    #[derive(Serialize, Deserialize)]
    #[serde(untagged)]
    enum Kept {
        Ip(String),
        Ethernet(EthFlow),
    }

    pub fn serialize<S: Serializer>(f: &[(Filter, FlowDirection)], ser: S) -> Result<S::Ok, S::Error> {
        f.iter()
            .map(|(f, dir)| {
                let f = match f {
                    Filter::Ip(d) => Kept::Ip(d.to_string()),
                    Filter::Ethernet(e) => Kept::Ethernet(*e),
                };
                (f, dir.as_str())
            })
            .collect::<Vec<_>>()
            .serialize(ser)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Vec<(Filter, FlowDirection)>, D::Error> {
        Vec::<(Kept, String)>::deserialize(de)?
            .into_iter()
            .map(|(f, dir)| {
                let f = match f {
                    Kept::Ip(d) => Filter::Ip(
                        d.parse()
                            .map_err(|e| serde::de::Error::custom(format!("{d:?}: {e:?}")))?,
                    ),
                    Kept::Ethernet(e) => Filter::Ethernet(e),
                };
                Ok((
                    f,
                    dir.parse()
                        .map_err(|e| serde::de::Error::custom(format!("{dir:?}: {e:?}")))?,
                ))
            })
            .collect()
    }
}

/// Where the SMF keeps its contexts, and which wait to be written.
#[derive(Debug, Default)]
pub struct Keeper {
    /// `{apiRoot}/nudsf-dr/v1/{realm}/sm-contexts/records`, once found.
    records: tokio::sync::Mutex<Option<String>>,
    /// Contexts changed (or gone) since they were last written.
    dirty: Mutex<BTreeSet<String>>,
    wake: tokio::sync::Notify,
}

/// How the SMF finds the UDSF.
#[derive(Debug, Clone)]
pub struct Udsf {
    pub client: SbiClient,
    pub api_root: Option<String>,
    pub nrf: Option<NrfClient>,
    pub nf_instance_id: uuid::Uuid,
}

impl Udsf {
    /// The records URL, if there is a UDSF.
    async fn records(&self) -> Option<String> {
        let root = match &self.api_root {
            Some(root) => root.trim_end_matches('/').to_string(),
            None => match self.nrf.as_ref()?.discover_api_root("UDSF", "SMF", "nudsf-dr").await {
                Ok(Some(root)) => root.trim_end_matches('/').to_string(),
                Ok(None) => return None,
                Err(e) => {
                    tracing::warn!(error = %e, "UDSF discovery failed");
                    return None;
                }
            },
        };
        Some(format!(
            "{root}/nudsf-dr/v1/smf-{}/{STORAGE}/records",
            self.nf_instance_id
        ))
    }

    /// The contexts kept by an earlier run of this SMF instance, by
    /// reference.
    pub async fn read_all(&self) -> anyhow::Result<Vec<(String, SmContext)>> {
        let Some(records) = self.records().await else {
            return Ok(Vec::new());
        };
        let url = format!("{records}?retrieve-records=META_AND_BLOCKS");
        let (status, headers, body) = self.client.send_bytes(Method::GET, &url, None, &[]).await?;
        if status == StatusCode::NO_CONTENT {
            return Ok(Vec::new());
        }
        anyhow::ensure!(status.is_success(), "{status}");
        let content_type = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let parts = multipart::decode_mixed(content_type, &body).map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let mut contexts = Vec::new();
        for part in &parts {
            let Some(reference) = part.content_id.strip_suffix(&format!("/{BLOCK}")) else {
                continue;
            };
            match serde_json::from_slice::<SmContext>(&part.body) {
                Ok(context) => contexts.push((reference.to_string(), context)),
                Err(e) => tracing::warn!(reference, error = %e, "a kept SM context does not read back; dropped"),
            }
        }
        Ok(contexts)
    }
}

impl Smf {
    /// Note that a context changed (or went), for the writer.
    pub(crate) fn keep(&self, reference: &str) {
        if self.udsf.is_none() {
            return;
        }
        self.keeper
            .dirty
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(reference.to_string());
        self.keeper.wake.notify_one();
    }

    /// Write changed contexts to the UDSF, and delete those gone, as they
    /// come. One writer, so that a context's writes keep their order.
    pub(crate) async fn write_contexts(self: Arc<Self>) {
        let Some(udsf) = self.udsf.clone() else { return };
        loop {
            self.keeper.wake.notified().await;
            loop {
                let next = {
                    let mut dirty = self.keeper.dirty.lock().unwrap_or_else(|e| e.into_inner());
                    dirty.pop_first()
                };
                let Some(reference) = next else { break };
                if let Err(e) = self.write_context(&udsf, &reference).await {
                    tracing::warn!(reference, error = %e, "keeping the SM context in the UDSF failed");
                }
            }
        }
    }

    async fn write_context(&self, udsf: &Udsf, reference: &str) -> anyhow::Result<()> {
        let records = {
            let mut cached = self.keeper.records.lock().await;
            if cached.is_none() {
                *cached = udsf.records().await;
            }
            cached.clone().context("no UDSF")?
        };
        let url = format!("{records}/{reference}");
        let context = self
            .contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(reference)
            .cloned();
        let (status, _, body) = match context {
            Some(c) => {
                let meta = json!({ "tags": { "supi": [c.supi], "upf": [c.upf.to_string()] } });
                let parts = [
                    Part::new("meta", "application/json", serde_json::to_vec(&meta)?),
                    Part::new(BLOCK, "application/json", serde_json::to_vec(&c)?),
                ];
                let (content_type, body) = multipart::encode_mixed(&parts);
                self.client
                    .send_bytes(Method::PUT, &url, Some((&content_type, body)), &[])
                    .await?
            }
            None => {
                let (status, headers, body) = self.client.send_bytes(Method::DELETE, &url, None, &[]).await?;
                if status == StatusCode::NOT_FOUND {
                    return Ok(());
                }
                (status, headers, body)
            }
        };
        anyhow::ensure!(status.is_success(), "{status}: {}", String::from_utf8_lossy(&body));
        Ok(())
    }

    /// Take up the contexts restored from the UDSF: the UE's address, the
    /// N4 SEIDs and TEIDs, and the timers (revalidation and conditions,
    /// charging validity).
    pub(crate) fn restore(self: &Arc<Self>, restored: Vec<(String, SmContext)>) {
        for (reference, mut context) in restored {
            let Some(dnn) = self.dnn(&context.dnn, &context.s_nssai) else {
                tracing::warn!(reference, dnn = %context.dnn, "a kept SM context for a DNN no longer served; dropped");
                self.keep(&reference);
                continue;
            };
            if context.upf >= self.upfs.len() || context.edges().any(|e| e.upf >= self.upfs.len()) {
                tracing::warn!(reference, "a kept SM context for a UPF no longer configured; dropped");
                self.keep(&reference);
                continue;
            }
            if !context.address_released {
                if let (Some(a), Some(p)) = (context.ue_ipv4, self.pool(context.upf, dnn)) {
                    p.claim(a);
                }
                if let (Some(a), Some(p)) = (context.ue_ipv6, dnn.pool6.as_ref()) {
                    p.claim(a);
                }
                if let (Some(d), Some(p)) = (&context.delegated, dnn.delegation.as_ref()) {
                    p.claim(d.prefix);
                }
            }
            let n4 = self.n4(context.upf);
            if !context.pfcp_released {
                n4.set_remote_seid(context.local_seid, Some(context.upf_seid));
            }
            n4.claim_teid(context.upf_n3.teid);
            for edge in context.edges() {
                let n4 = self.n4(edge.upf);
                n4.set_remote_seid(edge.local_seid, Some(edge.upf_seid));
                n4.claim_teid(edge.n3.teid);
                n4.claim_teid(edge.n9.teid);
            }
            if let Some(teid) = context.indirect_forwarding {
                self.n4(context.access().0).claim_teid(teid);
            }
            // A command the UE had not answered is not waited on: the
            // QoS it would have brought is told again.
            context.pending = None;
            tracing::info!(supi = %context.supi, psi = context.pdu_session_id, "SM context restored");
            self.contexts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(reference.clone(), context.clone());
            self.schedule(&reference);
            for (rg, q) in context.charging.iter().flat_map(|c| &c.quotas) {
                self.watch_validity(&reference, *rg, q.granted, q.generation);
            }
            // An SSC mode 3 session left for another (ADR 0018).
            if let Some(crate::session::Relocating::Until(until)) = context.relocating {
                self.watch_relocation(&reference, until);
            }
            // Its UPF has only URR 1 (ADR 0017): released, for the UE to
            // set up again.
            if !context.charging_urrs && !context.pfcp_released {
                tracing::warn!(supi = %context.supi, psi = context.pdu_session_id, "a kept SM context from before charging URRs; released");
                let smf = self.clone();
                tokio::spawn(async move {
                    smf.release_by_network(&reference, crate::gsm::cause::REACTIVATION_REQUESTED)
                        .await
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A context reads back as it was written (but for the pending command).
    #[test]
    fn round_trip() {
        let mut qos = crate::qos::SessionQos::default();
        let decision = json!({
            "pccRules": { "voice": {
                "pccRuleId": "voice",
                "flowInfos": [{ "flowDescription": "permit out 17 from 10.201.0.2 5000 to assigned", "flowDirection": "BIDIRECTIONAL" }],
                "precedence": 10,
                "refQosData": ["q"],
            } },
            "qosDecs": { "q": { "qosId": "q", "5qi": 1, "maxbrUl": "128 Kbps", "maxbrDl": "128 Kbps", "gbrUl": "64 Kbps", "gbrDl": "64 Kbps" } },
        });
        assert!(qos.apply_reporting(&decision).1.is_empty());
        let mut control = crate::policy::PolicyControl::default();
        control.take(
            &json!({ "policyCtrlReqTriggers": ["RE_TIMEOUT"], "revalidationTime": "2030-01-01T00:00:00Z" }),
            chrono::Utc::now(),
        );
        let context = SmContext {
            s_nssai: corus_nas::types::SNssai::new(1, Some([0, 0, 1])),
            qos: qos.clone(),
            qos_at_ue: qos,
            control,
            usage: corus_pfcp::ies::VolumeMeasurement {
                uplink_octets: 1,
                downlink_octets: 2,
                uplink_packets: 3,
                downlink_packets: 4,
            },
            final_usage: Some(Default::default()),
            ..crate::pdu_session::tests::context("amf")
        };
        let json = serde_json::to_value(&context).unwrap();
        let back: SmContext = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(serde_json::to_value(&back).unwrap(), json);
        assert_eq!(back.qos, context.qos);
        assert_eq!(back.control, context.control);
        assert_eq!(back.s_nssai, context.s_nssai);
        assert_eq!(back.usage, context.usage);
    }
}
