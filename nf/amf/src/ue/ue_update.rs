//! Steering of roaming (TS 23.122 Annex C; TS 24.501 §5.5.1.2.4, §5.4.5)
//! and UE parameters update (TS 23.502 §4.20; TS 24.501 §5.4.5.3) from the
//! UDM, which the AUSF protected for the UE (TS 33.501 §6.14, §6.15).
//!
//! The UDM gives them in the access and mobility data (`sorInfo`,
//! `upuInfo`); the AMF codes each as its transparent container and passes
//! it on unchanged:
//!
//! - steering of roaming information read at registration goes in the
//!   REGISTRATION ACCEPT, and the UE's acknowledgement comes in
//!   REGISTRATION COMPLETE; information that comes later (a change of the
//!   data) goes in DL NAS TRANSPORT (payload container type SOR
//!   transparent container), acknowledged in UL NAS TRANSPORT;
//! - a UE parameters update goes in DL NAS TRANSPORT once the UE is
//!   registered and connected, acknowledged in UL NAS TRANSPORT.
//!
//! Each acknowledgement goes to the UDM (Nudm_SDM_Info, `sor-ack` and
//! `upu-ack`) with the UE's MAC, for the UDM to check.

use base64::Engine;
use corus_nas::gmm::{GmmBody, GmmMessage, iei, payload_container_type};
use corus_nas::security::header_type;
use corus_nas::types::{Nssai, PlmnId, SNssai};
use corus_nas::ue_update::{self, MAC_LEN, Sor, Steering, Upu, UpuData};
use serde_json::{Value, json};

use super::{Step, Ue};

/// A container for the UE, coded from its header (octet 4), and what the
/// UE's acknowledgement is to name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    pub contents: Vec<u8>,
    /// Whether the UE is to acknowledge it.
    pub ack: bool,
    /// The UDM's `provisioningTime`, which the acknowledgement carries back.
    pub provisioning_time: String,
}

/// Which container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Sor,
    Upu,
}

impl Kind {
    fn payload_type(self) -> u8 {
        match self {
            Kind::Sor => payload_container_type::SOR,
            Kind::Upu => payload_container_type::UE_PARAMETERS_UPDATE,
        }
    }

    /// The UDM resource for the acknowledgement and its MAC attribute.
    fn ack_resource(self) -> (&'static str, &'static str) {
        match self {
            Kind::Sor => ("sor-ack", "sorMacIue"),
            Kind::Upu => ("upu-ack", "upuMacIue"),
        }
    }
}

/// The SOR transparent container of a `SorInfo`, or `None` (logged) if
/// it cannot be coded.
pub fn sor_delivery(info: &Value) -> Option<Delivery> {
    let delivery = (|| {
        let mac = mac(&info["sorMacIausf"])?;
        let counter = counter(&info["countersor"])?;
        let ack = info["ackInd"].as_bool().unwrap_or(false);
        let list = match info.get("steeringContainer") {
            None => Steering::NoChange,
            Some(Value::String(packet)) => Steering::SecuredPacket(base64(packet)?),
            Some(Value::Array(entries)) => Steering::Plmns(
                entries
                    .iter()
                    .map(|e| {
                        let plmn = PlmnId::new(e["plmnId"]["mcc"].as_str()?, e["plmnId"]["mnc"].as_str()?);
                        let access = ue_update::access_technologies(
                            e["accessTechList"]
                                .as_array()?
                                .iter()
                                .map(|t| t.as_str().unwrap_or_default()),
                        )?;
                        Some((plmn, access))
                    })
                    .collect::<Option<_>>()?,
            ),
            Some(_) => return None,
        };
        Some(Delivery {
            contents: Sor { ack, list }.encode(&mac, counter).ok()?,
            ack,
            provisioning_time: info["provisioningTime"].as_str()?.to_string(),
        })
    })();
    if delivery.is_none() {
        tracing::warn!(?info, "steering of roaming information from the UDM cannot be coded");
    }
    delivery
}

/// The UE parameters update transparent container of an `UpuInfo`, or
/// `None` (logged) if it cannot be coded.
pub fn upu_delivery(info: &Value) -> Option<Delivery> {
    let delivery = (|| {
        let mac = mac(&info["upuMacIausf"])?;
        let counter = counter(&info["counterUpu"])?;
        let ack = info["upuAckInd"].as_bool().unwrap_or(false);
        let list = info["upuDataList"]
            .as_array()?
            .iter()
            .map(upu_data)
            .collect::<Option<Vec<Vec<UpuData>>>>()?
            .concat();
        let upu = Upu {
            ack,
            reregister: info["upuRegInd"].as_bool().unwrap_or(false),
            list,
        };
        Some(Delivery {
            contents: upu.encode(&mac, counter).ok()?,
            ack,
            provisioning_time: info["provisioningTime"].as_str()?.to_string(),
        })
    })();
    if delivery.is_none() {
        tracing::warn!(?info, "UE parameters update from the UDM cannot be coded");
    }
    delivery
}

/// The data sets of one `UpuData`.
fn upu_data(data: &Value) -> Option<Vec<UpuData>> {
    let mut out = Vec::new();
    if let Some(packet) = data["secPacket"].as_str() {
        out.push(UpuData::SecuredPacket(base64(packet)?));
    }
    if let Some(nssai) = data["defaultConfNssai"].as_array() {
        let slices = nssai
            .iter()
            .map(|s| {
                let sst = u8::try_from(s["sst"].as_u64()?).ok()?;
                let sd = match s["sd"].as_str() {
                    Some(sd) => Some(hex::decode(sd).ok()?.try_into().ok()?),
                    None => None,
                };
                Some(SNssai::new(sst, sd))
            })
            .collect::<Option<Vec<_>>>()?;
        out.push(UpuData::DefaultConfiguredNssai(Nssai(slices)));
    }
    if data.get("drei").is_some() || data.get("aol").is_some() {
        out.push(UpuData::DisasterRoaming {
            drei: data["drei"].as_bool().unwrap_or(false),
            aol: data["aol"].as_bool().unwrap_or(false),
        });
    }
    if let Some(ri) = data["routingId"].as_str() {
        out.push(UpuData::RoutingIndicator(ue_update::routing_indicator(ri)?));
    }
    Some(out)
}

fn mac(v: &Value) -> Option<[u8; MAC_LEN]> {
    hex::decode(v.as_str()?).ok()?.try_into().ok()
}

fn counter(v: &Value) -> Option<u16> {
    u16::from_str_radix(v.as_str()?, 16).ok()
}

fn base64(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(s).ok()
}

impl Ue {
    /// Take what the subscription has for the UE, to send.
    pub(super) fn take_ue_updates(&mut self) {
        let Some(s) = self.subscription.as_mut() else { return };
        if let Some(sor) = s.sor.take() {
            self.sor_due = Some(sor);
        }
        if let Some(upu) = s.upu.take() {
            self.upu_due = Some(upu);
        }
    }

    /// The SOR transparent container for a REGISTRATION ACCEPT, if one is
    /// due: sent with it.
    pub(super) fn sor_for_accept(&mut self) -> Option<Vec<u8>> {
        let sor = self.sor_due.take()?;
        let contents = sor.contents.clone();
        self.sor_sent = sor.ack.then_some(sor);
        Some(contents)
    }

    /// REGISTRATION COMPLETE: the UE's acknowledgement of the steering of
    /// roaming information in the accept, if it has one.
    pub(super) fn sor_acknowledged_in(&mut self, complete: &GmmMessage) {
        if let Some(contents) = complete.ies.get(iei::SOR_TRANSPARENT_CONTAINER) {
            let contents = contents.to_vec();
            self.acknowledged(Kind::Sor, &contents);
        }
    }

    /// Send what is due in DL NAS TRANSPORT: steering of roaming
    /// information that came after registration, and a UE parameters
    /// update.
    pub(super) async fn deliver_ue_updates(&mut self) -> Step<()> {
        for kind in [Kind::Sor, Kind::Upu] {
            let due = match kind {
                Kind::Sor => self.sor_due.take(),
                Kind::Upu => self.upu_due.take(),
            };
            let Some(delivery) = due else { continue };
            let dl = GmmMessage::new(GmmBody::DlNasTransport {
                payload_container_type: kind.payload_type(),
                payload_container: delivery.contents.clone(),
            });
            let nas = self.protect(
                header_type::INTEGRITY_PROTECTED_AND_CIPHERED,
                &dl.encode().expect("encodes"),
            )?;
            self.send_nas(nas).await?;
            tracing::info!(
                amf_ue_ngap_id = self.amf_ue_ngap_id,
                ?kind,
                ack = delivery.ack,
                "sent to the UE"
            );
            let sent = delivery.ack.then_some(delivery);
            match kind {
                Kind::Sor => self.sor_sent = sent,
                Kind::Upu => self.upu_sent = sent,
            }
        }
        Ok(())
    }

    /// UL NAS TRANSPORT with an SOR or UE parameters update transparent
    /// container: the UE's acknowledgement.
    pub(super) fn ue_update_from_ue(&mut self, payload_type: u8, payload: &[u8]) {
        let kind = if payload_type == payload_container_type::SOR {
            Kind::Sor
        } else {
            Kind::Upu
        };
        self.acknowledged(kind, payload);
    }

    /// Pass the UE's acknowledgement (data type 1, with its MAC-IUE) of
    /// what was sent to the UDM.
    fn acknowledged(&mut self, kind: Kind, contents: &[u8]) {
        let Some(mac) = ue_update::acknowledgement(contents) else {
            tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, ?kind, "not an acknowledgement");
            return;
        };
        let sent = match kind {
            Kind::Sor => self.sor_sent.take(),
            Kind::Upu => self.upu_sent.take(),
        };
        let (Some(sent), Some(supi)) = (sent, self.supi.clone()) else {
            tracing::debug!(
                amf_ue_ngap_id = self.amf_ue_ngap_id,
                ?kind,
                "acknowledgement of nothing asked"
            );
            return;
        };
        let (resource, attribute) = kind.ack_resource();
        let body = json!({ "provisioningTime": sent.provisioning_time, attribute: hex::encode(mac) });
        let amf = self.amf.clone();
        tokio::spawn(async move {
            match amf.udm_acknowledge(&supi, resource, &body).await {
                Ok(()) => tracing::info!(%supi, ?kind, "acknowledgement passed to the UDM"),
                Err(e) => tracing::warn!(%supi, ?kind, error = %e, "acknowledgement to the UDM failed"),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn containers_from_the_udm() {
        let sor = sor_delivery(&json!({
            "ackInd": true,
            "sorMacIausf": "aa".repeat(16),
            "countersor": "0002",
            "provisioningTime": "2026-12-23T10:00:00Z",
            "steeringContainer": [{ "plmnId": { "mcc": "001", "mnc": "02" }, "accessTechList": ["NR"] }],
        }))
        .unwrap();
        assert!(sor.ack);
        assert_eq!(sor.contents[0], 0x0e);
        assert_eq!(&sor.contents[17..19], &[0x00, 0x02]);
        assert_eq!(&sor.contents[19..], &[0x00, 0xf1, 0x20, 0x08, 0x00]);

        let upu = upu_delivery(&json!({
            "upuAckInd": false,
            "upuRegInd": true,
            "upuMacIausf": "bb".repeat(16),
            "counterUpu": "0001",
            "provisioningTime": "2026-12-23T10:00:00Z",
            "upuDataList": [{ "routingId": "12" }],
        }))
        .unwrap();
        assert_eq!(upu.contents[0], 0x04);
        assert_eq!(&upu.contents[19..], &[0x04, 0x00, 0x02, 0x21, 0xff]);

        assert!(sor_delivery(&json!({ "ackInd": true })).is_none(), "no MAC");
    }
}
