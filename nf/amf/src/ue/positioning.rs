//! The UE's part in positioning ([`crate::positioning`]): an LMF's LPP
//! messages to and from the UE (TS 24.501 §5.4.5, payload container type
//! LPP, with the LMF's routing information in Additional information), and
//! its NRPPa to and from the UE's gNB (TS 38.413 §8.13.1).

use corus_nas::gmm::{GmmBody, GmmMessage, iei, payload_container_type};
use corus_nas::ies::Ies;
use corus_nas::security::header_type;
use corus_sbi::multipart::{NAS, NGAP, Part};
use serde_json::{Value, json};

use super::{N1N2, Step, Ue};
use crate::ngap;
use crate::positioning::{Lcs, lmf_of, nrppa_container};

/// What is held for the UE until it is reachable.
#[derive(Debug)]
pub(super) enum ToUe {
    /// DL NAS TRANSPORT: its payload container type and payload, and for
    /// LPP the LMF's routing information.
    Nas {
        kind: u8,
        payload: Vec<u8>,
        routing: Option<Vec<u8>>,
    },
    /// DOWNLINK UE ASSOCIATED NRPPA TRANSPORT: the LMF's Routing ID and
    /// the NRPPa PDU.
    Nrppa { routing: Vec<u8>, pdu: Vec<u8> },
}

impl ToUe {
    /// As kept in the UE context: `[type, payload]` (with the routing
    /// information after for LPP), or `{nrppa, routing}`, in hex.
    pub(super) fn to_json(&self) -> Value {
        match self {
            ToUe::Nas { kind, payload, routing } => match routing {
                Some(routing) => json!([kind, hex::encode(payload), hex::encode(routing)]),
                None => json!([kind, hex::encode(payload)]),
            },
            ToUe::Nrppa { routing, pdu } => json!({ "nrppa": hex::encode(pdu), "routing": hex::encode(routing) }),
        }
    }

    pub(super) fn from_json(v: &Value) -> Option<Self> {
        let hex = |v: &Value| hex::decode(v.as_str()?).ok();
        if v.is_object() {
            return Some(ToUe::Nrppa {
                routing: hex(&v["routing"])?,
                pdu: hex(&v["nrppa"])?,
            });
        }
        Some(ToUe::Nas {
            kind: u8::try_from(v[0].as_u64()?).ok()?,
            payload: hex(&v[1])?,
            routing: hex(&v[2]),
        })
    }
}

impl Ue {
    /// Hold an N1N2 message transfer for no PDU session (UE policy, SMS,
    /// LPP, NRPPa) until the UE is reachable.
    pub(super) fn hold_for_ue(&mut self, transfer: N1N2) {
        let routing = transfer
            .lpp_routing
            .clone()
            .or_else(|| transfer.nrppa.as_ref().map(|(r, _)| r.clone()));
        if let (Some(routing), Some(correlation)) = (routing, transfer.lcs_correlation) {
            self.lcs_correlations.insert(routing, correlation);
        }
        if let (Some(kind), Some(payload)) = (transfer.container, transfer.n1) {
            self.n1_pending.push(ToUe::Nas {
                kind,
                payload,
                routing: transfer.lpp_routing,
            });
        }
        if let Some((routing, pdu)) = transfer.nrppa {
            self.n1_pending.push(ToUe::Nrppa { routing, pdu });
        }
    }

    /// Send what is held for the UE: DL NAS TRANSPORT for N1 messages, and
    /// NRPPa to its gNB.
    pub(super) async fn send_held_for_ue(&mut self, held: ToUe) -> Step<()> {
        match held {
            ToUe::Nas { kind, payload, routing } => {
                let mut dl = GmmMessage::new(GmmBody::DlNasTransport {
                    payload_container_type: kind,
                    payload_container: payload,
                });
                if let Some(routing) = routing {
                    dl.ies.set(iei::ADDITIONAL_INFORMATION, routing).expect("defined");
                }
                let nas = self.protect(
                    header_type::INTEGRITY_PROTECTED_AND_CIPHERED,
                    &dl.encode().expect("encodes"),
                )?;
                let what = match kind {
                    payload_container_type::SMS => "SMS",
                    payload_container_type::LPP => "LPP",
                    _ => "UE policy",
                };
                tracing::info!(supi = ?self.supi, "{what} sent to the UE");
                self.send_nas(nas).await
            }
            ToUe::Nrppa { routing, pdu } => {
                tracing::info!(supi = ?self.supi, "NRPPa sent to the UE's gNB");
                let pdu = ngap::downlink_ue_nrppa(self.amf_ue_ngap_id, self.ran_ue_ngap_id, routing, pdu);
                self.send_ngap(&pdu).await
            }
        }
    }

    /// An LPP message from the UE (UL NAS TRANSPORT): to the LMF its
    /// routing information names (N1MessageNotify); without one the AMF
    /// knows, it is returned (TS 24.501 §5.4.5.2.5).
    pub(super) async fn lpp_from_ue(&mut self, ies: &Ies, payload: Vec<u8>) -> Step<()> {
        let routing = ies.get(iei::ADDITIONAL_INFORMATION).map(<[u8]>::to_vec);
        let lmf = routing.as_deref().and_then(lmf_of);
        let target = match (&lmf, self.supi.clone()) {
            (Some(nf_id), Some(supi)) => self.amf.lmf_target(nf_id, Lcs::Lpp, Some(&supi)).await,
            _ => None,
        };
        let (Some(routing), Some(nf_id), Some((id, uri))) = (routing, lmf, target) else {
            return self.not_forwarded(payload_container_type::LPP, payload).await;
        };
        let mut data = json!({
            "n1NotifySubscriptionId": id,
            "n1MessageContainer": {
                "n1MessageClass": "LPP",
                "n1MessageContent": { "contentId": "n1" },
                "nfId": nf_id,
            },
            "guami": self.amf.guami_json(),
        });
        if let Some(supi) = &self.supi {
            data["supi"] = json!(supi);
        }
        if let Some(correlation) = self.lcs_correlations.get(&routing) {
            data["lcsCorrelationId"] = json!(correlation);
        }
        if self.amf.notify_lmf(&uri, &data, Part::new("n1", NAS, payload)).await {
            tracing::info!(supi = ?self.supi, %nf_id, "LPP from the UE to the LMF");
        }
        Ok(())
    }

    /// UPLINK UE ASSOCIATED NRPPA TRANSPORT: to the LMF its Routing ID
    /// names (N2InfoNotify).
    pub(super) async fn nrppa_from_ran(&mut self, routing: Vec<u8>, pdu: Vec<u8>) {
        let Some(nf_id) = lmf_of(&routing) else {
            tracing::warn!(supi = ?self.supi, "NRPPa for no LMF");
            return;
        };
        let target = match &self.supi {
            Some(supi) => self.amf.lmf_target(&nf_id, Lcs::Nrppa, Some(supi)).await,
            None => None,
        };
        let Some((id, uri)) = target else {
            tracing::warn!(supi = ?self.supi, %nf_id, "NRPPa for an LMF that is not known");
            return;
        };
        let mut data = json!({
            "n2NotifySubscriptionId": id,
            "n2InfoContainer": nrppa_container(&nf_id),
            "guami": self.amf.guami_json(),
        });
        if let Some(correlation) = self.lcs_correlations.get(&routing) {
            data["lcsCorrelationId"] = json!(correlation);
        }
        if self.amf.notify_lmf(&uri, &data, Part::new("n2", NGAP, pdu)).await {
            tracing::info!(supi = ?self.supi, %nf_id, "NRPPa from the UE's gNB to the LMF");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_held_for_the_ue_round_trips_through_its_saved_context() {
        let held = [
            ToUe::Nas {
                kind: payload_container_type::UE_POLICY,
                payload: vec![1, 2],
                routing: None,
            },
            ToUe::Nas {
                kind: payload_container_type::LPP,
                payload: vec![3],
                routing: Some(vec![4; 16]),
            },
            ToUe::Nrppa {
                routing: vec![5; 16],
                pdu: vec![6, 7],
            },
        ];
        for h in held {
            let back = ToUe::from_json(&h.to_json()).unwrap();
            assert_eq!(format!("{back:?}"), format!("{h:?}"));
        }
        // As saved before positioning: [type, payload].
        let old = ToUe::from_json(&json!([2, "0a0b"])).unwrap();
        assert!(matches!(
            old,
            ToUe::Nas {
                kind: 2,
                routing: None,
                ..
            }
        ));
    }
}
