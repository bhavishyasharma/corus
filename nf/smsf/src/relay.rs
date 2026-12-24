//! The CP and RP layers of SMS over NAS (TS 24.011) and the service
//! centre: what the SMSF does with a UE's CP message, and how it delivers
//! messages.
//!
//! A transaction the UE starts (its CP-DATA, TI flag 0) is answered with
//! TI flag 1; one the SMSF starts (a delivery) uses TI flag 0, and the UE's
//! answers come with TI flag 1.

use std::sync::Arc;

use corus_nas::sms::{Address, Cp, CpBody, Deliver, Rp, Submit, TP_MMS, rp_cause};
use corus_sbi::multipart::{Part, SMS};
use http::Method;
use serde_json::{Value, json};

use crate::{Smsf, Stored as Kept};

impl Smsf {
    /// Send a CP message to a UE through its AMF (N1N2 message transfer,
    /// N1 message class SMS); through another AMF of its set, should that
    /// one be gone (ADR 0024).
    async fn to_ue(&self, supi: &str, cp: &Cp) {
        let Some((amf_id, amf_set)) = self.ues().get(supi).map(|u| (u.amf_id.clone(), u.amf_set.clone())) else {
            return;
        };
        let Ok(octets) = cp.encode() else { return };
        let path = format!("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages");
        let data = json!({
            "n1MessageContainer": { "n1MessageClass": "SMS", "n1MessageContent": { "contentId": "sms" } },
        });
        let parts = [Part::new("sms", SMS, octets)];
        let binding = corus_sbi::binding::bound(&amf_id, amf_set.as_deref());
        let client = self.client.routed(binding.as_ref());
        let send = |root: String| {
            let url = format!("{root}{path}");
            let (client, data, parts) = (&client, &data, &parts);
            async move { client.send_multipart::<_, Value>(Method::POST, &url, data, parts).await }
        };
        let sent = match (&self.config.amf_api_root, &self.nrf) {
            (Some(root), _) => send(root.trim_end_matches('/').to_string())
                .await
                .map(|_| amf_id.clone()),
            (None, Some(nrf)) => {
                let to = corus_sbi::nrf::Bound {
                    nf_instance_id: &amf_id,
                    nf_set: amf_set.as_deref(),
                    target_nf_type: "AMF",
                    requester_nf_type: "SMSF",
                    service: "namf-comm",
                };
                nrf.send_bound(&to, send).await.map(|(amf, _)| amf)
            }
            (None, None) => {
                tracing::warn!(%supi, "no AMF to send SMS through");
                return;
            }
        };
        match sent {
            // Another AMF of the set serves the UE now.
            Ok(amf) if amf != amf_id => {
                if let Some(ue) = self.ues().get_mut(supi) {
                    ue.amf_id = amf;
                }
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(%supi, error = %e, "SMS to the UE failed"),
        }
    }

    /// The UE registered for SMS with this MSISDN.
    fn ue_by_msisdn(&self, msisdn: &str) -> Option<String> {
        self.ues()
            .iter()
            .find(|(_, u)| u.msisdn.as_deref() == Some(msisdn))
            .map(|(supi, _)| supi.clone())
    }
}

/// A CP message from the UE `supi`.
pub async fn from_ue(smsf: Arc<Smsf>, supi: String, cp: Cp) {
    let rpdu = match cp.body {
        CpBody::Data(rpdu) => rpdu,
        CpBody::Ack => return,
        CpBody::Error(cause) => {
            tracing::warn!(%supi, ti = cp.ti, cause, "CP-ERROR from the UE");
            return;
        }
    };
    // Every CP-DATA is acknowledged, on its own transaction.
    smsf.to_ue(&supi, &Cp::ack(!cp.ti_flag, cp.ti)).await;
    let rp = match Rp::decode(&rpdu) {
        Ok(rp) => rp,
        Err(e) => {
            tracing::warn!(%supi, error = %e, "RP message not understood");
            return;
        }
    };
    match rp {
        Rp::DataFromUe { mr, tpdu, .. } => {
            let answer = submit(&smsf, &supi, &tpdu).await;
            let answer = match answer {
                Ok(()) => Rp::AckToUe { mr },
                Err(cause) => Rp::ErrorToUe { mr, cause },
            };
            let Ok(rpdu) = answer.encode() else { return };
            smsf.to_ue(&supi, &Cp::data(true, cp.ti, rpdu)).await;
        }
        Rp::AckFromUe { mr } => {
            let done = {
                let mut ues = smsf.ues();
                ues.get_mut(&supi).and_then(|u| {
                    let from = u.in_flight.remove(&cp.ti)?;
                    Some((from, u.msisdn.clone().unwrap_or_default()))
                })
            };
            if let Some((from, to)) = done {
                tracing::info!(%from, %to, mr, "SMS delivered");
                smsf.delivered
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push((from, to));
            }
        }
        Rp::ErrorFromUe { mr, cause } => {
            if let Some(u) = smsf.ues().get_mut(&supi) {
                u.in_flight.remove(&cp.ti);
            }
            tracing::warn!(%supi, mr, cause, "the UE refused an SMS");
        }
        Rp::Smma { mr } => {
            let Ok(rpdu) = (Rp::AckToUe { mr }).encode() else {
                return;
            };
            smsf.to_ue(&supi, &Cp::data(true, cp.ti, rpdu)).await;
            let msisdn = smsf.ues().get(&supi).and_then(|u| u.msisdn.clone());
            if let Some(msisdn) = msisdn {
                deliver_stored(smsf.clone(), msisdn).await;
            }
        }
        other => tracing::warn!(%supi, ?other, "RP message not expected from a UE"),
    }
}

/// Take an SMS-SUBMIT from `supi`: deliver it, or keep it for a number not
/// registered for SMS. `Err` is the RP cause to refuse it with.
async fn submit(smsf: &Arc<Smsf>, supi: &str, tpdu: &[u8]) -> Result<(), u8> {
    let (mo, from) = {
        let ues = smsf.ues();
        let ue = ues.get(supi).ok_or(rp_cause::NETWORK_OUT_OF_ORDER)?;
        (ue.mo, ue.msisdn.clone())
    };
    if !mo {
        tracing::info!(%supi, "SMS refused: MO SMS not subscribed");
        return Err(rp_cause::CALL_BARRED);
    }
    let submit = Submit::decode(tpdu).map_err(|_| rp_cause::INVALID_MANDATORY_INFORMATION)?;
    let from = from.unwrap_or_else(|| smsf.config.sc_address.clone());
    let to = submit.destination.digits.clone();
    tracing::info!(%from, %to, "SMS submitted");
    match smsf.ue_by_msisdn(&to) {
        Some(receiver) => {
            if !smsf.ues().get(&receiver).is_some_and(|u| u.mt) {
                tracing::info!(%to, "SMS refused: MT SMS not subscribed");
                return Err(rp_cause::CALL_BARRED);
            }
            deliver(smsf, &receiver, &from, &submit).await;
        }
        None => {
            let mut stored = smsf.stored.lock().unwrap_or_else(|e| e.into_inner());
            if stored.len() >= smsf.config.max_stored {
                return Err(rp_cause::NETWORK_OUT_OF_ORDER);
            }
            tracing::info!(%to, "number not registered for SMS; message kept");
            stored.push(Kept { to, from, submit });
        }
    }
    Ok(())
}

/// Deliver `submit` from `from` to the UE `receiver`: SMS-DELIVER in
/// RP-DATA in CP-DATA, on a new transaction.
async fn deliver(smsf: &Arc<Smsf>, receiver: &str, from: &str, submit: &Submit) {
    let (ti, mr, to) = {
        let mut ues = smsf.ues();
        let Some(ue) = ues.get_mut(receiver) else { return };
        let (ti, mr) = (ue.next_ti, ue.next_mr);
        ue.next_ti = (ue.next_ti + 1) % 7;
        ue.next_mr = ue.next_mr.wrapping_add(1);
        ue.in_flight.insert(ti, from.to_string());
        (ti, mr, ue.msisdn.clone().unwrap_or_default())
    };
    let now = chrono::Utc::now();
    use chrono::{Datelike, Timelike};
    let deliver = Deliver {
        flags: TP_MMS | (submit.flags & corus_nas::sms::TP_UDHI),
        originator: Address::international(from),
        pid: submit.pid,
        dcs: submit.dcs,
        scts: corus_nas::sms::scts(
            now.year() as u32,
            now.month(),
            now.day(),
            now.hour(),
            now.minute(),
            now.second(),
        ),
        udl: submit.udl,
        ud: submit.ud.clone(),
    };
    let rp = Rp::DataToUe {
        mr,
        originator: Address::international(&smsf.config.sc_address),
        tpdu: match deliver.encode() {
            Ok(t) => t,
            Err(_) => return,
        },
    };
    let Ok(rpdu) = rp.encode() else { return };
    tracing::info!(%from, %to, ti, "SMS sent to the UE");
    smsf.to_ue(receiver, &Cp::data(false, ti, rpdu)).await;
}

/// Deliver the messages kept for `msisdn`, now that it is registered.
pub async fn deliver_stored(smsf: Arc<Smsf>, msisdn: String) {
    let Some(receiver) = smsf.ue_by_msisdn(&msisdn) else {
        return;
    };
    let kept: Vec<Kept> = {
        let mut stored = smsf.stored.lock().unwrap_or_else(|e| e.into_inner());
        let (theirs, rest) = std::mem::take(&mut *stored).into_iter().partition(|s| s.to == msisdn);
        *stored = rest;
        theirs
    };
    for k in kept {
        deliver(&smsf, &receiver, &k.from, &k.submit).await;
    }
}
