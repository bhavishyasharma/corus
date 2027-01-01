//! The UE context kept in the UDSF (TS 23.501 §5.21.2; Nudsf_DataRepository,
//! TS 29.598), so that it outlives the AMF instance that serves the UE.
//!
//! A registered UE's context is a Record, `{SUPI}` in the storage
//! `ue-contexts` of the AMF Set's realm, tagged with its SUPI, its 5G-TMSI
//! and its 5G-S-TMSIs' AMF Pointer and 5G-TMSI (`stmsi`, the old 5G-GUTI's
//! too while the new is unconfirmed): two AMFs of the set may assign one
//! 5G-TMSI, not one 5G-S-TMSI.
//! Its Blocks:
//!
//! - `ueContext`: a `UeContext` (TS 29.518 §6.1.6.2.25), the AMF's own
//!   representation of a UE context for another AMF: identities, the NAS
//!   security context (`seafData`, `mmContextList`), the PDU sessions
//!   (`sessionContextList`), the policy associations and subscription
//!   values;
//! - `amf`: what `UeContext` has no place for, which only this AMF Set
//!   reads: the 5G-GUTI, the UE's location, its subscription and slice
//!   selection as the AMF uses them, and the SMS context.
//!
//! The UE's task saves its context after each change, in the background
//! ([`Ue::keep`]); its record's TTL is the mobile reachable timer, which a
//! save while the UE is in CM-CONNECTED renews. A UE the AMF has no task
//! for (the AMF that had it restarted) is restored from its record when it
//! comes back with its 5G-TMSI or a request names its SUPI, in CM-IDLE
//! ([`crate::Amf::restore_by_supi`]). One nobody restores is implicitly
//! deregistered when its record expires: the UDSF sends the AMF the Record
//! ([`crate::callback`]).
//!
//! The `amf` Block names the AMF that saved it by its AMF Pointer. Another
//! AMF of the set that the UE comes to takes the UE over (TS 23.501
//! §5.21.2.1): it restores the UE as if its own, and moves what was the old
//! AMF's to itself ([`Ue::take_over`]).

use std::time::Duration;

use chrono::{DateTime, Utc};
use corus_crypto::nas::{CipheringAlgorithm, IntegrityAlgorithm};
use corus_nas::types::{MobileIdentity, Nssai, PlmnId, SNssai, UeSecurityCapability};
use corus_sbi::multipart::Part;
use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};

use super::policy::AmPolicy;
use super::security::SecurityContext;
use super::sessions::{PduSession, snssai_json};
use super::slices::Selection;
use super::subscription::Subscription;
use super::{Location, Ue, UeEvent};
use crate::{Amf, N2Out};

/// The storage of UE contexts in the AMF Set's realm.
pub(crate) const STORAGE: &str = "ue-contexts";
pub(crate) const UE_CONTEXT: &str = "ueContext";
pub(crate) const AMF_BLOCK: &str = "amf";

/// How far a restored context's downlink NAS COUNT is moved on: past
/// messages the UE may have been sent after the last save, within the
/// window it estimates COUNTs in (TS 33.501 §6.4.3.1: 8-bit sequence
/// numbers).
const DL_COUNT_MARGIN: u32 = 16;

/// A UE context as its Record holds it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Kept {
    pub meta: Value,
    pub ue_context: Value,
    pub amf: Value,
}

impl Kept {
    /// The Record's parts: meta, then the Blocks.
    pub(crate) fn parts(&self) -> Vec<Part> {
        let json = |v: &Value| serde_json::to_vec(v).expect("JSON serializes");
        vec![
            Part::new("meta", "application/json", json(&self.meta)),
            Part::new(UE_CONTEXT, "application/json", json(&self.ue_context)),
            Part::new(AMF_BLOCK, "application/json", json(&self.amf)),
        ]
    }

    /// From a Record's parts, the Blocks named `{prefix}{blockId}` (as a
    /// search lists them).
    pub(crate) fn from_parts(parts: &[Part], prefix: &str) -> Option<Kept> {
        let block = |id: &str| {
            parts
                .iter()
                .find(|p| p.content_id == format!("{prefix}{id}"))
                .and_then(|p| serde_json::from_slice(&p.body).ok())
        };
        Some(Kept {
            meta: block("meta").unwrap_or(Value::Null),
            ue_context: block(UE_CONTEXT)?,
            amf: block(AMF_BLOCK)?,
        })
    }

    pub(crate) fn supi(&self) -> Option<&str> {
        self.ue_context["supi"].as_str()
    }

    /// The AMF Pointer of the AMF that saved it: by its 5G-GUTI if it
    /// does not say.
    pub(crate) fn owner(&self) -> Option<u8> {
        if let Some(p) = self.amf["pointer"].as_u64() {
            return u8::try_from(p).ok();
        }
        match hex::decode(self.amf["guti"].as_str()?)
            .ok()
            .and_then(|o| MobileIdentity::decode(&o).ok())
        {
            Some(MobileIdentity::Guti(g)) => Some(g.amf_pointer),
            _ => None,
        }
    }
}

/// What the UE's writer is to do.
#[derive(Debug, Clone)]
pub(crate) enum Keep {
    Nothing,
    Save(Box<Kept>),
    /// The UE is deregistered: delete its Record.
    Forget,
}

/// Save what the UE's task hands over, the latest only, until it is told
/// to forget the UE or the task ends.
async fn write(amf: std::sync::Arc<Amf>, supi: String, mut keep: watch::Receiver<Keep>) {
    while keep.changed().await.is_ok() {
        let op = keep.borrow_and_update().clone();
        match op {
            Keep::Nothing => {}
            Keep::Save(kept) => {
                if let Err(e) = amf.put_ue_context(&supi, &kept).await {
                    tracing::warn!(%supi, error = %e, "saving the UE context in the UDSF failed");
                }
            }
            Keep::Forget => {
                if let Err(e) = amf.delete_ue_context(&supi).await {
                    tracing::warn!(%supi, error = %e, "deleting the UE context from the UDSF failed");
                }
                return;
            }
        }
    }
}

fn ambr_json((uplink, downlink): (u64, u64)) -> Value {
    json!({ "uplink": format!("{uplink} bps"), "downlink": format!("{downlink} bps") })
}

fn ambr(v: &Value) -> Option<(u64, u64)> {
    let rate = |r: &Value| corus_sbi::bitrate::parse(r.as_str()?);
    Some((rate(&v["uplink"])?, rate(&v["downlink"])?))
}

pub(crate) fn snssai(v: &Value) -> Option<SNssai> {
    let sst = u8::try_from(v["sst"].as_u64()?).ok()?;
    let sd = match v["sd"].as_str() {
        Some(sd) => Some(hex::decode(sd).ok()?.try_into().ok()?),
        None => None,
    };
    Some(SNssai::new(sst, sd))
}

fn snssais(v: &Value) -> Vec<SNssai> {
    v.as_array().into_iter().flatten().filter_map(snssai).collect()
}

fn plmn_json(p: &PlmnId) -> Value {
    json!({ "mcc": p.mcc, "mnc": p.mnc })
}

fn plmn(v: &Value) -> Option<PlmnId> {
    Some(PlmnId::new(v["mcc"].as_str()?, v["mnc"].as_str()?))
}

fn integrity(name: &str) -> Option<IntegrityAlgorithm> {
    Some(match name {
        "NIA0" => IntegrityAlgorithm::Nia0,
        "NIA1" => IntegrityAlgorithm::Nia1,
        "NIA2" => IntegrityAlgorithm::Nia2,
        "NIA3" => IntegrityAlgorithm::Nia3,
        _ => return None,
    })
}

fn ciphering(name: &str) -> Option<CipheringAlgorithm> {
    Some(match name {
        "NEA0" => CipheringAlgorithm::Nea0,
        "NEA1" => CipheringAlgorithm::Nea1,
        "NEA2" => CipheringAlgorithm::Nea2,
        "NEA3" => CipheringAlgorithm::Nea3,
        _ => return None,
    })
}

fn b64(v: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(v)
}

fn unb64(v: &Value) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(v.as_str()?).ok()
}

fn hex32(v: &Value) -> Option<[u8; 32]> {
    hex::decode(v.as_str()?).ok()?.try_into().ok()
}

/// What a restored UE starts from besides its context.
pub(crate) struct Restored {
    pub ue: Ue,
    /// It was in CM-CONNECTED when last saved: its user plane is to be
    /// deactivated, its N2 connection being gone.
    pub connected: bool,
    /// When its mobile reachable timer expires.
    pub reachable_until: Option<DateTime<Utc>>,
}

impl Ue {
    /// The UE's context, once it is registered (it has a SUPI, a NAS
    /// security context and a 5G-GUTI): `connected` says whether it is in
    /// CM-CONNECTED, `ttl` when its Record expires.
    pub(crate) fn kept(&self, connected: bool, ttl: DateTime<Utc>) -> Option<Kept> {
        let supi = self.supi.as_ref()?;
        let security = self.security.as_ref()?;
        let guti = self.guti.as_ref()?;

        let mut mm = json!({
            "accessType": "3GPP_ACCESS",
            "nasSecurityMode": {
                "integrityAlgorithm": format!("NIA{}", security.keys.integrity as u8),
                "cipheringAlgorithm": format!("NEA{}", security.keys.ciphering as u8),
            },
            "nasDownlinkCount": security.dl_count,
            "allowedNssai": self.allowed_nssai().iter().map(snssai_json).collect::<Vec<_>>(),
        });
        if let Some(ul) = security.ul_count {
            mm["nasUplinkCount"] = json!(ul);
        }
        if let Some(cap) = &self.ue_security_capability {
            mm["ueSecurityCapability"] = json!(b64(&cap.encode()));
        }
        let mut sessions: Vec<(&u8, &PduSession)> = self.sessions.iter().collect();
        sessions.sort_by_key(|(psi, _)| **psi);
        let mut ue_context = json!({
            "supi": supi,
            "seafData": {
                "ngKsi": { "tsc": "NATIVE", "ksi": security.ngksi },
                "keyAmf": { "keyType": "KAMF", "keyVal": hex::encode(security.kamf) },
                "nh": hex::encode(security.nh),
                "ncc": security.ncc,
            },
            "mmContextList": [mm],
            "sessionContextList": sessions.iter().map(|(psi, s)| json!({
                "pduSessionId": psi,
                "smContextRef": s.context,
                "sNssai": snssai_json(&s.s_nssai),
                "dnn": s.dnn.clone().unwrap_or_default(),
                "accessType": "3GPP_ACCESS",
            })).collect::<Vec<_>>(),
        });
        if let Some(pei) = &self.pei {
            ue_context["pei"] = json!(pei);
        }
        if let Some(sub) = &self.subscription {
            if let Some(msisdn) = &sub.msisdn {
                ue_context["gpsiList"] = json!([msisdn]);
            }
            if !sub.groups.is_empty() {
                ue_context["groupList"] = json!(sub.groups);
            }
            if let Some(a) = sub.ue_ambr {
                ue_context["subUeAmbr"] = ambr_json(a);
            }
            sub.restrictions.to_ue_context(&mut ue_context);
        }
        if let Some(p) = &self.am_policy {
            ue_context["pcfAmPolicyUri"] = json!(p.uri);
            if let Some(rfsp) = p.rfsp {
                ue_context["pcfRfsp"] = json!(rfsp);
            }
            if let Some(a) = p.ue_ambr {
                ue_context["pcfUeAmbr"] = ambr_json(a);
            }
        }
        if let Some(uri) = &self.ue_policy {
            ue_context["pcfUePolicyUri"] = json!(uri);
        }

        let guti_octets = MobileIdentity::Guti(guti.clone()).encode().ok()?;
        let mut amf = json!({
            "guti": hex::encode(guti_octets),
            "connected": connected,
            "pointer": self.amf.config.guami.pointer,
            "smsRequested": self.sms_requested,
            "n1Pending": self.n1_pending.iter().map(super::positioning::ToUe::to_json).collect::<Vec<_>>(),
        });
        if let Some(l) = &self.tai {
            amf["location"] = json!({
                "tai": { "plmnId": plmn_json(&l.tai.0), "tac": l.tai.1 },
                "ncgi": { "plmnId": plmn_json(&l.ncgi.0), "nrCellId": l.ncgi.1 },
                "nid": l.nid,
            });
        }
        if let Some(n) = &self.requested_nssai {
            amf["requestedNssai"] = json!(hex::encode(n.encode()));
        }
        if self.emergency {
            amf["emergencyRegistered"] = json!(true);
        }
        if self.unauthenticated {
            amf["unauthenticated"] = json!(true);
        }
        if let Some(dnns) = &self.ladn_indication {
            amf["ladnIndication"] = json!(dnns);
        }
        if let Some(r) = &self.radio_capability {
            amf["radioCapability"] = json!({
                "nr": hex::encode(&r.capability),
                "pagingNr": r.paging_nr.as_ref().map(hex::encode),
                "pagingEutra": r.paging_eutra.as_ref().map(hex::encode),
            });
        }
        if let Some(drx) = self.drx {
            amf["drx"] = json!(drx);
        }
        if let Some(uri) = &self.sdm_subscription {
            amf["sdmSubscription"] = json!(uri);
        }
        if self.udm_registered {
            amf["udmRegistered"] = json!(true);
        }
        if self.nssai_due {
            amf["nssaiDue"] = json!(true);
        }
        if let Some(s) = &self.slice_selection {
            amf["sliceSelection"] = json!({
                "allowed": s.allowed.iter().map(snssai_json).collect::<Vec<_>>(),
                "rejected": s.rejected.iter().map(|(n, c)| json!([snssai_json(n), c])).collect::<Vec<_>>(),
            });
        }
        if !self.nssaa.status.is_empty() {
            amf["nssaa"] = self
                .nssaa
                .status
                .iter()
                .map(|(n, ok)| json!([snssai_json(n), ok]))
                .collect();
        }
        if let Some(s) = &self.subscription {
            amf["subscription"] = json!({
                "nssaaSlices": s.nssaa_slices.iter().map(snssai_json).collect::<Vec<_>>(),
                "defaultSlices": s.default_slices.iter().map(snssai_json).collect::<Vec<_>>(),
                "otherSlices": s.other_slices.iter().map(snssai_json).collect::<Vec<_>>(),
                "defaultDnns": s.default_dnns.iter().map(|(n, d)| json!([snssai_json(n), d])).collect::<Vec<_>>(),
                "lboDnns": s.lbo_dnns.iter().map(|(n, d)| json!([snssai_json(n), d])).collect::<Vec<_>>(),
            });
            if let Some(dnns) = &s.dnns {
                amf["subscription"]["dnns"] = dnns.iter().map(|(n, d)| json!([snssai_json(n), d])).collect();
            }
        }
        if let Some(smsf) = &self.smsf {
            amf["smsf"] = json!(smsf);
        }

        let stmsis: Vec<String> = [Some(guti), self.old_guti.as_ref()]
            .into_iter()
            .flatten()
            .map(|g| stmsi_tag(g.amf_pointer, g.tmsi))
            .collect();
        let meta = json!({
            "ttl": ttl.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "callbackReference": format!("{}/namf-callback/v1/ue-contexts/{supi}/expiry", self.amf.sbi_api_root()),
            "tags": {
                "supi": [supi],
                "tmsi": [format!("{:08x}", guti.tmsi)],
                "stmsi": stmsis,
            },
        });
        Some(Kept { meta, ue_context, amf })
    }

    /// Hand the UE's context to its writer, if it changed or `renew`
    /// (its Record's TTL is renewed). Nothing without a UDSF.
    pub(crate) fn keep(&mut self, connected: bool, renew: bool) {
        if !self.amf.keeps_ue_contexts() {
            return;
        }
        let ttl = Utc::now() + self.amf.mobile_reachable();
        let Some(kept) = self.kept(connected, ttl) else {
            return;
        };
        let same = self
            .last_kept
            .as_ref()
            .is_some_and(|k| k.ue_context == kept.ue_context && k.amf == kept.amf);
        if same && !renew {
            return;
        }
        self.last_kept = Some(kept.clone());
        self.writer().send_replace(Keep::Save(Box::new(kept)));
    }

    /// The UE is deregistered: delete its Record (once what was saved
    /// before is written).
    pub(crate) fn forget(&mut self) {
        if self.last_kept.take().is_some() {
            self.writer().send_replace(Keep::Forget);
        }
    }

    fn writer(&mut self) -> &watch::Sender<Keep> {
        let (amf, supi) = (self.amf.clone(), self.supi.clone().unwrap_or_default());
        self.writer.get_or_insert_with(|| {
            let (tx, rx) = watch::channel(Keep::Nothing);
            tokio::spawn(write(amf, supi, rx));
            tx
        })
    }

    /// A UE in CM-IDLE from its kept context, with a task's channel. Its
    /// N2 connection is none until it comes back.
    pub(crate) fn restore(
        amf: std::sync::Arc<Amf>,
        kept: &Kept,
        events: (mpsc::Sender<UeEvent>, mpsc::Receiver<UeEvent>),
    ) -> anyhow::Result<Restored> {
        use anyhow::Context;
        let c = &kept.ue_context;
        let a = &kept.amf;
        let supi = c["supi"].as_str().context("no supi")?.to_string();
        let security = security_from(c)?;

        let guti = match hex::decode(a["guti"].as_str().context("no guti")?)
            .ok()
            .and_then(|o| MobileIdentity::decode(&o).ok())
        {
            Some(MobileIdentity::Guti(g)) => g,
            _ => anyhow::bail!("guti"),
        };
        let sessions = sessions_from(c);
        let pairs = |v: &Value| -> Vec<(SNssai, String)> {
            v.as_array()
                .into_iter()
                .flatten()
                .filter_map(|p| Some((snssai(&p[0])?, p[1].as_str()?.to_string())))
                .collect()
        };
        let subscription = a.get("subscription").map(|s| Subscription {
            default_slices: snssais(&s["defaultSlices"]),
            other_slices: snssais(&s["otherSlices"]),
            ue_ambr: ambr(&c["subUeAmbr"]),
            default_dnns: pairs(&s["defaultDnns"]),
            lbo_dnns: pairs(&s["lboDnns"]),
            dnns: s.get("dnns").map(pairs),
            msisdn: c["gpsiList"][0].as_str().map(str::to_string),
            groups: super::subscription::strings(&c["groupList"]),
            restrictions: super::restrictions::MobilityRestrictions::from_ue_context(c),
            nssaa_slices: snssais(&s["nssaaSlices"]),
            // Taken when the subscription was read, not kept.
            sor: None,
            upu: None,
        });
        let am_policy = c["pcfAmPolicyUri"].as_str().map(|uri| AmPolicy {
            uri: uri.to_string(),
            rfsp: c["pcfRfsp"].as_u64().and_then(|r| u16::try_from(r).ok()),
            ue_ambr: ambr(&c["pcfUeAmbr"]),
        });
        let location = &a["location"];
        let tai = (|| {
            Some(Location {
                tai: (
                    plmn(&location["tai"]["plmnId"])?,
                    u32::try_from(location["tai"]["tac"].as_u64()?).ok()?,
                ),
                ncgi: (
                    plmn(&location["ncgi"]["plmnId"])?,
                    location["ncgi"]["nrCellId"].as_u64()?,
                ),
                nid: location["nid"].as_str().map(str::to_string),
            })
        })();

        // No N2 connection: a sender nobody receives on.
        let (gnb, _) = mpsc::channel::<N2Out>(1);
        let mut ue = Ue::new(amf, super::NO_CONNECTION, 0, gnb, events, tai);
        ue.supi = Some(supi);
        ue.pei = c["pei"].as_str().map(str::to_string);
        ue.ue_security_capability = security_capability_from(c);
        ue.radio_capability = a.get("radioCapability").and_then(|r| {
            let octets = |v: &serde_json::Value| v.as_str().and_then(|h| hex::decode(h).ok());
            Some(crate::ngap::RadioCapability {
                capability: octets(&r["nr"])?,
                paging_nr: octets(&r["pagingNr"]),
                paging_eutra: octets(&r["pagingEutra"]),
            })
        });
        ue.drx = a["drx"].as_u64().and_then(|d| u8::try_from(d).ok());
        ue.sdm_subscription = a["sdmSubscription"].as_str().map(str::to_string);
        ue.nssai_due = a["nssaiDue"].as_bool().unwrap_or(false);
        ue.nssaa.status = a["nssaa"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| Some((snssai(&p[0])?, p[1].as_bool()?)))
            .collect();
        ue.udm_registered = a["udmRegistered"].as_bool().unwrap_or(false);
        ue.emergency = a["emergencyRegistered"].as_bool().unwrap_or(false);
        ue.unauthenticated = a["unauthenticated"].as_bool().unwrap_or(false);
        ue.ladn_indication = a["ladnIndication"]
            .as_array()
            .map(|dnns| dnns.iter().filter_map(|d| d.as_str().map(str::to_string)).collect());
        ue.requested_nssai = a["requestedNssai"]
            .as_str()
            .and_then(|h| hex::decode(h).ok())
            .and_then(|o| Nssai::decode(&o).ok());
        ue.slice_selection = a.get("sliceSelection").map(|s| Selection {
            allowed: snssais(&s["allowed"]),
            rejected: s["rejected"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|p| Some((snssai(&p[0])?, u8::try_from(p[1].as_u64()?).ok()?)))
                .collect(),
        });
        ue.security = Some(security);
        ue.guti = Some(guti);
        ue.sessions = sessions;
        ue.subscription = subscription;
        ue.am_policy = am_policy;
        ue.ue_policy = c["pcfUePolicyUri"].as_str().map(str::to_string);
        ue.n1_pending = a["n1Pending"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(super::positioning::ToUe::from_json)
            .collect();
        ue.sms_requested = a["smsRequested"].as_bool().unwrap_or(false);
        ue.smsf = a["smsf"].as_str().map(str::to_string);
        // Saved by another AMF of the set: this one takes the UE over.
        ue.taken_over = kept.owner() != Some(ue.amf.config.guami.pointer);
        // What is restored is what the Record has.
        ue.last_kept = Some(kept.clone());
        let reachable_until = kept.meta["ttl"]
            .as_str()
            .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
            .map(|t| t.with_timezone(&Utc));
        Ok(Restored {
            ue,
            connected: a["connected"].as_bool().unwrap_or(false),
            reachable_until,
        })
    }
}

/// The NAS security context in a `UeContext` (TS 29.518 §6.1.6.2.25):
/// its `seafData` and first `mmContextList` entry. The downlink NAS COUNT
/// is moved on past messages sent after it was taken.
pub(crate) fn security_from(c: &Value) -> anyhow::Result<SecurityContext> {
    use anyhow::Context;
    let seaf = &c["seafData"];
    let mm = &c["mmContextList"][0];
    let mode = &mm["nasSecurityMode"];
    let mut security = SecurityContext::new(
        u8::try_from(seaf["ngKsi"]["ksi"].as_u64().context("no ngKsi")?)?,
        hex32(&seaf["keyAmf"]["keyVal"]).context("no keyAmf")?,
        mode["integrityAlgorithm"]
            .as_str()
            .and_then(integrity)
            .context("no integrity algorithm")?,
        mode["cipheringAlgorithm"]
            .as_str()
            .and_then(ciphering)
            .context("no ciphering algorithm")?,
    );
    let dl = u32::try_from(mm["nasDownlinkCount"].as_u64().context("no nasDownlinkCount")?)?;
    security.dl_count = (dl + DL_COUNT_MARGIN) & 0x00ff_ffff;
    security.ul_count = mm["nasUplinkCount"].as_u64().and_then(|v| u32::try_from(v).ok());
    security.nh = hex32(&seaf["nh"]).unwrap_or([0; 32]);
    security.ncc = seaf["ncc"].as_u64().and_then(|v| u8::try_from(v).ok()).unwrap_or(0);
    Ok(security)
}

/// The PDU sessions in a `UeContext`'s `sessionContextList`.
pub(crate) fn sessions_from(c: &Value) -> std::collections::HashMap<u8, PduSession> {
    let mut sessions = std::collections::HashMap::new();
    for s in c["sessionContextList"].as_array().into_iter().flatten() {
        let psi = s["pduSessionId"].as_u64().and_then(|p| u8::try_from(p).ok());
        let context = s["smContextRef"].as_str();
        let s_nssai = snssai(&s["sNssai"]);
        if let (Some(psi), Some(context), Some(s_nssai)) = (psi, context, s_nssai) {
            let dnn = s["dnn"].as_str().filter(|d| !d.is_empty()).map(str::to_string);
            sessions.insert(
                psi,
                PduSession {
                    context: context.to_string(),
                    s_nssai,
                    dnn,
                },
            );
        }
    }
    sessions
}

/// The UE security capability in a `UeContext`.
pub(crate) fn security_capability_from(c: &Value) -> Option<UeSecurityCapability> {
    unb64(&c["mmContextList"][0]["ueSecurityCapability"]).and_then(|o| UeSecurityCapability::decode(&o).ok())
}

/// The `stmsi` tag of a 5G-S-TMSI in the AMF Set: its AMF Pointer and
/// 5G-TMSI.
pub(crate) fn stmsi_tag(pointer: u8, tmsi: u32) -> String {
    format!("{pointer:02x}{tmsi:08x}")
}

/// How long a Record outlives its last save: the mobile reachable timer
/// (T3512 plus four minutes, TS 24.501 §5.3.7).
pub(crate) fn mobile_reachable(t3512: u64) -> Duration {
    Duration::from_secs(t3512) + super::idle::MOBILE_REACHABLE_MARGIN
}
