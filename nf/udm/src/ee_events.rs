//! The events the UDM detects itself for its event exposure service
//! ([`crate::ee`]; TS 29.503 §6.4.6.3.3), and their reports:
//!
//! - `ROAMING_STATUS`: an AMF of another PLMN than the last registers;
//! - `CHANGE_OF_SUPI_PEI_ASSOCIATION`: the AMF gives another PEI than the
//!   last, which the UDR keeps with the times of its changes (`pei-info`);
//! - `CN_TYPE_CHANGE`: the UE moves between the 5GC and the EPC: the HSS has
//!   the AMF deregistered for it, or an AMF registers for a UE that had none
//!   without an initial registration;
//! - `UE_REACHABILITY_FOR_SMS`, once: an SMSF registers, or the AMF reports
//!   the UE reachable while one is registered; or over IP, an AMF registers
//!   or reports the UE reachable;
//! - `UE_REACHABILITY_FOR_DATA` through the UDM (`INDIRECT_REPORT`), at the
//!   same;
//! - `UE_MEMORY_AVAILABLE_FOR_SMS`: the SMSF says so.
//!
//! The reports are counted by monitoring configuration, against
//! `maxNumOfReports`. The count is kept with the subscription in the UDR, in
//! the `contextInfo` that is there for the UDM's own use.

use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::{DateTime, SecondsFormat, Utc};
use corus_sbi::SbiError;
use serde_json::{Value, json};

use crate::Udm;
use crate::ee::{drop_at_amfs, end, notify, subscriptions_of};

/// How the count of reports starts in `contextInfo.origHeaders`.
const COUNTS: &str = "corus-ee-reported: ";

/// Something that happened to a UE, or its state.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Happened {
    /// It is served by an AMF of `plmn`, or no longer is (`purged`).
    Served { plmn: Value, purged: bool },
    /// It has the PEI of this `PeiUpdateInfo` (with the TS 29.505
    /// attributes). `imei`: more than the software version changed.
    Pei { info: Value, imei: bool },
    /// It is in another core network (`CnType`).
    CoreNetwork {
        old: Option<&'static str>,
        new: &'static str,
    },
    /// It is reachable, at the AMF instance.
    Reachable { amf: String },
    /// It is reachable for SMS over NAS.
    ReachableForSms,
    /// It has memory for short messages again.
    MemoryAvailable,
}

impl Happened {
    /// What a report of it adds for a monitoring configuration, or `None` if
    /// that does not ask for it.
    fn reported(&self, supi: &str, config: &Value) -> Option<Value> {
        let sms_over_ip = config["reachabilityForSmsCfg"] == "REACHABILITY_FOR_SMS_OVER_IP";
        match (config["eventType"].as_str()?, self) {
            ("ROAMING_STATUS", Happened::Served { plmn, purged }) => {
                let mut status = json!({
                    "roaming": !purged && crate::ue_update::roaming(Some(plmn), supi),
                    "newServingPlmn": plmn,
                    "accessType": "3GPP_ACCESS",
                });
                if *purged {
                    status["purged"] = json!(true);
                }
                Some(json!({ "report": status }))
            }
            ("CHANGE_OF_SUPI_PEI_ASSOCIATION", Happened::Pei { info, imei }) => {
                let of_imei = config["associationType"] == "IMEI_CHANGE";
                if of_imei && !imei {
                    return None;
                }
                let mut change = json!({ "newPei": info["pei"] });
                for attribute in ["previousPei", "previousPeiTimestamp"] {
                    if !info[attribute].is_null() {
                        change[attribute] = info[attribute].clone();
                    }
                }
                let changed = if of_imei {
                    "lastImeiChangeTimestamp"
                } else {
                    "lastPeiChangeTimestamp"
                };
                let mut report = json!({ "report": change });
                if !info[changed].is_null() {
                    report["timeStamp"] = info[changed].clone();
                }
                Some(report)
            }
            ("CN_TYPE_CHANGE", Happened::CoreNetwork { old, new }) => {
                let mut change = json!({ "newCnType": new });
                if let Some(old) = old {
                    change["oldCnType"] = json!(old);
                }
                Some(json!({ "report": change }))
            }
            ("UE_REACHABILITY_FOR_DATA", Happened::Reachable { amf }) if through_udm(config) => Some(reachable(amf)),
            ("UE_REACHABILITY_FOR_SMS", Happened::Reachable { amf }) if sms_over_ip => Some(reachable(amf)),
            ("UE_REACHABILITY_FOR_SMS", Happened::ReachableForSms) if !sms_over_ip => {
                Some(json!({ "reachabilityForSmsReport": { "smsfAccessType": "3GPP_ACCESS" } }))
            }
            ("UE_MEMORY_AVAILABLE_FOR_SMS", Happened::MemoryAvailable) => Some(json!({})),
            _ => None,
        }
    }
}

fn reachable(amf: &str) -> Value {
    json!({ "reachabilityReport": {
        "amfInstanceId": amf,
        "accessTypeList": ["3GPP_ACCESS"],
        "reachability": "REACHABLE",
    } })
}

/// Whether reachability for data is to be reported by the UDM, not by the
/// AMF.
pub(crate) fn through_udm(config: &Value) -> bool {
    config["reachabilityForDataCfg"]["reportCfg"] == "INDIRECT_REPORT"
}

pub(crate) fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Whether the subscription is past its `expiry`.
pub(crate) fn expired(ee: &Value) -> bool {
    ee["reportingOptions"]["expiry"]
        .as_str()
        .and_then(|e| DateTime::parse_from_rfc3339(e).ok())
        .is_some_and(|e| e <= Utc::now())
}

/// The most reports of one monitoring configuration, if there is a limit:
/// reachability for SMS is reported once.
pub(crate) fn limit(ee: &Value, config: &Value) -> Option<i64> {
    if config["eventType"] == "UE_REACHABILITY_FOR_SMS" {
        return Some(1);
    }
    ee["reportingOptions"]["maxNumOfReports"].as_i64()
}

/// The reports so far, by the reference of the configuration.
fn counts(ee: &Value) -> BTreeMap<String, i64> {
    ee["contextInfo"]["origHeaders"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|h| h.as_str()?.strip_prefix(COUNTS))
        .flat_map(|list| list.split(','))
        .filter_map(|entry| {
            let (reference, n) = entry.split_once('=')?;
            Some((reference.to_string(), n.parse().ok()?))
        })
        .collect()
}

fn set_counts(ee: &mut Value, counts: &BTreeMap<String, i64>) {
    let list: Vec<String> = counts.iter().map(|(r, n)| format!("{r}={n}")).collect();
    match ee.as_object_mut() {
        Some(ee) if list.is_empty() => drop(ee.remove("contextInfo")),
        Some(ee) => {
            ee.insert(
                "contextInfo".into(),
                json!({ "origHeaders": [format!("{COUNTS}{}", list.join(","))] }),
            );
        }
        None => {}
    }
}

/// Start counting anew for these configurations.
pub(crate) fn forget_counts(ee: &mut Value, references: &[String]) {
    let mut counts = counts(ee);
    counts.retain(|reference, _| !references.contains(reference));
    set_counts(ee, &counts);
}

/// The reports of what happened that the subscription asks for (of one of
/// its configurations only, if `only` names it), counted in it. The
/// configurations that have then had their last report are taken out of the
/// subscription; their references.
pub(crate) fn reports_of(
    ee: &mut Value,
    supi: &str,
    happened: &[Happened],
    only: Option<&str>,
    pei: Option<&str>,
) -> (Vec<Value>, Vec<String>) {
    let mut counts = counts(ee);
    let (mut reports, mut finished) = (Vec::new(), Vec::new());
    let configs = ee["monitoringConfigurations"].as_object().cloned().unwrap_or_default();
    for (reference, config) in &configs {
        if only.is_some_and(|only| only != reference) {
            continue;
        }
        let limit = limit(ee, config);
        for happened in happened {
            let so_far = counts.get(reference).copied().unwrap_or(0);
            if limit.is_some_and(|limit| so_far >= limit) {
                break;
            }
            let (Some(added), Ok(number)) = (happened.reported(supi, config), reference.parse::<u64>()) else {
                continue;
            };
            let mut report = json!({
                "referenceId": number,
                "eventType": config["eventType"],
                "timeStamp": now(),
            });
            if !ee["gpsi"].is_null() {
                report["gpsi"] = ee["gpsi"].clone();
            }
            if config["peiRequested"] == true
                && let Some(pei) = pei
            {
                report["pei"] = json!(pei);
            }
            for (attribute, value) in added.as_object().into_iter().flatten() {
                report[attribute] = value.clone();
            }
            reports.push(report);
            counts.insert(reference.clone(), so_far + 1);
        }
        if limit.is_some_and(|limit| counts.get(reference).copied().unwrap_or(0) >= limit) {
            counts.remove(reference);
            finished.push(reference.clone());
        }
    }
    if let Some(configs) = ee["monitoringConfigurations"].as_object_mut() {
        configs.retain(|reference, _| !finished.contains(reference));
    }
    set_counts(ee, &counts);
    (reports, finished)
}

/// Report what happened to the UE to the subscribers that ask for it: of
/// one configuration of one subscription only, if `only` names them.
pub(crate) async fn happened(udm: Arc<Udm>, supi: String, happened: Vec<Happened>, only: Option<(String, String)>) {
    if let Err(e) = report(&udm, &supi, &happened, only.as_ref()).await {
        tracing::warn!(%supi, error = %e, "reporting events failed");
    }
}

async fn report(udm: &Udm, supi: &str, happened: &[Happened], only: Option<&(String, String)>) -> Result<(), SbiError> {
    let mut to_send = Vec::new();
    {
        let _ue = udm.ue_lock(supi).lock().await;
        let mut pei: Option<Option<String>> = None;
        for mut ee in subscriptions_of(udm, supi).await? {
            let Some(id) = ee["subscriptionId"].as_str().map(str::to_string) else {
                continue;
            };
            if only.is_some_and(|(of, _)| *of != id) {
                continue;
            }
            if expired(&ee) {
                end(udm, supi, &id).await?;
                continue;
            }
            let asks_for_pei = ee["monitoringConfigurations"]
                .as_object()
                .into_iter()
                .flatten()
                .any(|(_, c)| c["peiRequested"] == true);
            if asks_for_pei && pei.is_none() {
                let registration = udm.udr.get(&format!("{supi}/context-data/amf-3gpp-access")).await?;
                pei = Some(registration.and_then(|r| r["pei"].as_str().map(str::to_string)));
            }
            let (reports, finished) = reports_of(
                &mut ee,
                supi,
                happened,
                only.map(|(_, reference)| reference.as_str()),
                pei.as_ref().and_then(Option::as_deref),
            );
            if reports.is_empty() {
                continue;
            }
            let left = ee["monitoringConfigurations"]
                .as_object()
                .is_some_and(|c| !c.is_empty());
            if left {
                if !finished.is_empty() {
                    drop_at_amfs(udm, supi, &id, Some(&finished)).await;
                }
                if let Some(ee) = ee.as_object_mut() {
                    ee.remove("amfSubscriptionInfoList");
                }
                udm.udr
                    .put(&format!("{supi}/context-data/ee-subscriptions/{id}"), &ee)
                    .await?;
            } else {
                end(udm, supi, &id).await?;
                tracing::info!(%supi, subscription = %id, "EE subscription done");
            }
            to_send.push((ee, reports));
        }
    }
    for (ee, reports) in to_send {
        notify(udm, supi, &ee, &reports).await;
    }
    Ok(())
}

/// The UE's state for a configuration that asks for it at once, of what the
/// UDM knows itself.
pub(crate) async fn state(udm: &Udm, supi: &str, config: &Value) -> Result<Option<Happened>, SbiError> {
    let sets = udm
        .udr
        .get(&format!("{supi}/context-data?context-dataset-names=AMF_3GPP,PEI_INFO"))
        .await?
        .unwrap_or_default();
    let amf = &sets["amf3Gpp"];
    let purged = amf["purgeFlag"] == true;
    Ok(match config["eventType"].as_str().unwrap_or_default() {
        "ROAMING_STATUS" if !amf.is_null() => Some(Happened::Served {
            plmn: amf["guami"]["plmnId"].clone(),
            purged,
        }),
        "CHANGE_OF_SUPI_PEI_ASSOCIATION" if !sets["peiInfo"].is_null() => Some(Happened::Pei {
            info: sets["peiInfo"].clone(),
            imei: true,
        }),
        "CN_TYPE_CHANGE" if !amf.is_null() && !purged => Some(Happened::CoreNetwork {
            old: None,
            new: "SINGLE_5G",
        }),
        _ => None,
    })
}

/// What an AMF's registration `new`, in place of `old`, means to have
/// happened, but for the PEI.
pub(crate) fn of_registration(old: Option<&Value>, new: &Value) -> Vec<Happened> {
    let mut happened = Vec::new();
    let plmn = |r: &Value| r["guami"]["plmnId"].clone();
    if old.is_none_or(|old| plmn(old) != plmn(new)) {
        happened.push(Happened::Served {
            plmn: plmn(new),
            purged: false,
        });
    }
    if old.is_none_or(|old| old["purgeFlag"] == true) && new["initialRegistrationInd"] == false {
        happened.push(Happened::CoreNetwork {
            old: Some("SINGLE_4G"),
            new: "SINGLE_5G",
        });
    }
    if new["ueReachableInd"] != "NOT_REACHABLE" {
        happened.push(Happened::Reachable {
            amf: new["amfInstanceId"].as_str().unwrap_or_default().to_string(),
        });
    }
    happened
}

/// The IMEI of a PEI, without the check digit or software version.
fn imei(pei: &str) -> &str {
    let digits = pei
        .strip_prefix("imeisv-")
        .or_else(|| pei.strip_prefix("imei-"))
        .and_then(|digits| digits.get(..14));
    digits.unwrap_or(pei)
}

/// The UE has the PEI `new`, and had `registered` in its AMF registration:
/// keep it if it is another, with the times (`pei-info`). The change, unless
/// there was none before.
pub(crate) async fn pei_is(
    udm: &Udm,
    supi: &str,
    registered: Option<&str>,
    new: Option<&str>,
) -> Result<Option<Happened>, SbiError> {
    let Some(new) = new.filter(|new| registered != Some(*new)) else {
        return Ok(None);
    };
    let sets = udm
        .udr
        .get(&format!("{supi}/context-data?context-dataset-names=AMF_3GPP,PEI_INFO"))
        .await?
        .unwrap_or_default();
    let known = &sets["peiInfo"];
    let Some(info) = pei_info(known, registered, new, &now()) else {
        return Ok(None);
    };
    udm.udr.put(&format!("{supi}/context-data/pei-info"), &info).await?;
    Ok(info["previousPei"].as_str().map(|old| Happened::Pei {
        imei: imei(old) != imei(new),
        info: info.clone(),
    }))
}

/// The `PeiUpdateInfo` after the PEI `new`, from the one before (or null);
/// `None` if it is the same PEI.
fn pei_info(known: &Value, registered: Option<&str>, new: &str, now: &str) -> Option<Value> {
    let old = known["pei"].as_str().or(registered);
    if known["pei"] == new {
        return None;
    }
    let mut info = json!({
        "pei": new,
        "lastPeiChangeTimestamp": now,
        "lastImeiChangeTimestamp": now,
    });
    if let Some(old) = old {
        info["previousPei"] = json!(old);
        if !known["lastPeiChangeTimestamp"].is_null() {
            info["previousPeiTimestamp"] = known["lastPeiChangeTimestamp"].clone();
        }
        if imei(old) == imei(new) && !known["lastImeiChangeTimestamp"].is_null() {
            info["lastImeiChangeTimestamp"] = known["lastImeiChangeTimestamp"].clone();
        }
    }
    Some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUPI: &str = "imsi-001010000000001";

    #[test]
    fn counted_by_configuration() {
        let served = |mnc: &str| Happened::Served {
            plmn: json!({ "mcc": "001", "mnc": mnc }),
            purged: false,
        };
        let mut ee = json!({
            "monitoringConfigurations": {
                "1": { "eventType": "ROAMING_STATUS" },
                "2": { "eventType": "UE_REACHABILITY_FOR_SMS" },
                "3": { "eventType": "UE_MEMORY_AVAILABLE_FOR_SMS" },
            },
            "reportingOptions": { "maxNumOfReports": 2 },
        });
        let (reports, finished) = reports_of(&mut ee, SUPI, &[served("02")], None, None);
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0]["referenceId"], 1);
        assert_eq!(reports[0]["report"]["roaming"], true);
        assert!(finished.is_empty());
        assert_eq!(counts(&ee), BTreeMap::from([("1".to_string(), 1)]));
        // Of another configuration only.
        assert!(reports_of(&mut ee, SUPI, &[served("01")], Some("3"), None).0.is_empty());
        // The second, and last; reachability for SMS once.
        let events = [served("01"), Happened::ReachableForSms, served("02")];
        let (reports, finished) = reports_of(&mut ee, SUPI, &events, None, None);
        assert_eq!(reports.len(), 2);
        assert_eq!(reports[0]["report"]["roaming"], false);
        assert_eq!(finished, ["1", "2"]);
        assert_eq!(
            ee["monitoringConfigurations"],
            json!({ "3": { "eventType": "UE_MEMORY_AVAILABLE_FOR_SMS" } })
        );
        assert!(ee.get("contextInfo").is_none());
    }

    #[test]
    fn pei_changes() {
        let first = pei_info(&Value::Null, None, "imeisv-3550000000000010", "t1").unwrap();
        assert!(first["previousPei"].is_null());
        assert!(pei_info(&first, None, "imeisv-3550000000000010", "t2").is_none());
        // Another software version only.
        let second = pei_info(&first, None, "imeisv-3550000000000011", "t2").unwrap();
        assert_eq!(second["previousPei"], first["pei"]);
        assert_eq!(second["previousPeiTimestamp"], "t1");
        assert_eq!(second["lastPeiChangeTimestamp"], "t2");
        assert_eq!(second["lastImeiChangeTimestamp"], "t1");
        let third = pei_info(&second, None, "imei-355000000000999", "t3").unwrap();
        assert_eq!(third["lastImeiChangeTimestamp"], "t3");

        let change = Happened::Pei {
            info: second,
            imei: false,
        };
        let config = |of: &str| json!({ "eventType": "CHANGE_OF_SUPI_PEI_ASSOCIATION", "associationType": of });
        assert!(change.reported(SUPI, &config("IMEI_CHANGE")).is_none());
        let report = change.reported(SUPI, &config("IMEISV_CHANGE")).unwrap();
        assert_eq!(report["timeStamp"], "t2");
        assert_eq!(report["report"]["newPei"], "imeisv-3550000000000011");
    }

    #[test]
    fn registrations() {
        let registration = |mnc: &str, initial: bool, purged: bool| {
            json!({
                "amfInstanceId": "a", "guami": { "plmnId": { "mcc": "001", "mnc": mnc } },
                "initialRegistrationInd": initial, "purgeFlag": purged,
            })
        };
        let new = registration("01", true, false);
        let reachable = Happened::Reachable { amf: "a".into() };
        assert_eq!(of_registration(Some(&new), &new), vec![reachable.clone()]);
        assert_eq!(of_registration(None, &new).len(), 2);
        // From the EPC, with the AMF's registration purged before.
        let back = registration("01", false, false);
        assert_eq!(
            of_registration(Some(&registration("01", true, true)), &back),
            [
                Happened::CoreNetwork {
                    old: Some("SINGLE_4G"),
                    new: "SINGLE_5G"
                },
                reachable
            ]
        );
    }
}
