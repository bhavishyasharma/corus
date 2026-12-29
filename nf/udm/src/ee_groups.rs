//! Event exposure for a group of UEs (`extgroupid-…`), or for any UE
//! (`anyUE`; TS 29.503 §5.5.2.2.2, TS 23.502 §4.15.3.2.2).
//!
//! Such a subscription is one document in the UDR (`group-data`), under the
//! group's external ID, where that of one UE is under its SUPI. The UDM
//! makes one subscription for it at each AMF, by the internal group ID; an
//! AMF that comes later gets it once a UE of the group registers there.
//! What happens to a UE is reported to its own subscribers, then to those of
//! its groups and of any UE, with the UE's GPSI; `maxNumOfReports` is of
//! each UE. There are no immediate reports, which are for one UE.
//!
//! The UDR tells of changes of the group's members ([`CALLBACK_PATH`]).
//! They are reported as `GROUP_MEMBER_LIST_CHANGE`, and a subscriber that
//! supports `DGEM` hears at its `secondCallbackRef` that the monitoring of
//! those removed is revoked. It can exclude members from its subscription
//! (`excludeGpsiList`) and include them again (`includeGpsiList`).

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::routing::post;
use corus_sbi::features::Features;
use corus_sbi::nrf::percent;
use corus_sbi::{Json, SbiError};
use http::StatusCode;
use serde_json::{Map, Value, json};

use crate::Udm;
use crate::ee::{configurations, live, notify, save};
use crate::ee_events::{Happened, reports_of};
use crate::features::ee as feature;

/// Where the UDR notifies this UDM of a change of a group's members, for an
/// EE subscription.
const CALLBACK_PATH: &str = "/nudm-ee-callback/v1/group-change";

const ANY_UE: &str = "anyUE";
const CHANGES: &str = "GROUP_MEMBER_LIST_CHANGE";
const EXCLUDED: &str = "excludeGpsiList";
const INCLUDED: &str = "includeGpsiList";
/// What a subscriber with `DGEM` can change of who is monitored.
pub(crate) const LISTS: [&str; 2] = [EXCLUDED, INCLUDED];

pub fn router(udm: Arc<Udm>) -> Router {
    Router::new()
        .route(
            &format!("{CALLBACK_PATH}/{{ueIdentity}}/{{subscriptionId}}"),
            post(group_changed),
        )
        .with_state(udm)
}

pub(crate) fn is_group(ue_identity: &str) -> bool {
    ue_identity.starts_with("extgroupid-")
}

/// Whether it names more than one UE: a group, or any UE.
pub(crate) fn is_many(ue_identity: &str) -> bool {
    is_group(ue_identity) || ue_identity == ANY_UE
}

/// The group's `GroupIdentifiers` at the UDR, by its `external` ID or the
/// internal one, with its members if asked for.
pub(crate) async fn identifiers(udm: &Udm, id: &str, external: bool, members: bool) -> Result<Option<Value>, SbiError> {
    let by = if external { "ext-group-id" } else { "int-group-id" };
    let mut path = format!("group-data/group-identifiers?{by}={}", percent(id));
    if members {
        path.push_str("&ue-id-ind=true");
    }
    udm.udr.get(&path).await
}

/// A UE as the subscriptions of groups see it.
#[derive(Debug, Default)]
pub(crate) struct Member {
    pub gpsis: Vec<String>,
    /// Those whose subscriptions it is monitored for: its groups, by
    /// external ID, and any UE.
    pub of: Vec<String>,
}

fn strings(list: &Value) -> Vec<String> {
    let list = list.as_array().into_iter().flatten();
    list.filter_map(|v| v.as_str().map(str::to_string)).collect()
}

pub(crate) async fn member(udm: &Udm, supi: &str) -> Result<Member, SbiError> {
    let plmn = crate::sdm::serving_plmn(None, supi);
    let am = udm.udr.provisioned(supi, &plmn, "am-data").await?.unwrap_or_default();
    let mut of = Vec::new();
    for group in strings(&am["internalGroupIds"]) {
        let ids = identifiers(udm, &group, false, false).await?.unwrap_or_default();
        of.extend(ids["extGroupId"].as_str().map(str::to_string));
    }
    of.push(ANY_UE.into());
    Ok(Member {
        gpsis: strings(&am["gpsis"]),
        of,
    })
}

/// Whether the subscription leaves out the UE with these GPSIs.
pub(crate) fn excluded(ee: &Value, gpsis: &[String]) -> bool {
    strings(&ee[EXCLUDED]).iter().any(|e| gpsis.contains(e))
}

/// The UEs of a subscription, as an `AmfEventSubscription` names them;
/// `None` for a group that is no more.
pub(crate) async fn at_amf(udm: &Udm, of: &str, ee: &Value) -> Result<Option<Value>, SbiError> {
    if of == ANY_UE {
        return Ok(Some(json!({ "anyUE": true })));
    }
    if !is_group(of) {
        return Ok(Some(json!({ "supi": of })));
    }
    let excluded = strings(&ee[EXCLUDED]);
    let Some(group) = identifiers(udm, of, true, !excluded.is_empty()).await? else {
        return Ok(None);
    };
    let mut ues = json!({ "groupId": group["intGroupId"] });
    let supis: Vec<String> = members(&group)
        .into_iter()
        .filter(|(_, gpsis)| gpsis.iter().any(|g| excluded.contains(g)))
        .map(|(supi, _)| supi)
        .collect();
    if !supis.is_empty() {
        ues["excludeSupiList"] = json!(supis);
    }
    Ok(Some(ues))
}

/// The members in `GroupIdentifiers`: the SUPI and the GPSIs of each.
fn members(group: &Value) -> Vec<(String, Vec<String>)> {
    let list = group["ueIdList"].as_array().into_iter().flatten();
    list.filter_map(|ue| Some((ue["supi"].as_str()?.to_string(), strings(&ue["gpsiList"]))))
        .collect()
}

pub(crate) fn count(group: &Value) -> usize {
    group["ueIdList"].as_array().map_or(0, Vec::len)
}

/// Whether the subscriber supports changing whom a group subscription
/// monitors.
pub(crate) fn dynamic(of: &str, ee: &Value) -> bool {
    is_group(of) && Features::of_resource(ee, feature::SUPPORTED).is_some_and(|f| f.has(feature::DGEM))
}

/// Settle whom the subscription `ee` leaves out, given it as it was: who is
/// newly included is no longer excluded, and the other way around. The first
/// newly listed GPSI that no member of the group has, if there is one.
pub(crate) fn settle_lists(ee: &mut Value, before: &Value, group: &Value) -> Option<String> {
    let members = members(group);
    for (list, other) in [(INCLUDED, EXCLUDED), (EXCLUDED, INCLUDED)] {
        let old = strings(&before[list]);
        let new: Vec<String> = strings(&ee[list]).into_iter().filter(|g| !old.contains(g)).collect();
        if let Some(stranger) = new.iter().find(|g| !members.iter().any(|(_, gpsis)| gpsis.contains(g))) {
            return Some(stranger.clone());
        }
        let kept: Vec<String> = strings(&ee[other]).into_iter().filter(|g| !new.contains(g)).collect();
        if let Some(ee) = ee.as_object_mut() {
            match kept.is_empty() {
                true => ee.remove(other),
                false => ee.insert(other.into(), json!(kept)),
            };
        }
    }
    None
}

/// Have the UDR tell of changes of the group's members, if the subscription
/// needs to know. `origin` is this UDM's, as the subscriber reached it.
pub(crate) async fn watch(udm: &Udm, of: &str, id: &str, ee: &Value, origin: &str) -> Result<(), SbiError> {
    if !is_group(of) {
        return Ok(());
    }
    let needed = configurations(ee).any(|(_, c)| c["eventType"] == CHANGES)
        || (dynamic(of, ee) && ee["secondCallbackRef"].is_string());
    let there = watches(udm, of, id).await?;
    if needed && there.is_empty() {
        let group = format!(
            "group-data/group-identifiers?ext-group-id={}&ue-id-ind=true",
            percent(of)
        );
        let subscription = json!({
            "ueId": of,
            "callbackReference": format!("{origin}{CALLBACK_PATH}/{}/{id}", percent(of)),
            "monitoredResourceUris": [udm.udr.uri(&group).await?],
        });
        udm.udr.create("subs-to-notify", &subscription).await?;
    } else if !needed {
        remove(udm, &there).await?;
    }
    Ok(())
}

/// The subscription `id` ended.
pub(crate) async fn unwatch(udm: &Udm, of: &str, id: &str) -> Result<(), SbiError> {
    match is_group(of) {
        true => remove(udm, &watches(udm, of, id).await?).await,
        false => Ok(()),
    }
}

async fn remove(udm: &Udm, watches: &[String]) -> Result<(), SbiError> {
    for id in watches {
        udm.udr.delete(&format!("subs-to-notify/{id}")).await?;
    }
    Ok(())
}

/// The UDR subscriptions to the group for the EE subscription `id`.
async fn watches(udm: &Udm, of: &str, id: &str) -> Result<Vec<String>, SbiError> {
    let all = udm.udr.get(&format!("subs-to-notify?ue-id={}", percent(of))).await?;
    let ours = |s: &&Value| {
        s["callbackReference"]
            .as_str()
            .is_some_and(|c| c.contains(CALLBACK_PATH) && c.ends_with(&format!("/{id}")))
    };
    let all = all.unwrap_or_default();
    let all = all.as_array().into_iter().flatten();
    Ok(all
        .filter(ours)
        .filter_map(|s| s["subscriptionId"].as_str().map(str::to_string))
        .collect())
}

/// The UDR's `DataChangeNotify` for a group's identifiers.
async fn group_changed(
    State(udm): State<Arc<Udm>>,
    Path((of, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> StatusCode {
    let change = &body["notifyItems"][0]["changes"][0];
    let (old, new) = (members(&change["origValue"]), members(&change["newValue"]));
    let without = |list: &[(String, Vec<String>)], other: &[(String, Vec<String>)]| -> Vec<Vec<String>> {
        list.iter()
            .filter(|(supi, gpsis)| !gpsis.is_empty() && !other.iter().any(|(s, _)| s == supi))
            .map(|(_, gpsis)| gpsis.clone())
            .collect()
    };
    let (added, removed) = (without(&new, &old), without(&old, &new));
    if !added.is_empty() || !removed.is_empty() {
        tokio::spawn(async move {
            if let Err(e) = members_changed(&udm, &of, &id, &added, &removed).await {
                tracing::warn!(group = %of, subscription = %id, error = %e, "reporting a group's change failed");
            }
        });
    }
    StatusCode::NO_CONTENT
}

/// Members, each with its GPSIs, joined or left the group: report it, and
/// that those that left are no longer monitored.
async fn members_changed(
    udm: &Udm,
    of: &str,
    id: &str,
    added: &[Vec<String>],
    removed: &[Vec<String>],
) -> Result<(), SbiError> {
    let first = |ues: &[Vec<String>]| -> Vec<String> { ues.iter().map(|gpsis| gpsis[0].clone()).collect() };
    let (ee, reports) = {
        let _lock = udm.ue_lock(of).lock().await;
        let Some(mut ee) = live(udm, of, id).await? else {
            return Ok(());
        };
        let before = ee.clone();
        let change = Happened::Members {
            added: first(added),
            removed: first(removed),
        };
        let (reports, finished) = reports_of(&mut ee, of, &[change], None, None, None);
        save(udm, of, id, &before, &mut ee, &finished).await?;
        (before, reports)
    };
    notify(udm, of, &ee, &reports).await;

    let gone: Vec<Vec<String>> = removed.iter().filter(|g| !excluded(&ee, g)).cloned().collect();
    let revoked: Map<String, Value> = configurations(&ee)
        .filter(|(_, c)| c["eventType"] != CHANGES)
        .map(|(reference, c)| {
            let event = json!({ "eventType": c["eventType"], "revokedCause": "EXCLUDED_FROM_GROUP" });
            (reference.clone(), event)
        })
        .collect();
    if let Some(callback) = ee["secondCallbackRef"].as_str()
        && dynamic(of, &ee)
        && !gone.is_empty()
        && !revoked.is_empty()
    {
        let body = json!({ "revokedMonitoringEventList": revoked, "excludeGpsiList": first(&gone) });
        if let Err(e) = udm.client.post::<_, Value>(callback, &body).await {
            tracing::warn!(group = %of, error = %e, "notifying a monitoring revocation failed");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_is_left_out() {
        let group = json!({ "ueIdList": [
            { "supi": "imsi-1", "gpsiList": ["msisdn-1", "extid-1@a"] },
            { "supi": "imsi-2", "gpsiList": ["msisdn-2"] },
            { "supi": "imsi-3" },
        ] });
        let mut ee = json!({ "excludeGpsiList": ["msisdn-1", "msisdn-2"] });
        assert_eq!(settle_lists(&mut ee, &Value::Null, &group), None);
        assert!(excluded(&ee, &["msisdn-2".into()]));
        let before = ee.clone();
        ee["includeGpsiList"] = json!(["msisdn-1"]);
        assert_eq!(settle_lists(&mut ee, &before, &group), None);
        assert_eq!(
            ee,
            json!({ "excludeGpsiList": ["msisdn-2"], "includeGpsiList": ["msisdn-1"] })
        );
        // Out again: no list is left empty.
        let before = ee.clone();
        ee["excludeGpsiList"] = json!(["msisdn-2", "msisdn-1"]);
        assert_eq!(settle_lists(&mut ee, &before, &group), None);
        assert_eq!(ee, json!({ "excludeGpsiList": ["msisdn-2", "msisdn-1"] }));
        ee["includeGpsiList"] = json!(["msisdn-4"]);
        assert_eq!(settle_lists(&mut ee, &before, &group).as_deref(), Some("msisdn-4"));
    }
}
