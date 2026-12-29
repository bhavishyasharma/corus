//! Shared data (TS 29.503 §5.2.2.2.15, `SharedData`): subscription data that
//! many subscribers have in common, kept once. A subscriber's own data
//! refers to it by shared data ID (`sharedAmDataIds`,
//! `sharedDnnConfigurationsId` and so on).
//!
//! An NF service consumer that supports the `SharedData` feature (§6.1.8)
//! gets a subscriber's data with the IDs, reads the shared data itself
//! (`GET /shared-data`, `/shared-data/{sharedDataId}`) and combines them;
//! it can subscribe to changes of shared data
//! ([`crate::sdm_subscriptions`]). For any other, the UDM combines them
//! ([`resolve`]) and serves the whole as the subscriber's own.
//!
//! What the subscriber has itself takes precedence, unless the shared
//! data's `treatmentInstructions` say otherwise. Of several shared data
//! with the same attribute, the first referred to counts.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::routing::get;
use corus_sbi::features::Features;
use corus_sbi::nrf::percent;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::NudmSdmSharedData;
use http::StatusCode;
use serde_json::{Map, Value, json};

use crate::Udm;
use crate::features::{sdm, withhold_shared};
use crate::sdm::{BASE_PATH, features, typed};

/// Shared data by ID.
type Shared = BTreeMap<String, Value>;

pub fn router(udm: Arc<Udm>) -> Router {
    let max_age = udm.config.sdm.max_age();
    let router = Router::new()
        .route(&format!("{BASE_PATH}/shared-data"), get(shared_data))
        .route(
            &format!("{BASE_PATH}/shared-data/{{sharedDataId}}"),
            get(individual_shared_data),
        )
        .with_state(udm);
    corus_sbi::conditional::cacheable(router, max_age)
}

/// The lists of references beside the first one, which take the
/// `SharedDataExt` feature.
const EXTENDED: [&str; 2] = ["additionalSharedSnssaiInfosIds", "additionalSharedDnnConfigurationsIds"];

/// Whether a consumer with the features `used` gets the UDR's `resource`
/// with its references, whatever they are.
pub(crate) fn always_by_reference(used: Features, resource: &str) -> bool {
    used.has(sdm::SHARED_DATA)
        && (used.has(sdm::SHARED_DATA_EXT) || !["smf-selection-subscription-data", "sm-data"].contains(&resource))
}

/// Whether it gets this `doc` with its references, rather than combined
/// with what they refer to.
pub(crate) fn by_reference(used: Features, resource: &str, doc: &Value) -> bool {
    always_by_reference(used, resource)
        || used.has(sdm::SHARED_DATA) && objects(doc).iter().all(|o| ids_of(o, &EXTENDED).is_empty())
}

/// The IDs of a `shared-data-ids` query parameter.
pub(crate) fn id_list(ids: &str) -> Vec<String> {
    ids.split(',').filter(|id| !id.is_empty()).map(str::to_string).collect()
}

pub(crate) fn not_found(ids: &[String]) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "DATA_NOT_FOUND".into()),
        format!("no shared data {}", ids.join(", ")),
    )
}

/// `GetSharedData`: those of `shared-data-ids` there are; 404
/// `DATA_NOT_FOUND` if there are none.
async fn shared_data(
    State(udm): State<Arc<Udm>>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<Vec<NudmSdmSharedData>>, SbiError> {
    let ids = q.get("shared-data-ids").map(|ids| id_list(ids)).ok_or_else(|| {
        SbiError::new(Cause::MandatoryQueryParamMissing, "shared-data-ids is missing")
            .with_invalid_param("shared-data-ids", "missing")
    })?;
    let found = read_for(&udm, &ids, features(&q).unwrap_or_default()).await?;
    if found.is_empty() {
        return Err(not_found(&ids));
    }
    typed(Value::Array(found)).map(Json)
}

/// `GetIndividualSharedData`.
async fn individual_shared_data(
    State(udm): State<Arc<Udm>>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<NudmSdmSharedData>, SbiError> {
    let Some(mut doc) = udm.udr.get(&resource(&id)).await? else {
        return Err(not_found(&[id]));
    };
    withhold_shared(&mut doc, features(&q).unwrap_or_default());
    typed(doc).map(Json)
}

/// The UDR resource of shared data.
pub(crate) fn resource(id: &str) -> String {
    format!("shared-data/{}", percent(id))
}

/// The shared data ID in the URI of shared data, `…/shared-data/{id}`.
pub(crate) fn id_in(uri: &str) -> Option<String> {
    let (_, id) = uri.trim_end_matches('/').rsplit_once("/shared-data/")?;
    (!id.is_empty() && !id.contains('/')).then(|| percent_decoded(id))?
}

/// `None` if it is not percent-encoded UTF-8.
pub(crate) fn percent_decoded(s: &str) -> Option<String> {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let digit = |b: Option<u8>| char::from(b?).to_digit(16);
            let (high, low) = (digit(bytes.next())?, digit(bytes.next())?);
            out.push((high * 16 + low) as u8);
        } else {
            out.push(b);
        }
    }
    String::from_utf8(out).ok()
}

/// Those of the shared data `ids` that the UDR has.
pub(crate) async fn read(udm: &Udm, ids: &[String]) -> Result<Shared, SbiError> {
    if ids.is_empty() {
        return Ok(Shared::new());
    }
    let list: Vec<String> = ids.iter().map(|id| percent(id)).collect();
    let found = udm
        .udr
        .get(&format!("shared-data?shared-data-ids={}", list.join(",")))
        .await?;
    let Some(Value::Array(found)) = found else {
        return Ok(Shared::new());
    };
    Ok(found
        .into_iter()
        .filter_map(|doc| Some((doc["sharedDataId"].as_str()?.to_string(), doc)))
        .collect())
}

/// The same for a consumer with the features `used`.
pub(crate) async fn read_for(udm: &Udm, ids: &[String], used: Features) -> Result<Vec<Value>, SbiError> {
    let mut found: Vec<Value> = read(udm, ids).await?.into_values().collect();
    for doc in &mut found {
        withhold_shared(doc, used);
    }
    Ok(found)
}

/// A subscriber's data with the shared data it refers to.
#[derive(Debug)]
pub(crate) struct Resolved {
    /// Without references: as if it were all the subscriber's own.
    pub doc: Value,
    /// The shared data referred to, whether or not there is any.
    pub ids: Vec<String>,
}

/// The provisioned data `doc` of the UDR's `resource` (such as `am-data`),
/// combined with the shared data it refers to. Shared data there is none of
/// is left out. References to shared VN group data are dropped: no
/// attribute of a subscriber's own data has what they stand for.
pub(crate) async fn resolve(udm: &Udm, resource: &str, mut doc: Value) -> Result<Resolved, SbiError> {
    let mut ids = references(resource, &doc);
    if !ids.is_empty() {
        let shared = read_referenced(udm, &ids).await?;
        combine(resource, &mut doc, &shared);
    }
    if resource == "sm-data" {
        // Of the DNN configurations, which may be shared themselves.
        let of_configurations = ecs_references(&doc);
        if !of_configurations.is_empty() {
            let shared = read_referenced(udm, &of_configurations).await?;
            combine_ecs(&mut doc, &shared);
            for id in of_configurations {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
        }
    }
    Ok(Resolved { doc, ids })
}

async fn read_referenced(udm: &Udm, ids: &[String]) -> Result<Shared, SbiError> {
    let shared = read(udm, ids).await?;
    for id in ids.iter().filter(|id| !shared.contains_key(*id)) {
        tracing::warn!(%id, "subscription data refers to shared data there is none of");
    }
    Ok(shared)
}

/// A kind of reference to shared data: an ID, or a list of IDs.
const TRACE: &str = "sharedTraceDataId";
const VN_GROUPS: &str = "sharedVnGroupDataIds";
const ECS: [&str; 2] = ["sharedEcsAddrConfigInfo", "additionalSharedEcsAddrConfigInfoIds"];

/// The attributes of a data set that refer to shared data of its own kind.
fn reference_attributes(resource: &str) -> &'static [&'static str] {
    match resource {
        "am-data" => &["sharedAmDataIds"],
        "smf-selection-subscription-data" => &["sharedSnssaiInfosId", "additionalSharedSnssaiInfosIds"],
        "sm-data" => &["sharedDnnConfigurationsId", "additionalSharedDnnConfigurationsIds"],
        "sms-data" => &["sharedSmsSubsDataId"],
        "sms-mng-data" => &["sharedSmsMngDataIds"],
        _ => &[],
    }
}

/// The IDs of `attributes`, each an ID or a list of them, in order.
fn ids_of(object: &Value, attributes: &[&str]) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for value in attributes.iter().map(|a| &object[*a]) {
        let listed = value.as_array().map_or(std::slice::from_ref(value), Vec::as_slice);
        for id in listed.iter().filter_map(Value::as_str) {
            if !ids.iter().any(|i| i == id) {
                ids.push(id.to_string());
            }
        }
    }
    ids
}

/// The objects of a data set that have references: one for each slice of
/// session management data, else the data set itself.
fn objects(doc: &Value) -> &[Value] {
    doc.as_array().map_or(std::slice::from_ref(doc), Vec::as_slice)
}

pub(crate) fn objects_mut(doc: &mut Value) -> Vec<&mut Value> {
    match doc {
        Value::Array(list) => list.iter_mut().collect(),
        _ => vec![doc],
    }
}

/// The shared data that a data set refers to; not VN group data, nor that
/// of DNN configurations ([`ecs_references`]).
fn references(resource: &str, doc: &Value) -> Vec<String> {
    // Trace data as a whole is a reference, or is not.
    if resource == "trace-data" {
        return doc.as_str().map(str::to_string).into_iter().collect();
    }
    let mut ids = Vec::new();
    for object in objects(doc) {
        let mut attributes = reference_attributes(resource).to_vec();
        attributes.push(TRACE);
        for id in ids_of(object, &attributes) {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
    }
    ids
}

/// The shared edge configuration server addresses that DNN configurations
/// refer to.
fn ecs_references(doc: &Value) -> Vec<String> {
    let mut ids = Vec::new();
    for object in objects(doc) {
        for configuration in object["dnnConfigurations"]
            .as_object()
            .into_iter()
            .flat_map(Map::values)
        {
            for id in ids_of(configuration, &ECS) {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
        }
    }
    ids
}

/// Take the shared data into the data set, in place of the references.
fn combine(resource: &str, doc: &mut Value, shared: &Shared) {
    if resource == "trace-data" {
        let data = doc.as_str().and_then(|id| shared.get(id)?.get("sharedTraceData"));
        *doc = data.cloned().unwrap_or_default();
        return;
    }
    for object in objects_mut(doc) {
        if !object.is_object() {
            continue;
        }
        let ids = ids_of(object, reference_attributes(resource));
        let trace = ids_of(object, &[TRACE]);
        if let Some(object) = object.as_object_mut() {
            object.retain(|attribute, _| {
                !reference_attributes(resource).contains(&attribute.as_str())
                    && ![TRACE, VN_GROUPS].contains(&attribute.as_str())
            });
        }
        for shared in ids.iter().filter_map(|id| shared.get(id)) {
            match resource {
                "am-data" => lay(object, shared, "sharedAmData"),
                "sms-data" => lay(object, shared, "sharedSmsSubsData"),
                "sms-mng-data" => lay(object, shared, "sharedSmsMngSubsData"),
                "sm-data" => lay(member(object, "dnnConfigurations"), shared, "sharedDnnConfigurations"),
                _ => lay(member(object, "subscribedSnssaiInfos"), shared, "sharedSnssaiInfos"),
            }
        }
        if object["traceData"].is_null()
            && let Some(data) = trace.iter().find_map(|id| shared.get(id)?.get("sharedTraceData"))
        {
            object["traceData"] = data.clone();
        }
    }
}

/// Edge configuration server addresses: the first is `ecsAddrConfigInfo`,
/// the others `additionalEcsAddrConfigInfos`.
fn combine_ecs(doc: &mut Value, shared: &Shared) {
    for object in objects_mut(doc) {
        for configuration in object
            .get_mut("dnnConfigurations")
            .and_then(Value::as_object_mut)
            .into_iter()
            .flat_map(|c| c.values_mut())
        {
            let ids = ids_of(configuration, &ECS);
            let Some(configuration) = configuration.as_object_mut() else {
                continue;
            };
            configuration.retain(|attribute, _| !ECS.contains(&attribute.as_str()));
            for info in ids
                .iter()
                .filter_map(|id| shared.get(id)?.get("sharedEcsAddrConfigInfo"))
            {
                if !configuration.contains_key("ecsAddrConfigInfo") {
                    configuration.insert("ecsAddrConfigInfo".into(), info.clone());
                } else if let Some(more) = configuration
                    .entry("additionalEcsAddrConfigInfos")
                    .or_insert_with(|| json!([]))
                    .as_array_mut()
                {
                    more.push(info.clone());
                }
            }
        }
    }
}

/// The object `name` of `object`, made if there is none.
fn member<'a>(object: &'a mut Value, name: &str) -> &'a mut Value {
    if !object[name].is_object() {
        object[name] = json!({});
    }
    &mut object[name]
}

/// Take what the shared data has as `clause` into `own`: the attributes
/// (or for a map, the entries) it does not have, and those of
/// `treatmentInstructions` as they say.
fn lay(own: &mut Value, shared: &Value, clause: &str) {
    let (Some(from), Some(into)) = (shared[clause].as_object(), own.as_object_mut()) else {
        return;
    };
    for (attribute, value) in from {
        // References to yet other shared data are not followed. (The names
        // in a map are DNNs or slices.)
        let map = ["sharedDnnConfigurations", "sharedSnssaiInfos"].contains(&clause);
        let apart = !map && (attribute == "supportedFeatures" || attribute.to_ascii_lowercase().contains("shared"));
        if !apart && into.get(attribute).is_none_or(Value::is_null) {
            into.insert(attribute.clone(), value.clone());
        }
    }
    let instructions = shared["treatmentInstructions"].as_object();
    for (pointer, treatment) in instructions.into_iter().flatten() {
        let Some(at) = pointer
            .strip_prefix(&format!("/{clause}"))
            .filter(|at| at.starts_with('/'))
        else {
            continue;
        };
        let (Some(theirs), Some(own)) = (shared.pointer(pointer), own.pointer_mut(at)) else {
            continue;
        };
        let take = match treatment.as_str() {
            Some("OVERWRITE") => true,
            Some("MAX") => quantity(theirs).zip(quantity(own)).is_some_and(|(t, o)| t > o),
            Some("MIN") => quantity(theirs).zip(quantity(own)).is_some_and(|(t, o)| t < o),
            _ => false,
        };
        if take {
            *own = theirs.clone();
        }
    }
}

/// A number, or a TS 29.571 `BitRate` such as `1.5 Gbps` in bit/s.
fn quantity(value: &Value) -> Option<f64> {
    if let Some(number) = value.as_f64() {
        return Some(number);
    }
    let (number, unit) = value.as_str()?.split_once(' ')?;
    let factor = match unit {
        "bps" => 1.0,
        "Kbps" => 1e3,
        "Mbps" => 1e6,
        "Gbps" => 1e9,
        "Tbps" => 1e12,
        _ => return None,
    };
    Some(number.parse::<f64>().ok()? * factor)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shared(docs: &[Value]) -> Shared {
        docs.iter()
            .map(|d| (d["sharedDataId"].as_str().unwrap().to_string(), d.clone()))
            .collect()
    }

    #[test]
    fn additional_references_take_a_feature_of_their_own() {
        let one = json!([{ "sharedDnnConfigurationsId": "00101-d" }]);
        let more = json!([one[0], { "additionalSharedDnnConfigurationsIds": ["00101-e"] }]);
        let (shared, both) = (Features::of(&[1]), Features::of(&[1, 18]));
        for (used, doc, expected) in [
            (shared, &one, true),
            (shared, &more, false),
            (both, &more, true),
            (Features::of(&[18]), &one, false),
        ] {
            assert_eq!(by_reference(used, "sm-data", doc), expected, "{used} {doc}");
        }
        assert!(always_by_reference(shared, "am-data") && !always_by_reference(shared, "sm-data"));
    }

    #[test]
    fn trace_data_is_a_reference_or_is_not() {
        let shared = shared(&[json!({ "sharedDataId": "00101-t", "sharedTraceData": { "traceRef": "00101-1" } })]);
        for (doc, combined) in [
            (json!("00101-t"), json!({ "traceRef": "00101-1" })),
            (json!("00101-none"), Value::Null),
        ] {
            let mut doc = doc;
            assert_eq!(references("trace-data", &doc), [doc.as_str().unwrap()]);
            combine("trace-data", &mut doc, &shared);
            assert_eq!(doc, combined);
        }
        assert!(references("trace-data", &json!({ "traceRef": "00101-1" })).is_empty());
    }

    #[test]
    fn ids_in_uris() {
        let id = |u: &str| id_in(u);
        assert_eq!(
            id("http://udm/nudm-sdm/v2/shared-data/00101-gold").as_deref(),
            Some("00101-gold")
        );
        assert_eq!(id("/shared-data/00101-a%20%c3%a9/").as_deref(), Some("00101-a é"));
        for none in [
            "/shared-data/",
            "/shared-data/a/b",
            "/shared-data/%zz",
            "/imsi-1/am-data",
        ] {
            assert_eq!(id(none), None, "{none}");
        }
    }

    #[test]
    fn own_data_takes_precedence_unless_told_otherwise() {
        let shared = shared(&[
            json!({
                "sharedDataId": "00101-a",
                "sharedAmData": {
                    "supportedFeatures": "1", "rfspIndex": 3, "subsRegTimer": 100, "activeTime": 7, "ueUsageType": 1,
                    "subscribedUeAmbr": { "uplink": "900 Mbps", "downlink": "2 Gbps" },
                },
                "treatmentInstructions": {
                    "/sharedAmData/subsRegTimer": "OVERWRITE",
                    "/sharedAmData/activeTime": "USE_IF_NO_CLASH",
                    "/sharedAmData/subscribedUeAmbr/uplink": "MAX",
                    "/sharedAmData/subscribedUeAmbr/downlink": "MAX",
                    "/sharedAmData/ueUsageType": "MIN",
                },
            }),
            json!({ "sharedDataId": "00101-b", "sharedAmData": { "rfspIndex": 4, "micoAllowed": true } }),
            json!({ "sharedDataId": "00101-t", "sharedTraceData": { "traceRef": "00101-1" } }),
        ]);
        let mut doc = json!({
            "sharedAmDataIds": ["00101-a", "00101-none", "00101-b"],
            "sharedTraceDataId": "00101-t",
            "sharedVnGroupDataIds": { "g": "00101-g" },
            "subsRegTimer": 5, "activeTime": 5, "ueUsageType": 5,
            "subscribedUeAmbr": { "uplink": "1 Gbps", "downlink": "1 Gbps" },
        });
        assert_eq!(
            references("am-data", &doc),
            ["00101-a", "00101-none", "00101-b", "00101-t"]
        );
        combine("am-data", &mut doc, &shared);
        assert_eq!(
            doc,
            json!({
                "rfspIndex": 3, "micoAllowed": true, "traceData": { "traceRef": "00101-1" },
                "subsRegTimer": 100, "activeTime": 5, "ueUsageType": 1,
                "subscribedUeAmbr": { "uplink": "1 Gbps", "downlink": "2 Gbps" },
            })
        );
    }

    #[test]
    fn maps_are_combined_by_entry() {
        let shared = shared(&[
            json!({ "sharedDataId": "00101-d", "sharedDnnConfigurations": {
                "internet": { "from": "shared" },
                "shared.example": {},
                "ims": { "from": "shared", "sharedEcsAddrConfigInfo": "00101-e",
                         "additionalSharedEcsAddrConfigInfoIds": ["00101-f"] },
            } }),
            json!({ "sharedDataId": "00101-s", "sharedSnssaiInfos": { "01": { "dnnInfos": [] } } }),
            json!({ "sharedDataId": "00101-e", "sharedEcsAddrConfigInfo": { "n": 1 } }),
            json!({ "sharedDataId": "00101-f", "sharedEcsAddrConfigInfo": { "n": 2 } }),
        ]);
        let mut doc = json!([
            { "singleNssai": { "sst": 1 }, "sharedDnnConfigurationsId": "00101-d",
              "dnnConfigurations": { "internet": { "from": "own" } } },
            { "singleNssai": { "sst": 2 }, "additionalSharedDnnConfigurationsIds": ["00101-d"] },
            { "singleNssai": { "sst": 3 } },
        ]);
        assert_eq!(references("sm-data", &doc), ["00101-d"]);
        combine("sm-data", &mut doc, &shared);
        assert_eq!(ecs_references(&doc), ["00101-e", "00101-f"]);
        combine_ecs(&mut doc, &shared);
        let ims =
            json!({ "from": "shared", "ecsAddrConfigInfo": { "n": 1 }, "additionalEcsAddrConfigInfos": [{ "n": 2 }] });
        assert_eq!(
            doc,
            json!([
                { "singleNssai": { "sst": 1 }, "dnnConfigurations": { "internet": { "from": "own" }, "ims": ims, "shared.example": {} } },
                { "singleNssai": { "sst": 2 }, "dnnConfigurations": { "internet": { "from": "shared" }, "ims": ims, "shared.example": {} } },
                { "singleNssai": { "sst": 3 } },
            ])
        );
        let mut doc = json!({ "sharedSnssaiInfosId": "00101-s" });
        combine("smf-selection-subscription-data", &mut doc, &shared);
        assert_eq!(doc, json!({ "subscribedSnssaiInfos": { "01": { "dnnInfos": [] } } }));
    }
}
