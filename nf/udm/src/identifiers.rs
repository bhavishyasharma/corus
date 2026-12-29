//! Identifier translation (TS 29.503 §5.2.2.2.10, §5.2.2.2.14, §5.2.2.2.25), for the NEF
//! and others that serve AFs: the SUPI of a GPSI and the GPSI of a SUPI,
//! for one UE (`/{ueId}/id-translation-result`) or several
//! (`/multiple-identifiers`), from the UDR's identity data; and the internal
//! ID of an external group ID, or the other way around, with the group's
//! members if asked for (`/group-data/group-identifiers`).
//!
//! A translation for an AF (`af-id`) is refused if the UE's identity data
//! lists the AFs allowed and not this one. Of the UE's GPSIs, an AF gets
//! the one provisioned for it, its application port or its MTC provider;
//! without one, the UE's first (§6.1.6.2.18). That one is an MSISDN only
//! for an AF that is listed: the list is where the operator has the user's
//! consent to give the number away. An AF does not get the other GPSIs.
//! The same goes for the members of a group, and a group can have a list of
//! AFs of its own.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::routing::get;
use corus_sbi::nrf::percent;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{AppPortId, IdTranslationResult, NudmSdmGroupIdentifiers, UeIdentifiers};
use http::StatusCode;
use serde_json::{Map, Value, json};

use crate::Udm;
use crate::sdm::{BASE_PATH, Params, features, not_found, typed};
use crate::uecm::user_not_found;

pub fn router(udm: Arc<Udm>) -> Router {
    let max_age = udm.config.sdm.max_age();
    let router = Router::new()
        .route(
            &format!("{BASE_PATH}/{{ueId}}/id-translation-result"),
            get(id_translation_result),
        )
        .route(&format!("{BASE_PATH}/multiple-identifiers"), get(multiple_identifiers))
        .route(
            &format!("{BASE_PATH}/group-data/group-identifiers"),
            get(group_identifiers),
        )
        .with_state(udm);
    corus_sbi::conditional::cacheable(router, max_age)
}

fn is_gpsi(ue_id: &str) -> bool {
    ue_id.starts_with("msisdn-") || ue_id.starts_with("extid-")
}

/// A `GpsiType`; `None` for a kind of GPSI there is not of a single UE.
fn gpsi_type(gpsi: &str) -> Option<&'static str> {
    match gpsi.split_once('-')?.0 {
        "msisdn" => Some("MSISDN"),
        "extid" => Some("EXT_ID"),
        _ => None,
    }
}

/// Whom a translation is for, and what is asked for.
#[derive(Default)]
struct Asked {
    af_id: Option<String>,
    /// As a key of identity data's `applicationPortIds`.
    app_port: Option<String>,
    mtc_provider: Option<String>,
    gpsi_type: Option<String>,
}

impl Asked {
    fn of_query(q: &HashMap<String, String>) -> Result<Asked, SbiError> {
        let app_port = match q.get("app-port-id") {
            Some(raw) => Some(app_port_key(&serde_json::from_str(raw).map_err(|e| {
                SbiError::new(Cause::InvalidQueryParam, format!("app-port-id: {e}"))
                    .with_invalid_param("app-port-id", "not a JSON AppPortId")
            })?)),
            None => None,
        };
        Ok(Asked {
            af_id: q.get("af-id").cloned(),
            app_port,
            mtc_provider: q.get("mtc-provider-info").cloned(),
            gpsi_type: q.get("requested-gpsi-type").cloned(),
        })
    }

    fn for_af(&self) -> bool {
        self.af_id.is_some() || self.app_port.is_some() || self.mtc_provider.is_some()
    }

    /// 403 `AF_NOT_ALLOWED` if the AF is not among those the UE's identity
    /// data allows, if it says.
    fn authorize(&self, identity: &Value) -> Result<(), SbiError> {
        if let Some(af) = &self.af_id
            && !identity["allowedAfIds"].is_null()
            && !self.listed(identity)
        {
            return Err(SbiError::new(
                Cause::Other(StatusCode::FORBIDDEN, "AF_NOT_ALLOWED".into()),
                format!("the AF {af} may not have the UE's identity translated"),
            ));
        }
        Ok(())
    }

    fn listed(&self, identity: &Value) -> bool {
        let allowed = identity["allowedAfIds"].as_array().into_iter().flatten();
        self.af_id.is_some() && allowed.into_iter().any(|a| a.as_str() == self.af_id.as_deref())
    }

    /// The UE's GPSIs to answer with, the one that counts first: for an AF
    /// at most that one.
    fn gpsis(&self, identity: &Value) -> Vec<String> {
        let of_type = |g: &&str| self.gpsi_type.is_none() || self.gpsi_type.as_deref() == gpsi_type(g);
        let of_af = [
            ("afIdGpsis", &self.af_id),
            ("applicationPortIds", &self.app_port),
            ("mtcProviderGpsis", &self.mtc_provider),
        ]
        .into_iter()
        .filter_map(|(map, key)| identity[map][key.as_deref()?].as_str())
        .find(of_type);
        if let Some(gpsi) = of_af {
            return vec![gpsi.into()];
        }
        let consent = self.af_id.is_none() || self.listed(identity);
        let all = identity["gpsiList"].as_array().into_iter().flatten();
        all.filter_map(Value::as_str)
            .filter(of_type)
            .filter(|g| consent || !g.starts_with("msisdn-"))
            .take(if self.for_af() { 1 } else { usize::MAX })
            .map(str::to_string)
            .collect()
    }
}

/// An `AppPortId` as the key of a map (§6.1.6.2.41).
fn app_port_key(id: &AppPortId) -> String {
    let port = |p: Option<String>| p.unwrap_or_else(|| "-".into());
    format!(
        "{}:{}",
        port(id.destination_port.as_ref().map(|p| p.to_string())),
        port(id.originator_port.as_ref().map(|p| p.to_string()))
    )
}

/// The UDR's identity data of a UE; 404 `USER_NOT_FOUND` if it has none.
async fn identity_data(udm: &Udm, ue_id: &str) -> Result<Value, SbiError> {
    udm.udr
        .get(&format!("{}/identity-data", percent(ue_id)))
        .await?
        .ok_or_else(|| user_not_found(ue_id))
}

/// The SUPIs of a GPSI that `asked` may have, each with its identity data.
/// There is at least one: 403 if there are only others.
async fn supis_of(udm: &Udm, gpsi: &str, asked: &Asked) -> Result<Vec<(String, Value)>, SbiError> {
    let found = identity_data(udm, gpsi).await?;
    let mut supis = Vec::new();
    let mut refused = None;
    for supi in found["supiList"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        let identity = identity_data(udm, supi).await?;
        match asked.authorize(&identity) {
            Ok(()) => supis.push((supi.to_string(), identity)),
            Err(e) => refused = Some(e),
        }
    }
    if supis.is_empty() {
        return Err(refused.unwrap_or_else(|| user_not_found(gpsi)));
    }
    Ok(supis)
}

/// `GetSupiOrGpsi` (`GET /{ueId}/id-translation-result`). Of a GPSI, the
/// answer also has the UE's GPSI of the other type, if it has one.
async fn id_translation_result(
    State(udm): State<Arc<Udm>>,
    Path(ue_id): Path<String>,
    Query(q): Params,
) -> Result<Json<IdTranslationResult>, SbiError> {
    let mut asked = Asked::of_query(&q)?;
    let (supis, gpsis) = if is_gpsi(&ue_id) {
        let supis = supis_of(&udm, &ue_id, &asked).await?;
        let other = match gpsi_type(&ue_id) {
            Some("MSISDN") => "EXT_ID",
            _ => "MSISDN",
        };
        asked.gpsi_type = Some(other.into());
        let mut gpsis = asked.gpsis(&supis[0].1);
        gpsis.truncate(1);
        (supis.into_iter().map(|(supi, _)| supi).collect(), gpsis)
    } else {
        let identity = identity_data(&udm, &ue_id).await?;
        asked.authorize(&identity)?;
        (vec![ue_id], asked.gpsis(&identity))
    };
    let mut result = json!({ "supi": supis[0] });
    if let Some(gpsi) = gpsis.first() {
        result["gpsi"] = json!(gpsi);
    }
    for (attribute, others) in [
        ("additionalSupis", &supis[1..]),
        ("additionalGpsis", gpsis.get(1..).unwrap_or_default()),
    ] {
        if !others.is_empty() {
            result[attribute] = json!(others);
        }
    }
    if let Some(used) = features(&q) {
        result["supportedFeatures"] = json!(used);
    }
    typed(result).map(Json)
}

/// `GetMultipleIdentifiers` (`GET /multiple-identifiers`): the SUPIs of
/// each GPSI in `gpsi-list`, or the GPSIs of each SUPI in `supi-list`. Those
/// that cannot be translated are left out, unless that is all of them.
async fn multiple_identifiers(State(udm): State<Arc<Udm>>, Query(q): Params) -> Result<Json<UeIdentifiers>, SbiError> {
    let (list, of_gpsis) = match (q.get("gpsi-list"), q.get("supi-list")) {
        (Some(gpsis), None) => (gpsis, true),
        (None, Some(supis)) => (supis, false),
        (None, None) => {
            return Err(
                SbiError::new(Cause::MandatoryQueryParamMissing, "gpsi-list or supi-list is needed")
                    .with_invalid_param("gpsi-list", "missing, as is supi-list"),
            );
        }
        (Some(_), Some(_)) => {
            return Err(
                SbiError::new(Cause::InvalidQueryParam, "gpsi-list and supi-list exclude each other")
                    .with_invalid_param("supi-list", "with gpsi-list"),
            );
        }
    };
    let asked = Asked::of_query(&q)?;
    let mut found = Map::new();
    let mut refused: Option<SbiError> = None;
    for ue_id in list.split(',').filter(|id| !id.is_empty()) {
        match translated(&udm, ue_id, of_gpsis, &asked).await {
            Ok(ids) => {
                found.insert(ue_id.into(), ids);
            }
            // The AF not being allowed says more than a UE not being found.
            Err(e) if e.status == StatusCode::NOT_FOUND => {
                refused.get_or_insert(e);
            }
            Err(e) if e.status == StatusCode::FORBIDDEN => refused = Some(e),
            Err(e) => return Err(e),
        }
    }
    if found.is_empty() {
        return Err(
            refused.unwrap_or_else(|| SbiError::new(Cause::InvalidQueryParam, "the list of identifiers is empty"))
        );
    }
    let attribute = if of_gpsis { "ueIdList" } else { "ueIdGpsiList" };
    typed(json!({ attribute: found })).map(Json)
}

/// `GetGroupIdentifiers` (`GET /group-data/group-identifiers`): of the group
/// with the `ext-group-id` or the `int-group-id`. For an AF, those members
/// are left out that do not let it have their identity.
async fn group_identifiers(
    State(udm): State<Arc<Udm>>,
    Query(q): Params,
) -> Result<Json<NudmSdmGroupIdentifiers>, SbiError> {
    let (id, external) = match (q.get("ext-group-id"), q.get("int-group-id")) {
        (Some(ext), None) => (ext, true),
        (None, Some(int)) => (int, false),
        (None, None) => {
            return Err(SbiError::new(
                Cause::MandatoryQueryParamMissing,
                "ext-group-id or int-group-id is needed",
            )
            .with_invalid_param("ext-group-id", "missing, as is int-group-id"));
        }
        (Some(_), Some(_)) => {
            return Err(SbiError::new(
                Cause::InvalidQueryParam,
                "ext-group-id and int-group-id exclude each other",
            )
            .with_invalid_param("int-group-id", "with ext-group-id"));
        }
    };
    let members = q.get("ue-id-ind").is_some_and(|v| v == "true");
    let mut group = crate::ee_groups::identifiers(&udm, id, external, members)
        .await?
        .ok_or_else(|| {
            SbiError::new(
                Cause::Other(StatusCode::NOT_FOUND, "GROUP_IDENTIFIER_NOT_FOUND".into()),
                format!("no group {id}"),
            )
        })?;
    let asked = Asked {
        af_id: q.get("af-id").cloned(),
        ..Default::default()
    };
    asked.authorize(&group)?;
    if asked.for_af() && !group["ueIdList"].is_null() {
        let mut allowed = Vec::new();
        for ue in group["ueIdList"].as_array().into_iter().flatten() {
            let Some(supi) = ue["supi"].as_str() else { continue };
            let identity = identity_data(&udm, supi).await?;
            if asked.authorize(&identity).is_ok() {
                let gpsis = asked.gpsis(&identity);
                allowed.push(match gpsis.is_empty() {
                    true => json!({ "supi": supi }),
                    false => json!({ "supi": supi, "gpsiList": gpsis }),
                });
            }
        }
        group["ueIdList"] = allowed.into();
    }
    if let Some(group) = group.as_object_mut() {
        group.remove("allowedAfIds");
    }
    typed(group).map(Json)
}

/// The `SupiInfo` of a GPSI, or the `GpsiInformation` of a SUPI.
async fn translated(udm: &Udm, ue_id: &str, of_gpsi: bool, asked: &Asked) -> Result<Value, SbiError> {
    if of_gpsi != is_gpsi(ue_id) {
        return Err(user_not_found(ue_id));
    }
    if of_gpsi {
        let supis = supis_of(udm, ue_id, asked).await?;
        let supis: Vec<String> = supis.into_iter().map(|(supi, _)| supi).collect();
        return Ok(json!({ "supiList": supis }));
    }
    let identity = identity_data(udm, ue_id).await?;
    asked.authorize(&identity)?;
    let gpsis = asked.gpsis(&identity);
    if gpsis.is_empty() {
        return Err(not_found(ue_id, "GPSI"));
    }
    Ok(json!({ "gpsiList": gpsis }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn application_ports_as_keys() {
        for (id, key) in [
            (json!({ "destinationPort": 80, "originatorPort": 65535 }), "80:65535"),
            (json!({ "destinationPort": 80 }), "80:-"),
            (json!({ "originatorPort": 0 }), "-:0"),
            (json!({}), "-:-"),
        ] {
            assert_eq!(app_port_key(&serde_json::from_value(id).unwrap()), key);
        }
    }
}
