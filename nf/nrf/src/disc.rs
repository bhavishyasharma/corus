//! The `Nnrf_NFDiscovery` service (TS 29.510 §5.3, §6.2): NF discover.
//!
//! Profiles are matched on their JSON form: most filters reach into nested,
//! NF-specific information (such as `smfInfo.sNssaiSmfInfoList[].dnnSmfInfoList[].dnn`),
//! and the JSON form covers both the single (`smfInfo`) and map
//! (`smfInfoList`) variants alike.
//!
//! Query parameters that are not evaluated are listed in the result's
//! `ignoredQueryParams`, so consumers can tell a filter was not applied.
//!
//! The profiles found carry no authorization attributes (the `allowedXXX`
//! of the profile and its services, TS 29.510 §6.2.6.2.2). An SCP that asks
//! for them (`complete-profile`, the `Complete-Profile-Discovery` feature)
//! gets them as well, as `completeNfInstances`, if it may: by its access
//! token's `nnrf-disc:nf-instances:read-complete-profile` scope, or else by
//! local policy, its certificate being an SCP's. Those are the profiles
//! that match the query but for the requester's authorization, which the
//! SCP checks itself when it serves requests from them (§5.3.2.1).

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Query, State};
use axum::routing::get;
use corus_sbi::interconnect::PlmnDomain;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{Guami, PlmnId, PlmnIdNid, SearchResult, Snssai, Tai};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::Nrf;
use crate::interplmn::{named, view};

/// API name and version in request paths.
pub const BASE_PATH: &str = "/nnrf-disc/v1";

/// Query parameters that describe the requester and need no evaluation.
const INFORMATIONAL: &[&str] = &["requester-nf-instance-id", "requester-nf-instance-fqdn"];

/// Query parameters this NRF evaluates.
const EVALUATED: &[&str] = &[
    "target-nf-type",
    "requester-nf-type",
    "target-nf-instance-id",
    "service-names",
    "snssais",
    "target-plmn-list",
    "target-snpn",
    "requester-plmn-list",
    "requester-snpn-list",
    "dnn",
    "tai",
    "guami",
    "amf-region-id",
    "amf-set-id",
    "target-nf-set-id",
    "imsi",
    "ims-private-identity",
    "ims-public-identity",
    "msisdn",
    "supi",
    "routing-indicator",
    "group-id-list",
    "remote-plmn-id",
    "remote-snpn-id",
    "limit",
    "complete-profile",
];

pub fn router(nrf: Arc<Nrf>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/nf-instances"), get(search))
        .with_state(nrf)
}

/// `GET /nf-instances`: find the registered NF instances that match a query.
async fn search(
    State(nrf): State<Arc<Nrf>>,
    client: corus_sbi::server::ClientIdentity,
    headers: http::HeaderMap,
    claims: Option<axum::Extension<corus_sbi::oauth::Claims>>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<SearchResult>, SbiError> {
    let mut search = Search::from_query(&query)?;
    // A requester of another PLMN, whose SEPP's requests come from ours.
    let mut requesters = networks::<Vec<PlmnId>>(&query, "requester-plmn-list", false)?;
    requesters.extend(networks::<Vec<PlmnIdNid>>(&query, "requester-snpn-list", true)?);
    let other = nrf.requesting_plmn(&headers, &requesters)?;
    let complete = match query.get("complete-profile").map(String::as_str) {
        None => false,
        Some("true") => other.is_none() && may_read_complete_profiles(&client, claims.as_ref().map(|c| &c.0)),
        Some(_) => return Err(invalid("complete-profile", "only true may be given")),
    };
    // The NRF authorizes discovery by the requester's NF type (TS 33.501
    // §13.3.1.3), which must be one its certificate names: not checked in
    // cleartext, nor for an SCP's requests (see `nfm::may_manage`).
    match &client {
        corus_sbi::server::ClientIdentity::Cleartext => {}
        corus_sbi::server::ClientIdentity::Anonymous => {
            return Err(crate::nfm::forbidden("the client has no certificate".to_string()));
        }
        corus_sbi::server::ClientIdentity::Certificate(identity) => {
            let relayed = identity.is_scp() || (other.is_some() && identity.is_relay());
            if !relayed && !identity.has_type(&search.requester_nf_type) {
                return Err(crate::nfm::forbidden(format!(
                    "requester-nf-type {} is not among the NF types the client's certificate names, {:?}",
                    search.requester_nf_type, identity.nf_types
                )));
            }
        }
    }
    // NFs of another PLMN: its NRF knows them (§5.3.2.2.3). Between PLMNs
    // only the first target counts.
    if other.is_none()
        && let Some(target) = search.target_plmns.first()
        && !nrf.is_own(target)
        && nrf.reaches(target)
    {
        let result = nrf.discover_in(target, &query).await?;
        return serde_json::from_value(result)
            .map(Json)
            .map_err(|e| SbiError::new(Cause::SystemFailure, format!("the answer of the NRF of {target}: {e}")));
    }
    let nrf_plmns: Vec<PlmnDomain> = nrf.config.plmn_list.iter().filter_map(|p| p.domain()).collect();
    if search.needs_group_map(&nrf) {
        search.mapped_group = group_of(&nrf, &search).await;
    }

    let mut found = Vec::new();
    let mut complete_found = Vec::new();
    for profile in nrf.registry.profiles() {
        let doc = to_json(&profile)?;
        if complete && search.limit.is_none_or(|limit| complete_found.len() < limit) {
            let mut doc = doc.clone();
            if search.select(&mut doc, &nrf_plmns, false) {
                complete_found.push(doc);
            }
        }
        if search.limit.is_none_or(|limit| found.len() < limit) {
            let mut doc = doc;
            if search.select(&mut doc, &nrf_plmns, true) && other.as_ref().is_none_or(|plmn| view(&mut doc, plmn)) {
                crate::subscriptions::without_authorization_attributes(&mut doc);
                found.push(doc);
            }
        }
    }
    tracing::debug!(
        target_nf_type = %search.target_nf_type,
        requester_nf_type = %search.requester_nf_type,
        found = found.len(),
        "NF discovery"
    );

    let mut ignored: Vec<&String> = query
        .keys()
        .filter(|k| !EVALUATED.contains(&k.as_str()) && !INFORMATIONAL.contains(&k.as_str()))
        .collect();
    ignored.sort();
    let mut result = json!({
        "validityPeriod": nrf.config.discovery.validity_period,
        "nfInstances": found,
    });
    if !ignored.is_empty() {
        result["ignoredQueryParams"] = json!(ignored);
    }
    if !complete_found.is_empty() {
        result["completeNfInstances"] = json!(complete_found);
    }
    serde_json::from_value(result)
        .map(Json)
        .map_err(|e| SbiError::new(Cause::SystemFailure, format!("building the search result: {e}")))
}

/// The evaluated parts of a discovery query.
#[derive(Debug)]
struct Search {
    target_nf_type: String,
    requester_nf_type: String,
    target_nf_instance_id: Option<Uuid>,
    service_names: Vec<String>,
    /// Requested S-NSSAIs, as JSON (`{"sst": 1, "sd": "010203"}`).
    snssais: Vec<Value>,
    /// Requested PLMNs, and an SNPN.
    target_plmns: Vec<PlmnDomain>,
    dnn: Option<String>,
    /// A TAI the NF is to serve, as JSON (`{"plmnId": …, "tac": "000001"}`).
    tai: Option<Value>,
    /// A GUAMI the AMF is to serve, as JSON.
    guami: Option<Value>,
    amf_region_id: Option<String>,
    amf_set_id: Option<String>,
    /// `target-nf-set-id`: an NF Set the NF is in (`nfSetIdList`).
    nf_set_id: Option<String>,
    /// UE identities to find an HSS by (TS 29.510 §6.2.3.2.3.1), with the
    /// `hssInfo` ranges each is looked for in.
    ue_identities: Vec<(&'static str, String)>,
    /// The HSS group the UDR maps the UE identity to, if asked
    /// (`Nudr_GroupIDmap`, TS 29.510 §5.3.2.2.2).
    mapped_group: Option<String>,
    /// A SUPI the NF is to serve (`supiRanges`).
    supi: Option<String>,
    /// A SUCI's routing indicator the NF is to serve (`routingIndicators`).
    routing_indicator: Option<String>,
    /// NF groups (`groupId`), one of which the NF is to be in.
    group_ids: Vec<String>,
    /// The PLMN and the SNPN the SCP or SEPP is to reach.
    remote_plmns: Vec<PlmnDomain>,
    limit: Option<usize>,
}

impl Search {
    fn from_query(query: &HashMap<String, String>) -> Result<Self, SbiError> {
        let required = |name: &str| {
            query.get(name).cloned().ok_or_else(|| {
                SbiError::new(Cause::MandatoryQueryParamMissing, format!("{name} is required"))
                    .with_invalid_param(name, "missing")
            })
        };
        let limit = match query.get("limit") {
            None => None,
            Some(v) => match v.parse::<usize>() {
                Ok(n) if n > 0 => Some(n),
                _ => return Err(invalid("limit", "must be a positive integer")),
            },
        };
        let target_nf_instance_id = query
            .get("target-nf-instance-id")
            .map(|v| v.parse().map_err(|_| invalid("target-nf-instance-id", "not a UUID")))
            .transpose()?;
        let mut target_plmns = networks::<Vec<PlmnId>>(query, "target-plmn-list", false)?;
        target_plmns.extend(networks::<PlmnIdNid>(query, "target-snpn", true)?);
        let mut remote_plmns = networks::<PlmnId>(query, "remote-plmn-id", false)?;
        remote_plmns.extend(networks::<PlmnIdNid>(query, "remote-snpn-id", true)?);
        Ok(Search {
            target_nf_type: required("target-nf-type")?,
            requester_nf_type: required("requester-nf-type")?,
            target_nf_instance_id,
            // `style: form, explode: false`: comma-separated.
            service_names: query
                .get("service-names")
                .map(|v| v.split(',').map(str::to_string).collect())
                .unwrap_or_default(),
            snssais: json_param::<Vec<Snssai>>(query, "snssais")?,
            target_plmns,
            dnn: query.get("dnn").cloned(),
            tai: json_param::<Tai>(query, "tai")?.pop(),
            guami: json_param::<Guami>(query, "guami")?.pop(),
            amf_region_id: query.get("amf-region-id").cloned(),
            amf_set_id: query.get("amf-set-id").cloned(),
            nf_set_id: query
                .get("target-nf-set-id")
                .map(|v| {
                    corus_sbi::sets::is_nf_set_id(&v.to_ascii_lowercase().replacen(".region", "-region", 1))
                        .then(|| v.clone())
                        .ok_or_else(|| invalid("target-nf-set-id", "not an NF Set ID (TS 23.003 §28.12)"))
                })
                .transpose()?,
            ue_identities: [
                ("imsiRanges", "imsi"),
                ("imsPrivateIdentityRanges", "ims-private-identity"),
                ("imsPublicIdentityRanges", "ims-public-identity"),
                ("msisdnRanges", "msisdn"),
            ]
            .into_iter()
            .filter_map(|(ranges, name)| Some((ranges, query.get(name)?.clone())))
            .collect(),
            supi: query.get("supi").cloned(),
            routing_indicator: query.get("routing-indicator").cloned(),
            group_ids: query
                .get("group-id-list")
                .map(|v| v.split(',').map(str::to_string).collect())
                .unwrap_or_default(),
            remote_plmns,
            mapped_group: None,
            limit,
        })
    }

    /// Whether the profile matches. On a match, also drop the services the
    /// requester did not ask for, and, if `authorize`, those it may not use
    /// (with `authorize` false: the complete profiles).
    fn select(&self, doc: &mut Value, nrf_plmns: &[PlmnDomain], authorize: bool) -> bool {
        let matches = doc["nfStatus"] == "REGISTERED"
            && doc["nfType"] == self.target_nf_type.as_str()
            && self
                .target_nf_instance_id
                .is_none_or(|id| doc["nfInstanceId"] == id.to_string().as_str())
            && (!authorize || allows(doc, &self.requester_nf_type))
            && self.plmn_matches(doc, nrf_plmns)
            && self.snssai_matches(doc)
            && self.dnn_matches(doc)
            && self.tai_matches(doc)
            && self.amf_matches(doc)
            && self.set_matches(doc)
            && self.identity_matches(doc)
            && self.subscriber_matches(doc)
            && self.remote_plmn_matches(doc);
        matches && self.select_services(doc, authorize)
    }

    /// Look for the TAI in AMF, SMF and UPF information (`taiList`,
    /// `taiRangeList`); an NF that lists no TAIs serves any.
    fn tai_matches(&self, doc: &Value) -> bool {
        let Some(tai) = &self.tai else {
            return true;
        };
        let infos = nf_infos(doc, &["amfInfo", "smfInfo", "upfInfo"]);
        let lists: Vec<&Value> = infos
            .iter()
            .flat_map(|i| [&i["taiList"], &i["taiRangeList"]])
            .filter(|l| l.as_array().is_some_and(|l| !l.is_empty()))
            .collect();
        lists.is_empty() || infos.iter().any(|i| tai_in(tai, i))
    }

    /// The AMF-specific parameters (TS 29.510 §6.2.3.2.3.1), against
    /// `amfInfo`: an AMF without it does not match them.
    fn amf_matches(&self, doc: &Value) -> bool {
        if self.guami.is_none() && self.amf_region_id.is_none() && self.amf_set_id.is_none() {
            return true;
        }
        let same = |a: &Value, b: &str| a.as_str().is_some_and(|a| a.eq_ignore_ascii_case(b));
        nf_infos(doc, &["amfInfo"]).iter().any(|info| {
            self.amf_region_id
                .as_ref()
                .is_none_or(|r| same(&info["amfRegionId"], r))
                && self.amf_set_id.as_ref().is_none_or(|s| same(&info["amfSetId"], s))
                && self.guami.as_ref().is_none_or(|g| {
                    ["guamiList", "backupInfoAmfFailure", "backupInfoAmfRemoval"]
                        .iter()
                        .flat_map(|list| info[*list].as_array().into_iter().flatten())
                        .any(|served| {
                            same_plmn(&served["plmnId"], &g["plmnId"])
                                && same(&served["amfId"], g["amfId"].as_str().unwrap_or_default())
                        })
                })
        })
    }

    /// `target-nf-set-id`: one of the profile's `nfSetIdList`, as TS 23.003
    /// §28.12 compares them (case, and an AMF Set's former encoding).
    fn set_matches(&self, doc: &Value) -> bool {
        self.nf_set_id.as_ref().is_none_or(|set| {
            doc["nfSetIdList"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .any(|s| corus_sbi::sets::same_nf_set(s, set))
        })
    }

    /// The UE identities against an HSS's `hssInfo`. An identity is served
    /// by an HSS information that lists ranges of its kind and has it in
    /// one; one that lists none but has a group ID serves it if the UDR maps
    /// the identity to that group (or the mapping is not known); one with
    /// neither serves any. An HSS without `hssInfo` serves any.
    fn identity_matches(&self, doc: &Value) -> bool {
        if self.ue_identities.is_empty() || self.target_nf_type != "HSS" {
            return true;
        }
        let infos = nf_infos(doc, &["hssInfo"]);
        infos.is_empty()
            || infos.iter().any(|info| {
                self.ue_identities
                    .iter()
                    .all(|(kind, id)| match info[*kind].as_array().filter(|r| !r.is_empty()) {
                        Some(ranges) => ranges.iter().any(|r| in_range(r, id)),
                        None => match (info["groupId"].as_str(), &self.mapped_group) {
                            (Some(group), Some(mapped)) => group == mapped,
                            _ => true,
                        },
                    })
            })
    }

    /// Whether an HSS needs the UDR's group mapping to be told apart: one
    /// has a group ID and no ranges for an identity asked for.
    fn needs_group_map(&self, nrf: &Nrf) -> bool {
        if self.ue_identities.is_empty() || self.target_nf_type != "HSS" {
            return false;
        }
        nrf.registry.profiles().iter().any(|p| {
            let Ok(doc) = to_json(p) else { return false };
            doc["nfType"] == "HSS"
                && nf_infos(&doc, &["hssInfo"]).iter().any(|info| {
                    info["groupId"].is_string()
                        && self
                            .ue_identities
                            .iter()
                            .any(|(kind, _)| info[*kind].as_array().is_none_or(Vec::is_empty))
                })
        })
    }

    /// `remote-plmn-id` and `remote-snpn-id`: in an SCP's or a SEPP's
    /// `remotePlmnList` or `remoteSnpnList`. One without a list does not say
    /// that it reaches the PLMN.
    fn remote_plmn_matches(&self, doc: &Value) -> bool {
        let reached: Vec<PlmnDomain> = nf_infos(doc, &["scpInfo", "seppInfo"])
            .iter()
            .flat_map(|i| named(i, "remotePlmnList", "remoteSnpnList"))
            .collect();
        self.remote_plmns.iter().all(|p| reached.contains(p))
    }

    /// The subscriber-related parameters (TS 29.510 §6.2.3.2.3.1): `supi`
    /// against `supiRanges`, `routing-indicator` against
    /// `routingIndicators`, `group-id-list` against `groupId`, in the NF
    /// information of the types that have them. An NF that lists no SUPI
    /// ranges or routing indicators serves any; one in no group is in none.
    fn subscriber_matches(&self, doc: &Value) -> bool {
        if self.supi.is_none() && self.routing_indicator.is_none() && self.group_ids.is_empty() {
            return true;
        }
        let infos = nf_infos(doc, SUBSCRIBER_INFOS);
        let listed = |name: &str| -> Vec<&Value> {
            infos
                .iter()
                .flat_map(|i| i[name].as_array().into_iter().flatten())
                .collect()
        };
        let supi_ok = self.supi.as_ref().is_none_or(|supi| {
            let ranges = listed("supiRanges");
            ranges.is_empty() || ranges.iter().any(|r| supi_in(supi, r))
        });
        let ri_ok = self.routing_indicator.as_ref().is_none_or(|ri| {
            let served = listed("routingIndicators");
            served.is_empty() || served.iter().any(|s| s.as_str() == Some(ri.as_str()))
        });
        // An NF in no group is in none of those asked for.
        let group_ok = self.group_ids.is_empty()
            || infos
                .iter()
                .filter_map(|i| i["groupId"].as_str())
                .any(|g| self.group_ids.iter().any(|w| w == g));
        supi_ok && ri_ok && group_ok
    }

    /// An NF without a `plmnList` or `snpnList` belongs to the NRF's PLMNs;
    /// if neither is known, the NF matches any PLMN.
    fn plmn_matches(&self, doc: &Value, nrf_plmns: &[PlmnDomain]) -> bool {
        if self.target_plmns.is_empty() {
            return true;
        }
        let own = named(doc, "plmnList", "snpnList");
        let plmns = if own.is_empty() { nrf_plmns } else { &own };
        plmns.is_empty() || plmns.iter().any(|p| self.target_plmns.contains(p))
    }

    /// The S-NSSAIs of the profile (`sNssais`) and of its SMF and UPF
    /// information; an NF that lists none serves any S-NSSAI (TS 29.510
    /// §6.1.6.2.2).
    fn snssai_matches(&self, doc: &Value) -> bool {
        if self.snssais.is_empty() {
            return true;
        }
        let slices = served_slices(doc);
        let served: Vec<&Value> = doc["sNssais"]
            .as_array()
            .into_iter()
            .flatten()
            .chain(slices.iter().map(|(s, _)| s))
            .collect();
        served.is_empty() || served.iter().any(|ext| self.snssais.iter().any(|s| snssai_in(s, ext)))
    }

    /// Look for the DNN in SMF and UPF information, in the requested
    /// S-NSSAIs if any were (the DNN is to be served in one of them); an NF
    /// that lists no DNNs serves any DNN. DNNs compare case-insensitively
    /// (TS 23.003 §9.1).
    fn dnn_matches(&self, doc: &Value) -> bool {
        let Some(dnn) = &self.dnn else {
            return true;
        };
        let slices = served_slices(doc);
        // A P-CSCF's DNNs are not per slice (`PcscfInfo.dnnList`).
        let pcscf: Vec<&str> = nf_infos(doc, &["pcscfInfo"])
            .into_iter()
            .flat_map(|info| info["dnnList"].as_array().into_iter().flatten())
            .filter_map(Value::as_str)
            .collect();
        if pcscf.is_empty() && slices.iter().all(|(_, dnns)| dnns.is_empty()) {
            return true;
        }
        let matches = |d: &str| d == "*" || d.eq_ignore_ascii_case(dnn);
        pcscf.iter().any(|d| matches(d))
            || slices
                .iter()
                .filter(|(slice, _)| self.snssais.is_empty() || self.snssais.iter().any(|s| snssai_in(s, slice)))
                .flat_map(|(_, dnns)| dnns)
                .any(|d| matches(d))
    }

    /// Keep only the services the requester may use and, if `service-names`
    /// was given, asked for. Returns false if services were asked for and none
    /// is left.
    fn select_services(&self, doc: &mut Value, authorize: bool) -> bool {
        let keep = |service: &Value| {
            service["nfServiceStatus"] == "REGISTERED"
                && (!authorize || allows(service, &self.requester_nf_type))
                && (self.service_names.is_empty()
                    || service["serviceName"]
                        .as_str()
                        .is_some_and(|name| self.service_names.iter().any(|n| n == name)))
        };
        let mut left = 0;
        if let Some(services) = doc.get_mut("nfServices").and_then(Value::as_array_mut) {
            services.retain(keep);
            left += services.len();
        }
        if let Some(services) = doc.get_mut("nfServiceList").and_then(Value::as_object_mut) {
            services.retain(|_, service| keep(service));
            left += services.len();
        }
        // Empty collections have `minItems: 1` / `minProperties: 1`; drop them.
        for key in ["nfServices", "nfServiceList"] {
            let empty =
                doc[key].as_array().is_some_and(Vec::is_empty) || doc[key].as_object().is_some_and(|m| m.is_empty());
            if empty && let Some(object) = doc.as_object_mut() {
                object.remove(key);
            }
        }
        self.service_names.is_empty() || left > 0
    }
}

/// Whether the requester may discover complete profiles: by its token, if
/// it has one; else an SCP's certificate (local policy), or in cleartext,
/// where NDS/IP or physical security authenticates (TS 33.501 §13.1).
fn may_read_complete_profiles(
    client: &corus_sbi::server::ClientIdentity,
    claims: Option<&corus_sbi::oauth::Claims>,
) -> bool {
    use corus_sbi::server::ClientIdentity;
    match (claims, client) {
        (Some(claims), _) => claims.has_scope(corus_sbi::scopes::READ_COMPLETE_PROFILE),
        (None, ClientIdentity::Cleartext) => true,
        (None, ClientIdentity::Certificate(identity)) => identity.is_scp(),
        (None, ClientIdentity::Anonymous) => false,
    }
}

/// Whether a profile or service's `allowedNfTypes` (if any) admits the requester.
fn allows(doc: &Value, requester_nf_type: &str) -> bool {
    match doc["allowedNfTypes"].as_array() {
        Some(allowed) if !allowed.is_empty() => allowed.iter().any(|t| t == requester_nf_type),
        _ => true,
    }
}

/// Whether a requested S-NSSAI is within a served `ExtSnssai`: same SST, and
/// the same SD, or an SD within one of its `sdRanges`, or any SD if `wildcardSd`.
fn snssai_in(requested: &Value, served: &Value) -> bool {
    if requested["sst"] != served["sst"] {
        return false;
    }
    if served["wildcardSd"] == true {
        return true;
    }
    let sd = requested["sd"].as_str();
    if let Some(ranges) = served["sdRanges"].as_array() {
        let sd = sd.and_then(|sd| u32::from_str_radix(sd, 16).ok());
        return sd.is_some_and(|sd| {
            ranges.iter().any(|range| {
                let bound = |key: &str| range[key].as_str().and_then(|v| u32::from_str_radix(v, 16).ok());
                matches!((bound("start"), bound("end")), (Some(start), Some(end)) if (start..=end).contains(&sd))
            })
        });
    }
    match (sd, served["sd"].as_str()) {
        (None, None) => true,
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    }
}

/// The NF information that may name the subscribers an NF serves.
const SUBSCRIBER_INFOS: &[&str] = &[
    "udmInfo",
    "ausfInfo",
    "udrInfo",
    "pcfInfo",
    "chfInfo",
    "hssInfo",
    "nssaafInfo",
];

/// Whether a SUPI is in a `SupiRange` (TS 29.510): between
/// `start` and `end` (IMSI digits of the same length), or fully matching
/// `pattern`.
fn supi_in(supi: &str, range: &Value) -> bool {
    if let Some(pattern) = range["pattern"].as_str() {
        return regex::Regex::new(&format!("^(?:{pattern})$")).is_ok_and(|re| re.is_match(supi));
    }
    let digits = supi.strip_prefix("imsi-").unwrap_or(supi);
    match (range["start"].as_str(), range["end"].as_str()) {
        (Some(start), Some(end)) => {
            digits.len() == start.len()
                && digits.len() == end.len()
                && digits.bytes().all(|b| b.is_ascii_digit())
                && start <= digits
                && digits <= end
        }
        _ => false,
    }
}

/// A profile's NF-specific information of these kinds, single (`amfInfo`)
/// and listed (`amfInfoList`) alike.
fn nf_infos<'a>(doc: &'a Value, kinds: &[&str]) -> Vec<&'a Value> {
    kinds
        .iter()
        .flat_map(|kind| {
            std::iter::once(&doc[*kind]).chain(
                doc[format!("{kind}List")]
                    .as_object()
                    .into_iter()
                    .flat_map(|m| m.values()),
            )
        })
        .filter(|info| info.is_object())
        .collect()
}

/// Whether `id` is in a TS 29.510 `IdentityRange` (or `ImsiRange`):
/// between `start` and `end` as numbers, or matching `pattern` whole.
fn in_range(range: &Value, id: &str) -> bool {
    if let Some(pattern) = range["pattern"].as_str() {
        return regex::Regex::new(&format!("^(?:{pattern})$")).is_ok_and(|r| r.is_match(id));
    }
    let number = |v: &str| {
        (!v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
            .then(|| v.parse::<u128>().ok())
            .flatten()
    };
    match (
        range["start"].as_str().and_then(number),
        range["end"].as_str().and_then(number),
        number(id),
    ) {
        (Some(start), Some(end), Some(id)) => (start..=end).contains(&id),
        _ => false,
    }
}

/// The HSS group the UDR maps the request's UE identity to
/// (`Nudr_GroupIDmap` GetNfGroupIDs, TS 29.504 §5.6.2.2), from the first
/// registered UDR that offers it. None if none answers.
async fn group_of(nrf: &Nrf, search: &Search) -> Option<String> {
    static CLIENT: std::sync::OnceLock<Option<corus_sbi::client::SbiClient>> = std::sync::OnceLock::new();
    let client = CLIENT
        .get_or_init(|| corus_sbi::client::SbiClient::new().ok())
        .as_ref()?;
    // A TS 29.504 SubscriberId, the most specific identity first.
    let subscriber_id = [
        ("imsPublicIdentityRanges", "impu-"),
        ("imsPrivateIdentityRanges", "impi-"),
        ("imsiRanges", "imsi-"),
        ("msisdnRanges", "msisdn-"),
    ]
    .iter()
    .find_map(|(kind, prefix)| {
        let (_, id) = search.ue_identities.iter().find(|(k, _)| k == kind)?;
        Some(format!("{prefix}{id}"))
    })?;
    for profile in nrf.registry.profiles() {
        let Ok(doc) = to_json(&profile) else { continue };
        if doc["nfType"] != "UDR" || doc["nfStatus"] != "REGISTERED" {
            continue;
        }
        let Some(root) = corus_sbi::nrf::service_api_root(&doc, "nudr-group-id-map") else {
            continue;
        };
        let url = format!(
            "{root}/nudr-group-id-map/v1/nf-group-ids?nf-type=HSS&subscriberId={}",
            corus_sbi::nrf::percent(&subscriber_id)
        );
        match client.get::<Value>(&url).await {
            Ok(r) => {
                if let Some(group) = r.body.as_ref().and_then(|b| b["HSS"].as_str()) {
                    return Some(group.to_string());
                }
            }
            Err(e) => tracing::debug!(%url, error = %e, "NF group ID map"),
        }
    }
    None
}

/// Whether two PLMN IDs, or SNPN IDs, are the same.
fn same_plmn(a: &Value, b: &Value) -> bool {
    PlmnDomain::of_json(a).is_some_and(|a| PlmnDomain::of_json(b) == Some(a))
}

/// Whether two TAIs, or a TAI and a range of them, are of one network: an
/// SNPN's have its NID (TS 29.571 `Tai`).
fn same_network(a: &Value, b: &Value) -> bool {
    let nid = |t: &Value| t["nid"].as_str().map(str::to_ascii_lowercase);
    same_plmn(&a["plmnId"], &b["plmnId"]) && nid(a) == nid(b)
}

fn hex(v: &Value) -> Option<u32> {
    u32::from_str_radix(v.as_str()?, 16).ok()
}

/// Whether the TAI is in an NF information's `taiList` or `taiRangeList`
/// (TACs compared as numbers, so `0001` is `000001`).
fn tai_in(tai: &Value, info: &Value) -> bool {
    let tac = hex(&tai["tac"]);
    let listed = info["taiList"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|t| same_network(t, tai) && tac.is_some() && hex(&t["tac"]) == tac);
    let ranged = info["taiRangeList"].as_array().into_iter().flatten().any(|r| {
        same_network(r, tai)
            && r["tacRangeList"].as_array().into_iter().flatten().any(|range| {
                matches!((hex(&range["start"]), hex(&range["end"]), tac), (Some(a), Some(b), Some(t)) if (a..=b).contains(&t))
            })
    });
    listed || ranged
}

/// The S-NSSAIs of a profile's SMF and UPF information, each with the
/// DNNs it lists.
fn served_slices(doc: &Value) -> Vec<(Value, Vec<String>)> {
    let mut slices = Vec::new();
    for (kind, per_snssai, per_dnn) in [
        ("smfInfo", "sNssaiSmfInfoList", "dnnSmfInfoList"),
        ("upfInfo", "sNssaiUpfInfoList", "dnnUpfInfoList"),
    ] {
        for info in nf_infos(doc, &[kind]) {
            for item in info[per_snssai].as_array().into_iter().flatten() {
                let dnns = item[per_dnn]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|d| d["dnn"].as_str().map(str::to_string))
                    .collect();
                slices.push((item["sNssai"].clone(), dnns));
            }
        }
    }
    slices
}

/// DNNs listed in a profile's SMF and UPF information.
#[cfg(test)]
fn served_dnns(doc: &Value) -> Vec<String> {
    let mut dnns = Vec::new();
    for (info, list, per_snssai, per_dnn) in [
        ("smfInfo", "smfInfoList", "sNssaiSmfInfoList", "dnnSmfInfoList"),
        ("upfInfo", "upfInfoList", "sNssaiUpfInfoList", "dnnUpfInfoList"),
    ] {
        let infos = std::iter::once(&doc[info]).chain(doc[list].as_object().into_iter().flat_map(|m| m.values()));
        for info in infos {
            for item in info[per_snssai].as_array().into_iter().flatten() {
                for dnn in item[per_dnn].as_array().into_iter().flatten() {
                    if let Some(dnn) = dnn["dnn"].as_str() {
                        dnns.push(dnn.to_string());
                    }
                }
            }
        }
    }
    dnns
}

/// A query parameter encoded as JSON (`content: application/json`), checked
/// against its model and returned as JSON values.
fn json_param<T: DeserializeOwned + serde::Serialize>(
    query: &HashMap<String, String>,
    name: &str,
) -> Result<Vec<Value>, SbiError> {
    let Some(raw) = query.get(name) else {
        return Ok(Vec::new());
    };
    let parsed: T = serde_json::from_str(raw).map_err(|e| invalid(name, &e.to_string()))?;
    match serde_json::to_value(parsed) {
        Ok(Value::Array(items)) => Ok(items),
        Ok(other) => Ok(vec![other]),
        Err(e) => Err(invalid(name, &e.to_string())),
    }
}

/// The networks a query parameter names: PLMNs, or if `snpn` SNPNs.
fn networks<T: DeserializeOwned + serde::Serialize>(
    query: &HashMap<String, String>,
    name: &str,
    snpn: bool,
) -> Result<Vec<PlmnDomain>, SbiError> {
    json_param::<T>(query, name)?
        .iter()
        .map(|id| {
            PlmnDomain::of_json(id)
                .filter(|p| p.nid().is_some() == snpn)
                .ok_or_else(|| invalid(name, "not a network's ID"))
        })
        .collect()
}

fn invalid(name: &str, reason: &str) -> SbiError {
    SbiError::new(Cause::InvalidQueryParam, format!("{name}: {reason}")).with_invalid_param(name, reason)
}

fn to_json<T: serde::Serialize>(value: &T) -> Result<Value, SbiError> {
    serde_json::to_value(value).map_err(|e| SbiError::new(Cause::SystemFailure, format!("serializing: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snssai_matching() {
        let requested = json!({ "sst": 1, "sd": "00000A" });
        assert!(snssai_in(&requested, &json!({ "sst": 1, "sd": "00000a" })));
        assert!(!snssai_in(&requested, &json!({ "sst": 2, "sd": "00000a" })));
        assert!(!snssai_in(&requested, &json!({ "sst": 1 })));
        assert!(snssai_in(&requested, &json!({ "sst": 1, "wildcardSd": true })));
        assert!(snssai_in(
            &requested,
            &json!({ "sst": 1, "sdRanges": [{ "start": "000001", "end": "0000FF" }] })
        ));
        assert!(!snssai_in(
            &requested,
            &json!({ "sst": 1, "sdRanges": [{ "start": "000100", "end": "0001FF" }] })
        ));
        assert!(snssai_in(&json!({ "sst": 1 }), &json!({ "sst": 1 })));
    }

    #[test]
    fn subscriber_matching() {
        let with = |params: &[(&str, &str)]| {
            let mut query: HashMap<String, String> = [("target-nf-type", "UDM"), ("requester-nf-type", "AUSF")]
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            for (k, v) in params {
                query.insert(k.to_string(), v.to_string());
            }
            Search::from_query(&query).unwrap()
        };
        let udm = json!({ "udmInfo": {
            "groupId": "udm-a",
            "routingIndicators": ["0", "12"],
            "supiRanges": [
                { "start": "001010000000000", "end": "001010000099999" },
                { "pattern": "nai-.+@corus\\.example" },
            ],
        }});
        assert!(with(&[("supi", "imsi-001010000000001")]).subscriber_matches(&udm));
        assert!(!with(&[("supi", "imsi-001010000100000")]).subscriber_matches(&udm));
        assert!(!with(&[("supi", "imsi-0010100000000")]).subscriber_matches(&udm));
        assert!(with(&[("supi", "nai-ue@corus.example")]).subscriber_matches(&udm));
        assert!(!with(&[("supi", "nai-ue@corus.example.org")]).subscriber_matches(&udm));
        assert!(with(&[("routing-indicator", "12")]).subscriber_matches(&udm));
        assert!(!with(&[("routing-indicator", "0012")]).subscriber_matches(&udm));
        assert!(with(&[("group-id-list", "udm-b,udm-a")]).subscriber_matches(&udm));
        assert!(!with(&[("group-id-list", "udm-b")]).subscriber_matches(&udm));
        // An NF that lists no ranges or routing indicators serves any; one
        // in no group is in none of those asked for.
        let any = json!({ "udmInfo": {} });
        assert!(with(&[("supi", "imsi-1"), ("routing-indicator", "7")]).subscriber_matches(&any));
        assert!(!with(&[("group-id-list", "g")]).subscriber_matches(&any));
        assert!(with(&[("supi", "imsi-1")]).subscriber_matches(&json!({})));
        // In the AUSF's information too.
        let ausf = json!({ "ausfInfo": { "routingIndicators": ["12"] } });
        assert!(!with(&[("routing-indicator", "0")]).subscriber_matches(&ausf));
    }

    #[test]
    fn tai_and_amf_matching() {
        let tai = json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "0001" });
        let amf = json!({ "amfInfo": {
            "amfSetId": "001", "amfRegionId": "CA",
            "guamiList": [{ "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "ca0040" }],
            "taiList": [{ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "000001" }],
        } });
        assert!(tai_in(&tai, &amf["amfInfo"]));
        let other = json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "000002" });
        assert!(!tai_in(&other, &amf["amfInfo"]));
        let ranged = json!({ "taiRangeList": [{ "plmnId": { "mcc": "001", "mnc": "01" },
            "tacRangeList": [{ "start": "000001", "end": "000003" }] }] });
        assert!(tai_in(&other, &ranged));

        let search = |q: &[(&str, &str)]| {
            Search::from_query(&q.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()).unwrap()
        };
        let base = [("target-nf-type", "AMF"), ("requester-nf-type", "AMF")];
        let with = |extra: (&'static str, &'static str)| {
            let mut q = base.to_vec();
            q.push(extra);
            search(&q)
        };
        assert!(with(("amf-region-id", "ca")).amf_matches(&amf));
        assert!(!with(("amf-set-id", "002")).amf_matches(&amf));
        assert!(with(("guami", r#"{"plmnId":{"mcc":"001","mnc":"01"},"amfId":"CA0040"}"#)).amf_matches(&amf));
        assert!(!with(("guami", r#"{"plmnId":{"mcc":"001","mnc":"01"},"amfId":"ca0080"}"#)).amf_matches(&amf));
        assert!(!with(("amf-set-id", "001")).amf_matches(&json!({})), "no amfInfo");
        // By NF Set (TS 23.003 §28.12): whatever the case, or the AMF Set's
        // former encoding.
        let in_set = json!({ "nfSetIdList": ["set001-regionca.amfset.5gc.mnc001.mcc001"] });
        assert!(with(("target-nf-set-id", "set001-regionCA.amfset.5gc.mnc001.mcc001")).set_matches(&in_set));
        assert!(with(("target-nf-set-id", "set001.regionca.amfset.5gc.mnc001.mcc001")).set_matches(&in_set));
        assert!(!with(("target-nf-set-id", "set002-regionca.amfset.5gc.mnc001.mcc001")).set_matches(&in_set));
        assert!(!with(("target-nf-set-id", "set001-regionca.amfset.5gc.mnc001.mcc001")).set_matches(&amf));
        let query = [
            ("target-nf-type", "AMF"),
            ("requester-nf-type", "SMF"),
            ("target-nf-set-id", "amf-1"),
        ];
        assert!(Search::from_query(&query.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()).is_err());
        assert!(with(("tai", r#"{"plmnId":{"mcc":"001","mnc":"01"},"tac":"000001"}"#)).tai_matches(&amf));
        assert!(!with(("tai", r#"{"plmnId":{"mcc":"001","mnc":"01"},"tac":"000002"}"#)).tai_matches(&amf));
        assert!(
            with(("tai", r#"{"plmnId":{"mcc":"001","mnc":"01"},"tac":"000002"}"#)).tai_matches(&json!({})),
            "no TAIs listed"
        );
    }

    #[test]
    fn slices_and_dnns_of_an_smf() {
        let smf = json!({ "smfInfo": { "sNssaiSmfInfoList": [
            { "sNssai": { "sst": 1 }, "dnnSmfInfoList": [{ "dnn": "internet" }] },
            { "sNssai": { "sst": 1, "sd": "000001" }, "dnnSmfInfoList": [{ "dnn": "ims" }] },
        ] } });
        let search = |q: &[(&str, &str)]| {
            let mut all = vec![("target-nf-type", "SMF"), ("requester-nf-type", "AMF")];
            all.extend_from_slice(q);
            Search::from_query(&all.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()).unwrap()
        };
        let one = search(&[("snssais", r#"[{"sst":1}]"#)]);
        assert!(one.snssai_matches(&smf));
        assert!(!search(&[("snssais", r#"[{"sst":2}]"#)]).snssai_matches(&smf));
        assert!(
            search(&[("snssais", r#"[{"sst":2}]"#)]).snssai_matches(&json!({})),
            "lists none"
        );
        let ims_in_one = search(&[("snssais", r#"[{"sst":1}]"#), ("dnn", "IMS")]);
        assert!(!ims_in_one.dnn_matches(&smf), "IMS is served in another slice");
        let ims = search(&[("snssais", r#"[{"sst":1,"sd":"000001"}]"#), ("dnn", "ims")]);
        assert!(ims.dnn_matches(&smf));
        assert!(search(&[("dnn", "ims")]).dnn_matches(&smf));
    }

    #[test]
    fn dnns_of_a_pcscf() {
        let pcscf = json!({ "nfType": "PCSCF", "pcscfInfoList": { "1": { "dnnList": ["ims"], "gmIpv4Addresses": ["10.0.0.5"] } } });
        let search = |q: &[(&str, &str)]| {
            let mut all = vec![("target-nf-type", "PCSCF"), ("requester-nf-type", "SMF")];
            all.extend_from_slice(q);
            Search::from_query(&all.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()).unwrap()
        };
        assert!(search(&[("dnn", "IMS")]).dnn_matches(&pcscf));
        assert!(!search(&[("dnn", "internet")]).dnn_matches(&pcscf));
        let ims_in_a_slice = search(&[("snssais", r#"[{"sst":1}]"#), ("dnn", "ims")]);
        assert!(ims_in_a_slice.snssai_matches(&pcscf) && ims_in_a_slice.dnn_matches(&pcscf));
        let any = json!({ "nfType": "PCSCF", "pcscfInfoList": { "1": { "gmIpv4Addresses": ["10.0.0.5"] } } });
        assert!(search(&[("dnn", "internet")]).dnn_matches(&any), "lists no DNNs");
    }

    #[test]
    fn dnns_from_smf_and_upf_info() {
        let doc = json!({
            "smfInfo": { "sNssaiSmfInfoList": [{ "sNssai": { "sst": 1 }, "dnnSmfInfoList": [{ "dnn": "internet" }] }] },
            "upfInfoList": { "a": { "sNssaiUpfInfoList": [{ "sNssai": { "sst": 1 }, "dnnUpfInfoList": [{ "dnn": "ims" }] }] } },
        });
        assert_eq!(served_dnns(&doc), vec!["internet", "ims"]);
        assert!(served_dnns(&json!({})).is_empty());
    }
}
