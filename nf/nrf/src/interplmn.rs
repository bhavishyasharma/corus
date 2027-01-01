//! The NRF between PLMNs (TS 29.510 §5.3.2.2.3; TS 33.501 §13.4.1.2).
//!
//! - Toward another PLMN: what its NFs ask of that PLMN (`target-plmn-list`,
//!   `targetPlmn`), the NRF asks of its NRF, through a SEPP registered here
//!   that reaches it (TS 29.500 §6.1.4.3.3).
//! - From another PLMN: a requester whose PLMN is none of this NRF's sees
//!   the NFs that other PLMNs may ([`view`]).
//!
//! A stand-alone non-public network and its credentials holder are two such
//! networks (§4; ADR 0027): "PLMN" here is either, and an SNPN is named by
//! parameters of its own ([`named`]).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use corus_sbi::client::SbiClient;
use corus_sbi::interconnect::{
    INTERPLMN_PURPOSE, ORIGINATING_NETWORK_ID, PlmnDomain, originating_plmn, purpose_between,
};
use corus_sbi::nrf::{in_plmn, nrf_api_root_in, percent, sepp_api_root};
use corus_sbi::oauth::form_encode;
use corus_sbi::{Cause, SbiError};
use http::{HeaderMap, HeaderName, Method, StatusCode, header};
use serde_json::{Value, json};

use crate::Nrf;

/// Access tokens for other PLMNs' NRFs' discovery, until they expire.
#[derive(Debug, Default)]
pub struct Tokens(Mutex<HashMap<PlmnDomain, (String, Instant)>>);

/// The networks that `doc` names in `plmns`, a list of PLMN IDs, and in
/// `snpns`, one of SNPN IDs.
pub(crate) fn named(doc: &Value, plmns: &str, snpns: &str) -> Vec<PlmnDomain> {
    let list = |name: &str| {
        doc[name]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(PlmnDomain::of_json)
    };
    list(plmns)
        .filter(|p| p.nid().is_none())
        .chain(list(snpns).filter(|p| p.nid().is_some()))
        .collect()
}

/// An answer of another PLMN's NRF.
pub(crate) type Answer = (StatusCode, HeaderMap, Vec<u8>);

impl Nrf {
    /// Whether `plmn` is one this NRF serves. One without PLMNs knows of no
    /// others.
    pub(crate) fn is_own(&self, plmn: &PlmnDomain) -> bool {
        self.config.plmn_list.is_empty() || self.config.plmn_list.iter().any(|p| p.domain().as_ref() == Some(plmn))
    }

    /// Whether this NRF is an SNPN's.
    fn is_snpns(&self) -> bool {
        self.config.plmn_list.iter().any(|p| p.nid.is_some())
    }

    /// The other PLMN a request comes from, if it does: by
    /// `3gpp-Sbi-Originating-Network-Id`, which the SEPPs verify, or by what
    /// it says itself (`requester`). They must agree.
    pub(crate) fn requesting_plmn(
        &self,
        headers: &HeaderMap,
        requester: &[PlmnDomain],
    ) -> Result<Option<PlmnDomain>, SbiError> {
        let origin = match headers.get(ORIGINATING_NETWORK_ID) {
            None => None,
            Some(value) => Some(
                value
                    .to_str()
                    .ok()
                    .and_then(originating_plmn)
                    .ok_or_else(|| crate::nfm::forbidden(format!("{value:?} is not a PLMN's ID")))?,
            ),
        };
        if let Some(origin) = &origin
            && !requester.is_empty()
            && !requester.contains(origin)
        {
            return Err(crate::nfm::forbidden(format!(
                "the requester's PLMN is not {origin}, which the request comes from"
            )));
        }
        // Only requests between PLMNs name their origin: to an NRF that has
        // no PLMNs, any origin is another.
        let unknown = self.config.plmn_list.is_empty();
        Ok(match origin {
            Some(origin) => (unknown || !self.is_own(&origin)).then_some(origin),
            None if requester.iter().any(|p| self.is_own(p)) => None,
            None => requester.first().cloned(),
        })
    }

    /// The apiRoot of a SEPP registered here that reaches `plmn`.
    fn sepp_to(&self, plmn: &PlmnDomain) -> Option<String> {
        let mut sepps: Vec<Value> = self
            .registry
            .profiles()
            .iter()
            .filter_map(|p| serde_json::to_value(p).ok())
            .filter(|p| p["nfType"] == "SEPP" && p["nfStatus"] == "REGISTERED")
            .filter(|p| named(&p["seppInfo"], "remotePlmnList", "remoteSnpnList").contains(plmn))
            .collect();
        sepps.sort_by_key(|p| p["priority"].as_i64().unwrap_or(i64::MAX));
        sepps.iter().find_map(sepp_api_root)
    }

    /// Whether another PLMN's NRF can be asked.
    pub(crate) fn reaches(&self, plmn: &PlmnDomain) -> bool {
        self.sepp_to(plmn).is_some()
    }

    /// The NRF of `plmn`: as configured, or by TS 23.003 §28.3.2.3.
    fn nrf_of(&self, plmn: &PlmnDomain) -> String {
        self.config
            .partners
            .iter()
            .find(|p| p.plmn.domain().as_ref() == Some(plmn))
            .map(|p| p.api_root.trim_end_matches('/').to_string())
            .unwrap_or_else(|| nrf_api_root_in(&plmn.to_string()))
    }

    /// Send a request to the NRF of `plmn`.
    async fn ask(
        &self,
        plmn: &PlmnDomain,
        method: Method,
        path: &str,
        body: Option<(&str, Vec<u8>)>,
        bearer: Option<&str>,
    ) -> Result<Answer, SbiError> {
        let unreachable = |why: String| {
            SbiError::new(
                Cause::Other(StatusCode::GATEWAY_TIMEOUT, "TARGET_PLMN_NOT_REACHABLE".into()),
                why,
            )
        };
        let sepp = self
            .sepp_to(plmn)
            .ok_or_else(|| unreachable(format!("no SEPP registered reaches {plmn}")))?;
        let client = SbiClient::new()
            .map_err(|e| SbiError::new(Cause::SystemFailure, e.to_string()))?
            // The SEPP takes an SCP's role (TS 29.500 §6.1.4.3.3).
            .with_scp(Some(&sepp));
        let mut headers: Vec<(HeaderName, String)> = Vec::new();
        if let Some(own) = self.config.plmn_list.first() {
            headers.push((HeaderName::from_static(ORIGINATING_NETWORK_ID), own.to_string()));
            if let Some(purpose) = purpose_between(own, plmn, "NRF") {
                headers.push((HeaderName::from_static(INTERPLMN_PURPOSE), purpose));
            }
        }
        if let Some(token) = bearer {
            headers.push((header::AUTHORIZATION, format!("Bearer {token}")));
        }
        let url = format!("{}{path}", self.nrf_of(plmn));
        tracing::debug!(%plmn, %url, "asking another PLMN's NRF");
        client
            .send_raw(method, &url, body, &headers)
            .await
            .map_err(|e| unreachable(format!("the NRF of {plmn}: {e}")))
    }

    /// Discovery in `plmn`: `query` of an NF of this PLMN, asked of that
    /// PLMN's NRF; with an access token if it wants one.
    pub(crate) async fn discover_in(
        &self,
        plmn: &PlmnDomain,
        query: &HashMap<String, String>,
    ) -> Result<Value, SbiError> {
        let mut params: Vec<(&str, String)> = query
            .iter()
            // The authorization attributes stay in their PLMN.
            .filter(|(k, _)| {
                !matches!(
                    k.as_str(),
                    "complete-profile"
                        | "target-plmn-list"
                        | "target-snpn"
                        | "requester-plmn-list"
                        | "requester-snpn-list"
                )
            })
            .map(|(k, v)| (k.as_str(), v.clone()))
            .collect();
        // As the NF has it: 01 is not 001, for who compares them as text.
        let target = query
            .get("target-plmn-list")
            .filter(|_| plmn.nid().is_none())
            .and_then(|l| serde_json::from_str::<Value>(l).ok())
            .map(|l| ("target-plmn-list", json!([l[0]]).to_string()));
        params.push(target.unwrap_or_else(|| in_plmn(plmn)));
        let requesters = if self.is_snpns() {
            "requester-snpn-list"
        } else {
            "requester-plmn-list"
        };
        let requester = query
            .get(requesters)
            .cloned()
            .unwrap_or_else(|| json!(self.config.plmn_list).to_string());
        params.push((requesters, requester));
        params.sort();
        let query: Vec<String> = params.iter().map(|(k, v)| format!("{k}={}", percent(v))).collect();
        let path = format!("{}/nf-instances?{}", crate::disc::BASE_PATH, query.join("&"));

        let mut token = self.kept_token(plmn);
        let mut renewed = false;
        loop {
            let (status, headers, body) = self.ask(plmn, Method::GET, &path, None, token.as_deref()).await?;
            let challenged = status == StatusCode::UNAUTHORIZED
                && headers
                    .get(header::WWW_AUTHENTICATE)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.starts_with("Bearer"));
            if challenged && !renewed {
                renewed = true;
                token = Some(self.discovery_token(plmn).await?);
                continue;
            }
            if status == StatusCode::OK {
                return corus_sbi::parse_json(&body);
            }
            return Err(SbiError {
                status,
                problem: Box::new(serde_json::from_slice(&body).unwrap_or_default()),
            });
        }
    }

    fn kept_token(&self, plmn: &PlmnDomain) -> Option<String> {
        let tokens = self.partner_tokens.0.lock().unwrap_or_else(|e| e.into_inner());
        let (token, until) = tokens.get(plmn)?;
        (Instant::now() < *until).then(|| token.clone())
    }

    /// A token of `plmn`'s NRF for its discovery service, for this NRF.
    async fn discovery_token(&self, plmn: &PlmnDomain) -> Result<String, SbiError> {
        let refused = |why: &str| {
            SbiError::new(
                Cause::Other(StatusCode::GATEWAY_TIMEOUT, "TARGET_PLMN_NOT_REACHABLE".into()),
                format!("no access token of the NRF of {plmn}: {why}"),
            )
        };
        let id = corus_sbi::tls::installed()
            .and_then(|t| t.nf_instance_id())
            .ok_or_else(|| refused("this NRF has no NF Instance ID"))?;
        let form = HashMap::from([
            ("grant_type".to_string(), "client_credentials".to_string()),
            ("nfInstanceId".to_string(), id.to_string()),
            ("nfType".to_string(), "NRF".to_string()),
            ("targetNfType".to_string(), "NRF".to_string()),
            ("scope".to_string(), "nnrf-disc".to_string()),
        ]);
        let (status, _, body) = self.token_in(plmn, &form).await?;
        let body: Value = serde_json::from_slice(&body).unwrap_or_default();
        let token = body["access_token"]
            .as_str()
            .filter(|_| status == StatusCode::OK)
            .ok_or_else(|| refused(body["error"].as_str().unwrap_or("refused")))?;
        let lifetime = Duration::from_secs(body["expires_in"].as_u64().unwrap_or(60));
        let until = Instant::now() + lifetime.saturating_sub(Duration::from_secs(5));
        self.partner_tokens
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(plmn.clone(), (token.to_string(), until));
        Ok(token.to_string())
    }

    /// An access token request of an NF of this PLMN, for producers in
    /// `plmn`, asked of its NRF (TS 33.501 §13.4.1.2.2 step 1).
    pub(crate) async fn token_in(&self, plmn: &PlmnDomain, form: &HashMap<String, String>) -> Result<Answer, SbiError> {
        let mut form = form.clone();
        if let Some(own) = self.config.plmn_list.first() {
            let (name, id) = match own.nid {
                Some(_) => ("requesterSnpnList", json!([own])),
                None => ("requesterPlmn", json!(own)),
            };
            form.entry(name.into()).or_insert_with(|| id.to_string());
        }
        let target = if plmn.nid().is_some() {
            "targetSnpn"
        } else {
            "targetPlmn"
        };
        form.entry(target.into()).or_insert_with(|| plmn.to_json().to_string());
        let mut form: Vec<String> = form.iter().map(|(k, v)| format!("{k}={}", form_encode(v))).collect();
        form.sort();
        self.ask(
            plmn,
            Method::POST,
            corus_sbi::oauth::TOKEN_PATH,
            Some(("application/x-www-form-urlencoded", form.join("&").into_bytes())),
            None,
        )
        .await
    }
}

/// Whether an NF (`profile`), and its `service` if given, admit NFs of
/// `plmn` (TS 29.510 §6.1.6.2.2, §6.1.6.2.3):
///
/// - a PLMN by `allowedPlmns`, which without one is any;
/// - an SNPN by the service's `allowedSnpns`, else the NF's, which without
///   either is none but the NF's own.
pub(crate) fn admits(profile: &Value, service: Option<&Value>, plmn: &PlmnDomain) -> bool {
    let listed = |list: &[Value]| list.iter().any(|p| PlmnDomain::of_json(p).as_ref() == Some(plmn));
    if plmn.nid().is_none() {
        return [Some(profile), service].into_iter().flatten().all(|doc| {
            doc["allowedPlmns"]
                .as_array()
                .is_none_or(|allowed| allowed.is_empty() || listed(allowed))
        });
    }
    let allowed = service
        .and_then(|s| s["allowedSnpns"].as_array())
        .or_else(|| profile["allowedSnpns"].as_array());
    [allowed, profile["snpnList"].as_array()]
        .into_iter()
        .flatten()
        .any(|list| listed(list))
}

/// `profile` with the services it lets NFs of `plmn` use; false if it lets
/// them use nothing.
pub(crate) fn admit(profile: &mut Value, plmn: &PlmnDomain) -> bool {
    let of = profile.clone();
    let mut services = None;
    if let Some(list) = profile.get_mut("nfServices").and_then(Value::as_array_mut) {
        list.retain(|s| admits(&of, Some(s), plmn));
        *services.get_or_insert(0) += list.len();
    }
    if let Some(map) = profile.get_mut("nfServiceList").and_then(Value::as_object_mut) {
        map.retain(|_, s| admits(&of, Some(s), plmn));
        *services.get_or_insert(0) += map.len();
    }
    services.map_or_else(|| admits(&of, None, plmn), |left| left > 0)
}

/// A profile as NFs of another PLMN, `plmn`, see it; false if they do not:
///
/// - only an NF, and its services, that admit the PLMN, and that have an
///   FQDN to reach them by from other PLMNs, which becomes their `fqdn`
///   (TS 29.510 §6.2.6.2.3 NOTE 3); no NRF, SCP or SEPP;
/// - without IP addresses (§5.3.2.2.3), or this PLMN's own SCP domains.
pub(crate) fn view(doc: &mut Value, plmn: &PlmnDomain) -> bool {
    if matches!(doc["nfType"].as_str(), Some("NRF" | "SCP" | "SEPP")) || !admit(doc, plmn) {
        return false;
    }
    let fqdn = doc["interPlmnFqdn"].as_str().map(str::to_string);
    let mut had = false;
    let mut left = 0;
    let keep = |service: &Value| fqdn.is_some() || service["interPlmnFqdn"].is_string();
    if let Some(services) = doc.get_mut("nfServices").and_then(Value::as_array_mut) {
        had = true;
        services.retain(keep);
        services.iter_mut().for_each(outside);
        left += services.len();
    }
    if let Some(services) = doc.get_mut("nfServiceList").and_then(Value::as_object_mut) {
        had = true;
        services.retain(|_, s| keep(s));
        services.values_mut().for_each(outside);
        left += services.len();
    }
    if (had && left == 0) || (!had && fqdn.is_none()) {
        return false;
    }
    if let Some(o) = doc.as_object_mut() {
        for (list, empty) in [("nfServices", json!([])), ("nfServiceList", json!({}))] {
            if o.get(list) == Some(&empty) {
                o.remove(list);
            }
        }
        o.remove("scpDomains");
    }
    outside(doc);
    without_addresses(doc);
    true
}

/// The FQDN for other PLMNs in place of this one's.
fn outside(doc: &mut Value) {
    if let Some(o) = doc.as_object_mut() {
        o.remove("fqdn");
        if let Some(fqdn) = o.remove("interPlmnFqdn") {
            o.insert("fqdn".into(), fqdn);
        }
    }
}

/// Drop the IP addresses of an NF, wherever its profile has them, and what
/// is only for reaching it by them.
fn without_addresses(doc: &mut Value) {
    const INTERFACES: [&str; 2] = ["n2InterfaceAmfInfo", "interfaceUpfInfoList"];
    match doc {
        Value::Object(o) => {
            o.retain(|name, _| {
                let address = ["ipv4", "ipv6"].iter().any(|v| {
                    name.strip_prefix(v).is_some_and(|rest| {
                        rest.starts_with("Address") && !rest.ends_with("Ranges")
                            || rest.starts_with("EndpointAddress")
                            || rest == "Prefixes"
                    })
                });
                !address && !INTERFACES.contains(&name.as_str())
            });
            // Where to send notifications: the URI for other PLMNs.
            if let Some(list) = o
                .get_mut("defaultNotificationSubscriptions")
                .and_then(Value::as_array_mut)
            {
                list.retain_mut(
                    |s| match s.as_object_mut().and_then(|s| s.remove("interPlmnCallbackUri")) {
                        Some(uri) => {
                            s["callbackUri"] = uri;
                            true
                        }
                        None => false,
                    },
                );
                if list.is_empty() {
                    o.remove("defaultNotificationSubscriptions");
                }
            }
            o.values_mut().for_each(without_addresses);
        }
        Value::Array(a) => a.iter_mut().for_each(without_addresses),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whose_request_it_is() {
        let nrf = |plmns: Value| {
            Nrf::new(crate::config::Config {
                plmn_list: serde_json::from_value(plmns).unwrap(),
                ..Default::default()
            })
        };
        let plmn = |mnc: &str| PlmnDomain::new("999", mnc).unwrap();
        let from = |origin: &str| {
            HeaderMap::from_iter([(HeaderName::from_static(ORIGINATING_NETWORK_ID), origin.parse().unwrap())])
        };
        let own = nrf(json!([{ "mcc": "999", "mnc": "70" }]));
        let ask = |h: &HeaderMap, r: &[PlmnDomain]| own.requesting_plmn(h, r).map_err(|e| e.status);
        assert_eq!(ask(&HeaderMap::new(), &[]), Ok(None));
        assert_eq!(ask(&HeaderMap::new(), &[plmn("70")]), Ok(None));
        assert_eq!(ask(&from("999-70"), &[]), Ok(None));
        assert_eq!(ask(&from("999-71"), &[]), Ok(Some(plmn("71"))));
        assert_eq!(ask(&HeaderMap::new(), &[plmn("71")]), Ok(Some(plmn("71"))));
        // Another PLMN's NF that says it is of this one.
        assert_eq!(ask(&from("999-71"), &[plmn("70")]), Err(StatusCode::FORBIDDEN));
        // An NRF that has no PLMNs.
        let any = nrf(json!([]));
        assert_eq!(any.requesting_plmn(&HeaderMap::new(), &[plmn("71")]).unwrap(), None);
        assert_eq!(any.requesting_plmn(&from("999-71"), &[]).unwrap(), Some(plmn("71")));
    }

    #[test]
    fn a_profile_for_another_plmn() {
        let (a, b) = (
            PlmnDomain::new("999", "70").unwrap(),
            PlmnDomain::new("999", "71").unwrap(),
        );
        let doc = json!({
            "nfType": "SMF", "fqdn": "smf.internal.example", "interPlmnFqdn": "smf.5gc.mnc001.mcc001.3gppnetwork.org",
            "ipv4Addresses": ["10.0.0.1"], "scpDomains": ["x"],
            "smfInfo": { "sNssaiSmfInfoList": [], "ueIpv4AddressRanges": 1 },
            "nfServices": [
                { "serviceName": "nsmf-pdusession", "allowedPlmns": [{ "mcc": "999", "mnc": "70" }],
                  "fqdn": "smf.internal.example", "ipEndPoints": [{ "ipv4Address": "10.0.0.1", "port": 8443 }],
                  "defaultNotificationSubscriptions": [{ "callbackUri": "https://10.0.0.1/x" }] },
            ],
        });
        let mut seen = doc.clone();
        assert!(view(&mut seen, &a));
        assert_eq!(seen["fqdn"], "smf.5gc.mnc001.mcc001.3gppnetwork.org");
        let service = &seen["nfServices"][0];
        assert_eq!(service["ipEndPoints"], json!([{ "port": 8443 }]));
        assert!(!seen.to_string().contains("10.0.0.1") && !seen.to_string().contains("internal"));
        assert!(seen["interPlmnFqdn"].is_null() && seen["scpDomains"].is_null());
        // An SNPN only if a list has it, the service's before the NF's.
        let snpn = PlmnDomain::snpn("999", "70", "000007ed9d5").unwrap();
        let allowing = |of_nf: Value, of_service: Value| {
            let mut doc = doc.clone();
            doc["allowedSnpns"] = of_nf;
            doc["nfServices"][0]["allowedSnpns"] = of_service;
            view(&mut doc, &snpn)
        };
        let (it, other) = (
            json!([snpn.to_json()]),
            json!([{ "mcc": "999", "mnc": "70", "nid": "000007ed9d6" }]),
        );
        assert!(!allowing(Value::Null, Value::Null));
        assert!(allowing(it.clone(), Value::Null) && allowing(Value::Null, it.clone()));
        assert!(allowing(other.clone(), it.clone()) && !allowing(it, other));
        // A PLMN the service is not for; an NF that is not for other PLMNs.
        assert!(!view(&mut doc.clone(), &b));
        let mut inside = doc.clone();
        inside.as_object_mut().unwrap().remove("interPlmnFqdn");
        assert!(!view(&mut inside, &a));
        let mut sepp = doc;
        sepp["nfType"] = json!("SEPP");
        assert!(!view(&mut sepp, &a));
    }
}
