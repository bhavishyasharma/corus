//! Provisioning subscribers directly in the store.
//!
//! TS 29.505 gives no operation for creating authentication data (an
//! operator's provisioning system writes the UDR's store), so this writes the
//! store, checking each resource against its TS 29.505 model.

use corus_sbi_models::{
    AmPolicyData, AuthenticationSubscription, SessionManagementSubscriptionData, SmPolicyData,
    SubscriptionDataAccessAndMobilitySubscriptionData, SubscriptionDataSmfSelectionSubscriptionData, UePolicySet,
};
use serde_json::{Value, json};

use crate::store::{Key, SubscriberStore};

/// A subscriber's credentials for 5G-AKA or EAP-AKA'.
#[derive(Debug, Clone)]
pub struct Credentials {
    /// SUPI, such as `imsi-001010000000001`.
    pub supi: String,
    /// The long-term key K, 32 hex digits.
    pub k: String,
    /// OPc, 32 hex digits.
    pub opc: String,
    /// The authentication management field, 4 hex digits (usually `8000`).
    pub amf: String,
    /// The last SQN used, 12 hex digits.
    pub sqn: String,
    /// Authenticate with EAP-AKA' (TS 33.501 §6.1.3.1) rather than 5G-AKA.
    pub eap_aka_prime: bool,
}

/// Create or replace a subscriber's authentication subscription. Returns
/// whether it was created.
pub async fn add(store: &SubscriberStore, c: &Credentials) -> anyhow::Result<bool> {
    anyhow::ensure!(
        c.supi.starts_with("imsi-") && c.supi.len() > 5 && c.supi[5..].bytes().all(|b| b.is_ascii_digit()),
        "SUPI must be imsi-<digits>"
    );
    for (name, value, len) in [
        ("K", &c.k, 32),
        ("OPc", &c.opc, 32),
        ("AMF", &c.amf, 4),
        ("SQN", &c.sqn, 12),
    ] {
        anyhow::ensure!(
            value.len() == len && value.bytes().all(|b| b.is_ascii_hexdigit()),
            "{name} must be {len} hex digits"
        );
    }
    let doc = json!({
        "authenticationMethod": if c.eap_aka_prime { "EAP_AKA_PRIME" } else { "5G_AKA" },
        "encPermanentKey": c.k.to_ascii_lowercase(),
        "encOpcKey": c.opc.to_ascii_lowercase(),
        "authenticationManagementField": c.amf.to_ascii_lowercase(),
        "algorithmId": "milenage",
        "sequenceNumber": { "sqnScheme": "NON_TIME_BASED", "sqn": c.sqn.to_ascii_lowercase() },
    });
    // Check against the model before storing.
    serde_json::from_value::<AuthenticationSubscription>(doc.clone())?;
    Ok(store
        .put(&Key::new(&c.supi, "authentication-subscription"), doc)
        .await?)
}

/// A subscriber's services: what the UDM returns through Nudm_SDM.
#[derive(Debug, Clone)]
pub struct Profile {
    /// Subscribed S-NSSAIs, as `sst` or `sst:sd` (sd in 6 hex digits). All
    /// are default S-NSSAIs.
    pub slices: Vec<String>,
    /// DNNs subscribed in each slice; the first is the default.
    pub dnns: Vec<String>,
    /// UE-AMBR and Session-AMBR, as TS 29.571 bit rates such as `1 Gbps`,
    /// for both directions.
    pub ue_ambr: String,
    pub session_ambr: String,
    /// 5QI and ARP priority level of the default QoS flow.
    pub five_qi: u8,
    pub arp_priority: u8,
    /// The subscriber's MSISDN (digits, with country code). With one, the
    /// subscriber has SMS over NAS, sending and receiving.
    pub msisdn: Option<String>,
    /// Mobility restrictions (TS 23.501 §5.3.4.1), TACs as 4 or 6 hex
    /// digits: the only TAs where the subscriber may use services (any, if
    /// empty), or those where it may not; the TAs it may not use at all;
    /// the RATs (TS 29.571 `RatType`, such as `EUTRA`) it may not use.
    pub allowed_tacs: Vec<String>,
    pub not_allowed_tacs: Vec<String>,
    pub forbidden_tacs: Vec<String>,
    pub restricted_rats: Vec<String>,
    /// Those of `slices` subject to network slice-specific authentication
    /// and authorization (TS 23.501 §5.15.10): `requiredAuthnAuthz` in
    /// their `additionalSnssaiData` (TS 29.503).
    pub nssaa_slices: Vec<String>,
}

impl Default for Profile {
    fn default() -> Self {
        Profile {
            slices: vec!["1".into()],
            dnns: vec!["internet".into()],
            ue_ambr: "1 Gbps".into(),
            session_ambr: "1 Gbps".into(),
            five_qi: 9,
            arp_priority: 8,
            msisdn: None,
            allowed_tacs: Vec::new(),
            not_allowed_tacs: Vec::new(),
            forbidden_tacs: Vec::new(),
            restricted_rats: Vec::new(),
            nssaa_slices: Vec::new(),
        }
    }
}

/// An S-NSSAI as TS 29.571 JSON, and as the key of SMF selection data
/// (`01` or `01-000001`, TS 29.503 §6.1.6.2.4).
fn slice(spec: &str) -> anyhow::Result<(serde_json::Value, String)> {
    let (sst, sd) = match spec.split_once(':') {
        Some((sst, sd)) => (sst, Some(sd)),
        None => (spec, None),
    };
    let sst: u8 = sst.parse().map_err(|_| anyhow::anyhow!("SST {sst:?} is not 0-255"))?;
    match sd {
        Some(sd) => {
            anyhow::ensure!(
                sd.len() == 6 && sd.bytes().all(|b| b.is_ascii_hexdigit()),
                "SD {sd:?} must be 6 hex digits"
            );
            let sd = sd.to_ascii_lowercase();
            Ok((json!({ "sst": sst, "sd": sd }), format!("{sst:02x}-{sd}")))
        }
        None => Ok((json!({ "sst": sst }), format!("{sst:02x}"))),
    }
}

/// Create or replace a subscriber's access and mobility, SMF selection and
/// session management data.
pub async fn set_profile(store: &SubscriberStore, supi: &str, p: &Profile) -> anyhow::Result<()> {
    anyhow::ensure!(
        !p.slices.is_empty() && !p.dnns.is_empty(),
        "subscribe at least one slice and DNN"
    );
    let slices = p.slices.iter().map(|s| slice(s)).collect::<anyhow::Result<Vec<_>>>()?;
    if let Some(msisdn) = &p.msisdn {
        anyhow::ensure!(
            (5..=15).contains(&msisdn.len()) && msisdn.bytes().all(|b| b.is_ascii_digit()),
            "MSISDN must be 5 to 15 digits"
        );
    }
    let mut am = json!({
        "nssai": { "defaultSingleNssais": slices.iter().map(|(j, _)| j).collect::<Vec<_>>() },
        "subscribedUeAmbr": { "uplink": p.ue_ambr, "downlink": p.ue_ambr },
    });
    if !p.nssaa_slices.is_empty() {
        let mut additional = serde_json::Map::new();
        for spec in &p.nssaa_slices {
            anyhow::ensure!(p.slices.contains(spec), "NSSAA slice {spec:?} is not subscribed");
            let (_, key) = slice(spec)?;
            additional.insert(key, json!({ "requiredAuthnAuthz": true }));
        }
        am["nssai"]["additionalSnssaiData"] = additional.into();
    }
    if let Some(msisdn) = &p.msisdn {
        am["gpsis"] = json!([format!("msisdn-{msisdn}")]);
    }
    for tac in p
        .allowed_tacs
        .iter()
        .chain(&p.not_allowed_tacs)
        .chain(&p.forbidden_tacs)
    {
        anyhow::ensure!(
            matches!(tac.len(), 4 | 6) && tac.bytes().all(|b| b.is_ascii_hexdigit()),
            "TAC {tac:?} must be 4 or 6 hex digits"
        );
    }
    anyhow::ensure!(
        p.allowed_tacs.is_empty() || p.not_allowed_tacs.is_empty(),
        "give allowed or not allowed TACs, not both"
    );
    let areas = |tacs: &[String]| json!([{ "tacs": tacs }]);
    if !p.allowed_tacs.is_empty() {
        am["serviceAreaRestriction"] = json!({ "restrictionType": "ALLOWED_AREAS", "areas": areas(&p.allowed_tacs) });
    } else if !p.not_allowed_tacs.is_empty() {
        am["serviceAreaRestriction"] =
            json!({ "restrictionType": "NOT_ALLOWED_AREAS", "areas": areas(&p.not_allowed_tacs) });
    }
    if !p.forbidden_tacs.is_empty() {
        am["forbiddenAreas"] = areas(&p.forbidden_tacs);
    }
    if !p.restricted_rats.is_empty() {
        am["ratRestrictions"] = json!(p.restricted_rats);
    }
    let dnn_infos: Vec<serde_json::Value> = p
        .dnns
        .iter()
        .enumerate()
        .map(|(i, d)| json!({ "dnn": d, "defaultDnnIndicator": i == 0 }))
        .collect();
    let smf_selection = json!({
        "subscribedSnssaiInfos": slices
            .iter()
            .map(|(_, key)| (key.clone(), json!({ "dnnInfos": dnn_infos })))
            .collect::<serde_json::Map<_, _>>(),
    });
    let dnn_configuration = json!({
        // The SMF holds UEs to these (TS 29.503 PduSessionTypes): every IP
        // type, as the DNN's address pools allow.
        "pduSessionTypes": { "defaultSessionType": "IPV4V6", "allowedSessionTypes": ["IPV4", "IPV6", "IPV4V6"] },
        "sscModes": { "defaultSscMode": "SSC_MODE_1", "allowedSscModes": ["SSC_MODE_1"] },
        "5gQosProfile": {
            "5qi": p.five_qi,
            "arp": { "priorityLevel": p.arp_priority, "preemptCap": "NOT_PREEMPT", "preemptVuln": "PREEMPTABLE" },
        },
        "sessionAmbr": { "uplink": p.session_ambr, "downlink": p.session_ambr },
    });
    let sm: Vec<serde_json::Value> = slices
        .iter()
        .map(|(s, _)| {
            json!({
                "singleNssai": s,
                "dnnConfigurations": p.dnns.iter().map(|d| (d.clone(), dnn_configuration.clone())).collect::<serde_json::Map<_, _>>(),
            })
        })
        .collect();
    // Check against the models before storing.
    serde_json::from_value::<SubscriptionDataAccessAndMobilitySubscriptionData>(am.clone())
        .map_err(|e| anyhow::anyhow!("access and mobility data: {e}"))?;
    serde_json::from_value::<SubscriptionDataSmfSelectionSubscriptionData>(smf_selection.clone())
        .map_err(|e| anyhow::anyhow!("SMF selection data: {e}"))?;
    serde_json::from_value::<Vec<SessionManagementSubscriptionData>>(serde_json::Value::Array(sm.clone()))
        .map_err(|e| anyhow::anyhow!("session management data: {e}"))?;
    store.put(&Key::new(supi, crate::resource::AM_DATA), am).await?;
    store
        .put(&Key::new(supi, crate::resource::SMF_SELECTION_DATA), smf_selection)
        .await?;
    store
        .put(&Key::new(supi, crate::resource::SM_DATA), serde_json::Value::Array(sm))
        .await?;
    // SMS over NAS (TS 29.503 sms-data, sms-mng-data).
    let sms = p.msisdn.is_some();
    store
        .put(
            &Key::new(supi, crate::resource::SMS_DATA),
            json!({ "smsSubscribed": sms }),
        )
        .await?;
    store
        .put(
            &Key::new(supi, crate::resource::SMS_MNG_DATA),
            json!({ "moSmsSubscribed": sms, "mtSmsSubscribed": sms }),
        )
        .await?;
    Ok(())
}

/// Create or replace a subscriber's policy data (TS 29.519): the
/// subscriber categories, for access and mobility, for UE policy, and for
/// each slice and DNN, which the PCF's rules can match.
pub async fn set_policy(
    store: &SubscriberStore,
    supi: &str,
    slices: &[String],
    dnns: &[String],
    categories: &[String],
) -> anyhow::Result<()> {
    anyhow::ensure!(
        categories.iter().all(|c| !c.trim().is_empty()),
        "a subscriber category cannot be empty"
    );
    let slices = slices.iter().map(|s| slice(s)).collect::<anyhow::Result<Vec<_>>>()?;
    let am = json!({ "subscCats": categories });
    let sm = json!({
        "smPolicySnssaiData": slices
            .iter()
            .map(|(snssai, key)| {
                (
                    key.clone(),
                    json!({
                        "snssai": snssai,
                        "smPolicyDnnData": dnns
                            .iter()
                            .map(|d| (d.clone(), json!({ "dnn": d, "subscCats": categories })))
                            .collect::<serde_json::Map<_, _>>(),
                    }),
                )
            })
            .collect::<serde_json::Map<_, _>>(),
    });
    let ue = json!({ "subscCats": categories });
    serde_json::from_value::<AmPolicyData>(am.clone()).map_err(|e| anyhow::anyhow!("AM policy data: {e}"))?;
    serde_json::from_value::<UePolicySet>(ue.clone()).map_err(|e| anyhow::anyhow!("UE policy set: {e}"))?;
    serde_json::from_value::<SmPolicyData>(sm.clone()).map_err(|e| anyhow::anyhow!("SM policy data: {e}"))?;
    store.put(&Key::new(supi, crate::resource::POLICY_AM_DATA), am).await?;
    store.put(&Key::new(supi, crate::resource::POLICY_SM_DATA), sm).await?;
    store
        .put(&Key::new(supi, crate::resource::POLICY_UE_POLICY_SET), ue)
        .await?;
    Ok(())
}

/// A subscriber's authentication subscription, if provisioned.
pub async fn show(store: &SubscriberStore, supi: &str) -> anyhow::Result<Option<Value>> {
    Ok(store.get(&Key::new(supi, "authentication-subscription")).await?)
}

/// A subscriber's provisioned data, by resource.
pub async fn show_all(store: &SubscriberStore, supi: &str) -> anyhow::Result<serde_json::Map<String, Value>> {
    let mut out = serde_json::Map::new();
    for resource in [
        "authentication-subscription",
        crate::resource::AM_DATA,
        crate::resource::SMF_SELECTION_DATA,
        crate::resource::SM_DATA,
        crate::resource::SMS_DATA,
        crate::resource::SMS_MNG_DATA,
        crate::resource::POLICY_AM_DATA,
        crate::resource::POLICY_SM_DATA,
        crate::resource::POLICY_UE_POLICY_SET,
    ] {
        if let Some(doc) = store.get(&Key::new(supi, resource)).await? {
            out.insert(resource.to_string(), doc);
        }
    }
    Ok(out)
}

/// Remove all of a subscriber's data. Returns whether there was any.
pub async fn delete(store: &SubscriberStore, supi: &str) -> anyhow::Result<bool> {
    Ok(store.delete_all(supi).await? > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn creds() -> Credentials {
        Credentials {
            supi: "imsi-001010000000001".into(),
            k: "465B5CE8B199B49FAA5F0A2EE238A6BC".into(),
            opc: "cd63cb71954a9f4e48a5994e37a02baf".into(),
            amf: "8000".into(),
            sqn: "000000000000".into(),
            eap_aka_prime: false,
        }
    }

    #[tokio::test]
    async fn add_show_delete() {
        let store = SubscriberStore::memory();
        assert!(add(&store, &creds()).await.unwrap());
        assert!(!add(&store, &creds()).await.unwrap(), "replaced");
        let doc = show(&store, "imsi-001010000000001").await.unwrap().unwrap();
        assert_eq!(doc["encPermanentKey"], "465b5ce8b199b49faa5f0a2ee238a6bc");
        assert!(delete(&store, "imsi-001010000000001").await.unwrap());
        assert!(show(&store, "imsi-001010000000001").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn policy_data() {
        let store = SubscriberStore::memory();
        let supi = "imsi-001010000000001";
        set_policy(
            &store,
            supi,
            &["1:000001".into()],
            &["internet".into()],
            &["gold".into()],
        )
        .await
        .unwrap();
        let all = show_all(&store, supi).await.unwrap();
        assert_eq!(all["policy-am-data"]["subscCats"], json!(["gold"]));
        let dnn = &all["policy-sm-data"]["smPolicySnssaiData"]["01-000001"];
        assert_eq!(dnn["snssai"], json!({ "sst": 1, "sd": "000001" }));
        assert_eq!(dnn["smPolicyDnnData"]["internet"]["subscCats"], json!(["gold"]));
        assert_eq!(all["policy-ue-policy-set"]["subscCats"], json!(["gold"]));
    }

    #[tokio::test]
    async fn rejects_bad_input() {
        let store = SubscriberStore::memory();
        let mut c = creds();
        c.k = "1234".into();
        assert!(add(&store, &c).await.is_err());
        let mut c = creds();
        c.supi = "001010000000001".into();
        assert!(add(&store, &c).await.is_err());
    }
}
