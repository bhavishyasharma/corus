//! Provisioning subscribers directly in the store.
//!
//! TS 29.505 gives no operation for creating authentication data (an
//! operator's provisioning system writes the UDR's store), so this writes the
//! store, checking each resource against its TS 29.505 model.

use corus_crypto::protection::ProtectionKey;
use corus_sbi_models::{
    AmPolicyData, AuthenticationSubscription, ImsProfileData, PrivateIdentities, SessionManagementSubscriptionData,
    SmPolicyData, SubscriptionDataAccessAndMobilitySubscriptionData, SubscriptionDataSmfSelectionSubscriptionData,
    UePolicySet,
};
use serde_json::{Value, json};

use crate::store::{Key, SubscriberStore};

/// The operator's variant of the authentication functions for a subscriber,
/// which tells the algorithm.
#[derive(Debug, Clone)]
pub enum OperatorCode {
    /// OPc, 32 hex digits: MILENAGE.
    Opc(String),
    /// TOPc, 64 hex digits, and the `algorithmId`, which names the UDM's
    /// parameters: TUAK.
    Topc { topc: String, algorithm: String },
}

/// The `algorithmId` of TUAK with the parameters every UDM has.
pub const TUAK: &str = "tuak";

impl From<&str> for OperatorCode {
    fn from(opc: &str) -> Self {
        OperatorCode::Opc(opc.to_string())
    }
}

impl OperatorCode {
    /// From OPc or TOPc, of which there is to be one, and an `algorithmId`
    /// for TUAK, by default [`TUAK`].
    pub fn new(opc: Option<String>, topc: Option<String>, algorithm: Option<String>) -> anyhow::Result<Self> {
        match (opc, topc, algorithm) {
            (Some(opc), None, None) => Ok(OperatorCode::Opc(opc)),
            (None, Some(topc), algorithm) => Ok(OperatorCode::Topc {
                topc,
                algorithm: algorithm.unwrap_or_else(|| TUAK.to_string()),
            }),
            (Some(_), None, Some(_)) => anyhow::bail!("an algorithm ID is for TOPc (TUAK)"),
            _ => anyhow::bail!("give either OPc (MILENAGE) or TOPc (TUAK)"),
        }
    }
}

/// Whether a string is a SUPI: `imsi-<digits>`, or `nai-<user name>@<realm>`
/// (TS 29.571) with characters that a URI carries as they are.
pub fn is_supi(supi: &str) -> bool {
    use corus_sbi::suci::is_nai_part;
    match supi.split_once('-') {
        Some(("imsi", digits)) => (5..=15).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit()),
        Some(("nai", nai)) => nai.split_once('@').is_some_and(|(user, realm)| {
            is_nai_part(user) && is_nai_part(realm) && !realm.is_empty() && nai.len() <= 253
        }),
        _ => false,
    }
}

/// A subscriber's credentials for 5G-AKA or EAP-AKA'.
#[derive(Debug, Clone)]
pub struct Credentials {
    /// SUPI, such as `imsi-001010000000001` or `nai-alice@example.com`.
    pub supi: String,
    /// The long-term key K, 32 hex digits; or 64, for TUAK only.
    pub k: String,
    /// OPc, for MILENAGE; or TOPc, for TUAK.
    pub opc: OperatorCode,
    /// The authentication management field, 4 hex digits (usually `8000`).
    pub amf: String,
    /// The last SQN used, 12 hex digits.
    pub sqn: String,
    /// Authenticate with EAP-AKA' (TS 33.501 §6.1.3.1) rather than 5G-AKA.
    pub eap_aka_prime: bool,
    /// The subscriber may use AKMA (TS 33.535): the AUSF derives AKMA keys
    /// when it authenticates the UE.
    pub akma: bool,
}

/// Create or replace a subscriber's authentication subscription, with its
/// keys in the clear. Returns whether it was created.
pub async fn add(store: &SubscriberStore, c: &Credentials) -> anyhow::Result<bool> {
    add_with(store, c, None).await
}

/// Like [`add`], with the keys protected, given a key for that.
pub async fn add_with(
    store: &SubscriberStore,
    c: &Credentials,
    protection: Option<&ProtectionKey>,
) -> anyhow::Result<bool> {
    anyhow::ensure!(
        is_supi(&c.supi),
        "SUPI must be imsi-<5 to 15 digits> or nai-<user name>@<realm>"
    );
    let (code, code_key, algorithm) = match &c.opc {
        OperatorCode::Opc(opc) => (("OPc", opc, 32), "encOpcKey", "milenage"),
        OperatorCode::Topc { topc, algorithm } => {
            anyhow::ensure!(
                !algorithm.is_empty() && !algorithm.eq_ignore_ascii_case("milenage"),
                "{algorithm:?} is no algorithm ID for TUAK"
            );
            (("TOPc", topc, 64), "encTopcKey", algorithm.as_str())
        }
    };
    let k_len = if code_key == "encTopcKey" && c.k.len() == 64 {
        64
    } else {
        32
    };
    for (name, value, len) in [("K", &c.k, k_len), code, ("AMF", &c.amf, 4), ("SQN", &c.sqn, 12)] {
        anyhow::ensure!(
            value.len() == len && value.bytes().all(|b| b.is_ascii_hexdigit()),
            "{name} must be {len} hex digits"
        );
    }
    let mut doc = json!({
        "authenticationMethod": if c.eap_aka_prime { "EAP_AKA_PRIME" } else { "5G_AKA" },
        "encPermanentKey": c.k.to_ascii_lowercase(),
        "authenticationManagementField": c.amf.to_ascii_lowercase(),
        "algorithmId": algorithm,
        "sequenceNumber": { "sqnScheme": "NON_TIME_BASED", "sqn": c.sqn.to_ascii_lowercase() },
    });
    doc[code_key] = json!(code.1.to_ascii_lowercase());
    if c.akma {
        doc["akmaAllowed"] = json!(true);
    }
    if let Some(key) = protection {
        crate::protect::protect(&mut doc, &c.supi, key)?;
    }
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
    let trace = store.get(&Key::new(supi, crate::resource::TRACE_DATA)).await?;
    let mut sm = Value::Array(sm);
    set_trace_in(&mut am, trace.as_ref());
    set_trace_in(&mut sm, trace.as_ref());
    // The groups the subscriber is in are not of its profile.
    let old = store.get(&Key::new(supi, crate::resource::AM_DATA)).await?;
    let groups = old.as_ref().map(crate::groups::groups_of).unwrap_or_default();
    crate::groups::set_groups_in(&mut am, &groups);
    crate::groups::set_groups_in(&mut sm, &groups);
    let old_msisdn = msisdn(store, supi).await?;
    store.put(&Key::new(supi, crate::resource::AM_DATA), am).await?;
    if old_msisdn != p.msisdn {
        retarget_tel_impu(store, supi, old_msisdn.as_deref(), p.msisdn.as_deref()).await?;
    }
    store
        .put(&Key::new(supi, crate::resource::SMF_SELECTION_DATA), smf_selection)
        .await?;
    store.put(&Key::new(supi, crate::resource::SM_DATA), sm).await?;
    // SMS over NAS (TS 29.503 sms-data, sms-mng-data).
    let sms = p.msisdn.is_some();
    let mut management = json!({ "moSmsSubscribed": sms, "mtSmsSubscribed": sms });
    set_trace_in(&mut management, trace.as_ref());
    store
        .put(
            &Key::new(supi, crate::resource::SMS_DATA),
            json!({ "smsSubscribed": sms }),
        )
        .await?;
    store
        .put(&Key::new(supi, crate::resource::SMS_MNG_DATA), management)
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

/// A subscriber's IMS subscription (ADR 0020).
///
/// The identities are derived as TS 23.003 §13 does for a UE without an
/// ISIM: the IMPI `<IMSI>@ims.mnc<MNC>.mcc<MCC>.3gppnetwork.org`, a SIP
/// IMPU `sip:<IMPI>`, and a `tel:` IMPU from the MSISDN of the access and
/// mobility data. They form one implicit registration set, with the SIP
/// IMPU as its default.
#[derive(Debug, Clone, Default)]
pub struct Ims {
    /// The home network's MNC, 2 or 3 digits: the IMSI does not tell which.
    pub mnc: String,
    /// The shared iFC sets the S-CSCF applies (TS 29.562 `Ifcs`
    /// `cscfFilterSetIdList`). The S-CSCF holds their content, so
    /// subscribers share a few profiles rather than each carrying iFC.
    pub ifc_sets: Vec<u64>,
    /// More public identities in the set (`sip:` or `tel:` URIs).
    pub impus: Vec<String>,
    /// How many registrations the subscription allows at once.
    pub max_simultaneous_registrations: Option<u32>,
}

/// The identities TS 23.003 §13.3 and §13.4B derive from an IMSI: the IMPI
/// and the SIP IMPU.
pub fn derived_identities(supi: &str, mnc: &str) -> anyhow::Result<(String, String)> {
    let imsi = supi
        .strip_prefix("imsi-")
        .filter(|i| (6..=15).contains(&i.len()) && i.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| anyhow::anyhow!("SUPI must be imsi-<digits>"))?;
    anyhow::ensure!(
        matches!(mnc.len(), 2 | 3) && mnc.bytes().all(|b| b.is_ascii_digit()),
        "MNC must be 2 or 3 digits"
    );
    anyhow::ensure!(imsi[3..].starts_with(mnc), "IMSI {imsi} is not of MNC {mnc}");
    let impi = format!("{imsi}@ims.mnc{mnc:0>3}.mcc{}.3gppnetwork.org", &imsi[..3]);
    let impu = format!("sip:{impi}");
    Ok((impi, impu))
}

fn tel_impu(msisdn: &str) -> String {
    format!("tel:+{msisdn}")
}

/// The MSISDN of a subscriber's access and mobility data, if any.
async fn msisdn(store: &SubscriberStore, supi: &str) -> anyhow::Result<Option<String>> {
    let am = store.get(&Key::new(supi, crate::resource::AM_DATA)).await?;
    Ok(am.and_then(|am| {
        am["gpsis"]
            .as_array()?
            .iter()
            .find_map(|g| g.as_str()?.strip_prefix("msisdn-").map(str::to_owned))
    }))
}

/// Create or replace a subscriber's IMS subscription: its profile and its
/// private identities.
pub async fn set_ims(store: &SubscriberStore, supi: &str, ims: &Ims) -> anyhow::Result<()> {
    let (impi, sip_impu) = derived_identities(supi, &ims.mnc)?;
    let mut impus = vec![sip_impu];
    if let Some(msisdn) = msisdn(store, supi).await? {
        impus.push(tel_impu(&msisdn));
    }
    for impu in &ims.impus {
        anyhow::ensure!(
            impu.starts_with("sip:") || impu.starts_with("tel:+"),
            "IMPU {impu:?} must be a sip: or global tel: URI"
        );
        if !impus.contains(impu) {
            impus.push(impu.clone());
        }
    }
    for impu in &impus {
        if let Some(other) = store.ue_ids_with_impu(impu).await?.into_iter().find(|u| u != supi) {
            anyhow::bail!("IMPU {impu} belongs to {other}");
        }
    }
    let identifiers: Vec<Value> = impus
        .iter()
        .enumerate()
        .map(|(i, impu)| {
            json!({ "publicIdentity": {
                "imsPublicId": impu,
                "identityType": "DISTINCT_IMPU",
                "irsIsDefault": i == 0,
            }})
        })
        .collect();
    let mut service_profile = json!({ "publicIdentifierList": identifiers });
    if !ims.ifc_sets.is_empty() {
        service_profile["ifcs"] = json!({ "cscfFilterSetIdList": ims.ifc_sets });
    }
    let mut profile = json!({ "imsServiceProfiles": [service_profile] });
    if let Some(max) = ims.max_simultaneous_registrations {
        profile["maxAllowedSimulReg"] = json!(max);
    }
    let private = json!({ "privateIdentities": [
        { "privateIdentity": impi, "privateIdentityType": "IMPI" },
        { "privateIdentity": &supi["imsi-".len()..], "privateIdentityType": "IMSI" },
    ]});
    // Check against the models before storing.
    serde_json::from_value::<ImsProfileData>(profile.clone()).map_err(|e| anyhow::anyhow!("IMS profile: {e}"))?;
    serde_json::from_value::<PrivateIdentities>(private.clone())
        .map_err(|e| anyhow::anyhow!("IMS private identities: {e}"))?;
    store
        .put(&Key::new(supi, crate::resource::IMS_PROFILE_DATA), profile)
        .await?;
    store
        .put(&Key::new(supi, crate::resource::IMS_PRIVATE_IDENTITIES), private)
        .await?;
    Ok(())
}

/// Remove a subscriber's IMS subscription. Returns whether there was one.
pub async fn delete_ims(store: &SubscriberStore, supi: &str) -> anyhow::Result<bool> {
    let profile = store.delete(&Key::new(supi, crate::resource::IMS_PROFILE_DATA)).await?;
    let private = store
        .delete(&Key::new(supi, crate::resource::IMS_PRIVATE_IDENTITIES))
        .await?;
    // The run-time data of the subscription goes with it.
    for (key, _) in store.all(supi).await? {
        if [
            crate::resource::IMS_SCSCF_REGISTRATION,
            crate::resource::IMS_REPOSITORY_DATA,
            crate::resource::IMS_SDM_SUBSCRIPTIONS,
        ]
        .contains(&key.resource.as_ref())
        {
            store.delete(&key).await?;
        }
    }
    Ok(profile || private)
}

/// Keep the IMS profile's `tel:` IMPU on the MSISDN, which is stored once,
/// in the access and mobility data.
async fn retarget_tel_impu(
    store: &SubscriberStore,
    supi: &str,
    old: Option<&str>,
    new: Option<&str>,
) -> anyhow::Result<()> {
    let (old, new) = (old.map(tel_impu), new.map(tel_impu));
    store
        .update(&Key::new(supi, crate::resource::IMS_PROFILE_DATA), |mut doc| {
            if let Some(profiles) = doc["imsServiceProfiles"].as_array_mut() {
                for profile in profiles {
                    let Some(list) = profile["publicIdentifierList"].as_array_mut() else {
                        continue;
                    };
                    let at = |l: &Vec<Value>, impu: &Option<String>| {
                        l.iter().position(|i| {
                            impu.is_some() && i["publicIdentity"]["imsPublicId"].as_str() == impu.as_deref()
                        })
                    };
                    match (at(list, &old), &new) {
                        (Some(i), Some(new)) => list[i]["publicIdentity"]["imsPublicId"] = json!(new),
                        (Some(i), None) => {
                            list.remove(i);
                        }
                        // The first profile gains the new number.
                        (None, Some(new)) if at(list, &Some(new.clone())).is_none() => {
                            list.push(json!({ "publicIdentity": {
                                "imsPublicId": new, "identityType": "DISTINCT_IMPU", "irsIsDefault": false,
                            }}));
                            break;
                        }
                        _ => {}
                    }
                }
            }
            Ok(doc)
        })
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
        crate::resource::IMS_PROFILE_DATA,
        crate::resource::IMS_PRIVATE_IDENTITIES,
    ] {
        if let Some(doc) = store.get(&Key::new(supi, resource)).await? {
            out.insert(resource.to_string(), doc);
        }
    }
    Ok(out)
}

/// Have a subscriber traced (TS 32.422, signalling-based activation): as
/// `TraceData` says, or as a string the shared data of that ID; or no
/// longer. It is in the trace data, and the same in the access and mobility,
/// session management and SMS management data (TS 29.503 §5.2.2.2.13).
pub async fn set_trace(store: &SubscriberStore, supi: &str, trace: Option<Value>) -> anyhow::Result<()> {
    use crate::resource::{AM_DATA, SM_DATA, SMS_MNG_DATA, TRACE_DATA};
    if let Some(trace) = &trace
        && let Some(Err(e)) = crate::resource::check(TRACE_DATA, trace)
    {
        anyhow::bail!("trace data: {e}");
    }
    for resource in [AM_DATA, SM_DATA, SMS_MNG_DATA] {
        store
            .update(&Key::new(supi, resource), |mut doc| {
                set_trace_in(&mut doc, trace.as_ref());
                Ok(doc)
            })
            .await?;
    }
    let key = Key::new(supi, TRACE_DATA);
    match trace {
        Some(trace) => drop(store.put(&key, trace).await?),
        None => drop(store.delete(&key).await?),
    }
    Ok(())
}

/// Put the trace data, or the reference to it, in a data set: in each entry
/// of session management data.
fn set_trace_in(doc: &mut Value, trace: Option<&Value>) {
    let objects = match doc {
        Value::Array(entries) => entries.iter_mut().collect(),
        one => vec![one],
    };
    for object in objects.into_iter().filter_map(Value::as_object_mut) {
        object.remove("traceData");
        object.remove("sharedTraceDataId");
        match trace {
            Some(id @ Value::String(_)) => object.insert("sharedTraceDataId".into(), id.clone()),
            Some(data) => object.insert("traceData".into(), data.clone()),
            None => None,
        };
    }
}

/// Create or replace shared data (TS 29.503 `SharedData`), which
/// subscribers' data refers to by its `sharedDataId`. Returns its ID, and
/// whether it was created.
pub async fn set_shared_data(store: &SubscriberStore, doc: Value) -> anyhow::Result<(String, bool)> {
    if let Some(Err(e)) = crate::resource::check(crate::resource::SHARED_DATA, &doc) {
        anyhow::bail!("shared data: {e}");
    }
    let id = doc["sharedDataId"].as_str().unwrap_or_default().to_string();
    // IDs are asked for as a comma-separated list.
    anyhow::ensure!(!id.contains(','), "a shared data ID cannot have a comma");
    let created = store.put(&Key::shared_data(&id), doc).await?;
    Ok((id, created))
}

/// All shared data, in the order of the IDs.
pub async fn shared_data(store: &SubscriberStore) -> anyhow::Result<Vec<Value>> {
    let all = store.all(crate::resource::SHARED_DATA).await?;
    Ok(all.into_iter().map(|(_, doc)| doc).collect())
}

/// Remove shared data. Returns whether there was any. Subscribers' data
/// that refers to it is left as it is.
pub async fn delete_shared_data(store: &SubscriberStore, id: &str) -> anyhow::Result<bool> {
    Ok(store.delete(&Key::shared_data(id)).await?)
}

/// Remove all of a subscriber's data. Returns whether there was any.
pub async fn delete(store: &SubscriberStore, supi: &str) -> anyhow::Result<bool> {
    Ok(store.delete_all(supi).await? > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn trace_data_is_the_same_in_every_data_set() {
        use crate::resource::{AM_DATA, SM_DATA, SMS_MNG_DATA, TRACE_DATA};
        let store = SubscriberStore::memory();
        let supi = "imsi-001010000000001";
        let profile = Profile::default();
        set_profile(&store, supi, &profile).await.unwrap();
        let get = |resource: &'static str| {
            let store = store.clone();
            async move { store.get(&Key::new(supi, resource)).await.unwrap().unwrap_or_default() }
        };
        let trace =
            json!({ "traceRef": "00101-00000A", "traceDepth": "MINIMUM", "neTypeList": "0800", "eventList": "01" });
        set_trace(&store, supi, Some(trace.clone())).await.unwrap();
        // Another profile leaves it as it is.
        for _ in 0..2 {
            assert_eq!(get(TRACE_DATA).await, trace);
            assert_eq!(get(AM_DATA).await["traceData"], trace);
            assert_eq!(get(SM_DATA).await[0]["traceData"], trace);
            assert_eq!(get(SMS_MNG_DATA).await["traceData"], trace);
            set_profile(&store, supi, &profile).await.unwrap();
        }
        set_trace(&store, supi, Some(json!("00101-trace"))).await.unwrap();
        let am = get(AM_DATA).await;
        assert_eq!(am["sharedTraceDataId"], "00101-trace");
        assert!(am.get("traceData").is_none());
        assert!(set_trace(&store, supi, Some(json!({ "traceRef": "x" }))).await.is_err());
        set_trace(&store, supi, None).await.unwrap();
        assert_eq!(get(TRACE_DATA).await, Value::Null);
        assert!(get(SM_DATA).await[0].get("sharedTraceDataId").is_none());
    }

    fn creds() -> Credentials {
        Credentials {
            supi: "imsi-001010000000001".into(),
            k: "465B5CE8B199B49FAA5F0A2EE238A6BC".into(),
            opc: "cd63cb71954a9f4e48a5994e37a02baf".into(),
            amf: "8000".into(),
            sqn: "000000000000".into(),
            eap_aka_prime: false,
            akma: false,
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

    fn profile(msisdn: Option<&str>) -> Profile {
        Profile {
            msisdn: msisdn.map(str::to_owned),
            ..Profile::default()
        }
    }

    #[tokio::test]
    async fn ims_identities_are_derived_and_found() {
        let store = SubscriberStore::memory();
        let supi = "imsi-001010000000001";
        set_profile(&store, supi, &profile(Some("15551230001"))).await.unwrap();
        let ims = Ims {
            mnc: "01".into(),
            ifc_sets: vec![1, 7],
            impus: vec!["sip:alice@ims.example.com".into()],
            max_simultaneous_registrations: Some(2),
        };
        set_ims(&store, supi, &ims).await.unwrap();

        let all = show_all(&store, supi).await.unwrap();
        let ids = &all["ims-profile-data"]["imsServiceProfiles"][0]["publicIdentifierList"];
        let impi = "001010000000001@ims.mnc001.mcc001.3gppnetwork.org";
        assert_eq!(ids[0]["publicIdentity"]["imsPublicId"], format!("sip:{impi}"));
        assert_eq!(ids[0]["publicIdentity"]["irsIsDefault"], true);
        assert_eq!(ids[1]["publicIdentity"]["imsPublicId"], "tel:+15551230001");
        assert_eq!(ids[2]["publicIdentity"]["imsPublicId"], "sip:alice@ims.example.com");
        assert_eq!(
            all["ims-profile-data"]["imsServiceProfiles"][0]["ifcs"],
            json!({ "cscfFilterSetIdList": [1, 7] })
        );
        assert_eq!(
            all["ims-private-identities"]["privateIdentities"][1]["privateIdentity"],
            "001010000000001"
        );

        assert_eq!(store.ue_ids_with_impi(impi).await.unwrap(), vec![supi]);
        assert_eq!(store.ue_ids_with_impu("tel:+15551230001").await.unwrap(), vec![supi]);
        assert!(store.ue_ids_with_impu("001010000000001").await.unwrap().is_empty());

        // The MSISDN is stored once; the tel: IMPU follows it.
        set_profile(&store, supi, &profile(Some("15551230002"))).await.unwrap();
        assert!(store.ue_ids_with_impu("tel:+15551230001").await.unwrap().is_empty());
        assert_eq!(store.ue_ids_with_impu("tel:+15551230002").await.unwrap(), vec![supi]);
        set_profile(&store, supi, &profile(None)).await.unwrap();
        assert!(store.ue_ids_with_impu("tel:+15551230002").await.unwrap().is_empty());

        // An IMPU belongs to one subscriber.
        let other = "imsi-001010000000002";
        let taken = Ims {
            impus: vec!["sip:alice@ims.example.com".into()],
            ..ims.clone()
        };
        assert!(set_ims(&store, other, &taken).await.is_err());

        assert!(delete_ims(&store, supi).await.unwrap());
        assert!(store.ue_ids_with_impi(impi).await.unwrap().is_empty());
    }

    #[test]
    fn identities_follow_ts_23_003() {
        assert_eq!(
            derived_identities("imsi-310410123456789", "410").unwrap().0,
            "310410123456789@ims.mnc410.mcc310.3gppnetwork.org"
        );
        assert!(derived_identities("imsi-310410123456789", "01").is_err(), "wrong MNC");
        assert!(derived_identities("310410123456789", "410").is_err());
    }

    #[tokio::test]
    async fn shared_data_is_no_subscriber() {
        let store = SubscriberStore::memory();
        let doc = json!({ "sharedDataId": "00101-gold", "sharedAmData": { "rfspIndex": 3 } });
        let set = set_shared_data(&store, doc.clone()).await.unwrap();
        assert_eq!(set, ("00101-gold".to_string(), true));
        assert_eq!(shared_data(&store).await.unwrap(), [doc]);
        add(&store, &creds()).await.unwrap();
        assert_eq!(store.ue_ids("", None, 10).await.unwrap(), [creds().supi]);
        for bad in ["gold", "00101-a,b"] {
            let doc = json!({ "sharedDataId": bad });
            assert!(set_shared_data(&store, doc).await.is_err(), "{bad}");
        }
        assert!(delete_shared_data(&store, "00101-gold").await.unwrap());
        assert!(!delete_shared_data(&store, "00101-gold").await.unwrap());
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
        for bad in ["nai-alice", "nai-a@", "nai-a/b@example.com", "nai-a@b@c", "imsi-1"] {
            c.supi = bad.into();
            assert!(add(&store, &c).await.is_err(), "{bad}");
        }
        // 256 bits of K are for TUAK.
        let mut c = creds();
        c.k = "2b".repeat(32);
        assert!(add(&store, &c).await.is_err());
    }

    #[tokio::test]
    async fn tuak_credentials() {
        let store = SubscriberStore::memory();
        let supi = "nai-alice@example.com";
        let key = ProtectionKey::new("k1", &[7; 32]).unwrap();
        for k in ["2B".repeat(16), "2B".repeat(32)] {
            let c = Credentials {
                supi: supi.into(),
                k: k.clone(),
                opc: OperatorCode::new(None, Some("5C".repeat(32)), None).unwrap(),
                ..creds()
            };
            add(&store, &c).await.unwrap();
            let doc = show(&store, supi).await.unwrap().unwrap();
            assert_eq!(doc["algorithmId"], TUAK);
            assert_eq!(doc["encPermanentKey"], k.to_lowercase());
            assert_eq!(doc["encTopcKey"], "5c".repeat(32));
            assert!(doc.get("encOpcKey").is_none());

            add_with(&store, &c, Some(&key)).await.unwrap();
            let doc = show(&store, supi).await.unwrap().unwrap();
            let topc = key.open(supi, "encTopcKey", doc["encTopcKey"].as_str().unwrap());
            assert_eq!(topc.unwrap(), [0x5c; 32]);
        }
        let new = |opc: Option<&str>, topc: Option<&str>, id: Option<&str>| {
            OperatorCode::new(opc.map(Into::into), topc.map(Into::into), id.map(Into::into))
        };
        assert!(new(None, None, None).is_err());
        assert!(new(Some("1"), Some("1"), None).is_err());
        assert!(new(Some("1"), None, Some("tuak-2")).is_err());
        let c = Credentials {
            opc: new(None, Some(&"5c".repeat(32)), Some("milenage")).unwrap(),
            ..creds()
        };
        assert!(add(&store, &c).await.is_err());
    }
}
