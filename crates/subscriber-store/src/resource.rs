//! Resource names of a subscriber's data in the store: subscription data as
//! TS 29.505 names the resources, and policy data (TS 29.519
//! `policy-data/ues/{ueId}/…`) as `policy-` and the TS 29.519 name.
//! IMS subscription data (ADR 0020) is kept as TS 29.562 data types under
//! `ims-` names; the HSS reaches it over Ud, not Nudr.

pub const AUTHENTICATION_SUBSCRIPTION: &str = "authentication-subscription";
pub const AUTHENTICATION_STATUS: &str = "authentication-status";
pub const AM_DATA: &str = "am-data";
pub const SMF_SELECTION_DATA: &str = "smf-selection-subscription-data";
pub const SM_DATA: &str = "sm-data";
pub const SMS_DATA: &str = "sms-data";
pub const SMS_MNG_DATA: &str = "sms-mng-data";
/// What of the UE is to be traced (TS 32.422): `TraceData`, or as a string
/// the ID of the shared data that has it.
pub const TRACE_DATA: &str = "trace-data";
/// Which events of the UE may be monitored, and by whom (`EeProfileData`);
/// without it, any by anyone.
pub const EE_PROFILE_DATA: &str = "ee-profile-data";
/// Which AFs and MTC providers may provision which parameters for the UE
/// (`PpProfileData`); without it, any may.
pub const PP_PROFILE_DATA: &str = "pp-profile-data";
/// The parameters provisioned so, which the UDM writes: `PpData`, and of
/// each AF (the key) `PpDataEntry`.
pub const PP_DATA: &str = "pp-data";
pub const PP_DATA_STORE: &str = "pp-data-store";
/// Which AFs may have the UE's identity translated, and the GPSIs that
/// particular AFs know the UE by (`IdentityData`). Its SUPI and its other
/// GPSIs are not in it: the UDR has those from [`AM_DATA`].
pub const IDENTITY_DATA: &str = "identity-data";
/// Data that subscribers' provisioned data refers to by its ID (TS 29.503
/// `SharedData`), of no one UE: kept as the UE ID [`SHARED_DATA`], keyed by
/// the shared data ID.
pub const SHARED_DATA: &str = "shared-data";
/// The IDs of a group of UEs (`GroupIdentifiers`, without the members), of
/// no one UE: kept as the UE ID [`GROUP_IDENTIFIERS`], keyed by the external
/// group ID. The members have the internal one in their [`AM_DATA`]
/// ([`crate::groups`]).
pub const GROUP_IDENTIFIERS: &str = "group-identifiers";
/// The UE ID of what is kept for any UE, such as event exposure
/// subscriptions; for a group, it is the external group ID.
pub const ANY_UE: &str = "anyUE";
pub const GROUP_PREFIX: &str = "extgroupid-";
/// Context data (TS 29.505 `context-data/…`), which NFs write: the AMF
/// registered for 3GPP access, the SMSF registered for it, the SMF
/// registered for each PDU session
/// (keyed by the PDU session ID), and the UE's event exposure
/// subscriptions, each keyed by its ID, with the AMF subscriptions made for
/// each; and the UE's PEI, with when it changed (`PeiUpdateInfo`).
pub const CONTEXT_AMF_3GPP_ACCESS: &str = "context-amf-3gpp-access";
pub const CONTEXT_SMSF_3GPP_ACCESS: &str = "context-smsf-3gpp-access";
pub const CONTEXT_SMF_REGISTRATION: &str = "context-smf-registration";
pub const CONTEXT_EE_SUBSCRIPTION: &str = "context-ee-subscription";
pub const CONTEXT_EE_AMF_SUBSCRIPTIONS: &str = "context-ee-amf-subscriptions";
pub const CONTEXT_PEI_INFO: &str = "context-pei-info";
/// UE update confirmation data (TS 29.505
/// `ue-update-confirmation-data/…`), which the UDM writes: the state of the
/// latest steering of roaming and UE parameters update sent to the UE.
pub const UE_UPDATE_SOR_DATA: &str = "ue-update-sor-data";
pub const UE_UPDATE_UPU_DATA: &str = "ue-update-upu-data";
pub const POLICY_AM_DATA: &str = "policy-am-data";
pub const POLICY_SM_DATA: &str = "policy-sm-data";
pub const POLICY_UE_POLICY_SET: &str = "policy-ue-policy-set";
/// The IMS subscription: service profiles with their public identities
/// and iFC (TS 29.562 `ImsProfileData`).
pub const IMS_PROFILE_DATA: &str = "ims-profile-data";
/// The IMPIs, and the IMSI, of the IMS subscription (TS 29.562
/// `PrivateIdentities`): the IMPI–IMSI association of TS 23.632 §5.4.0.
pub const IMS_PRIVATE_IDENTITIES: &str = "ims-private-identities";
/// The S-CSCF serving the subscription and the IMPIs registered through it
/// (TS 29.562 `ScscfRegistration`), which the HSS writes.
pub const IMS_SCSCF_REGISTRATION: &str = "ims-scscf-registration";
/// Transparent data an IMS AS keeps through the HSS (TS 29.562
/// `RepositoryData`), keyed by implicit registration set and service
/// indication; the HSS writes it.
pub const IMS_REPOSITORY_DATA: &str = "ims-repository-data";
/// Subscriptions to changes of IMS data (TS 29.562 `ImsSdmSubscription`),
/// keyed by subscription; the HSS writes them.
pub const IMS_SDM_SUBSCRIPTIONS: &str = "ims-sdm-subscriptions";

use corus_sbi_models::{
    AmPolicyData, AuthenticationSubscription, EeProfileData, IdentityData, ImsProfileData, ImsSdmSubscription,
    NudmSdmSharedData, PpProfileData, PrivateIdentities, RepositoryData, ScscfRegistration,
    SessionManagementSubscriptionData, SmPolicyData, SubscriptionDataAccessAndMobilitySubscriptionData,
    SubscriptionDataGroupIdentifiers, SubscriptionDataSmfSelectionSubscriptionData,
    SubscriptionDataSmsManagementSubscriptionData, SubscriptionDataSmsSubscriptionData, TraceDataOrSharedTraceDataId,
    UePolicySet,
};
use serde::de::DeserializeOwned;
use serde_json::Value;

/// The resources the UDR serves to NFs, by store name.
pub const SERVED: &[&str] = &[
    AUTHENTICATION_SUBSCRIPTION,
    AM_DATA,
    SMF_SELECTION_DATA,
    SM_DATA,
    SMS_DATA,
    SMS_MNG_DATA,
    TRACE_DATA,
    EE_PROFILE_DATA,
    IDENTITY_DATA,
    PP_PROFILE_DATA,
    POLICY_AM_DATA,
    POLICY_SM_DATA,
    POLICY_UE_POLICY_SET,
];

/// Check a document against the model this build of corus reads it with.
/// `None` if this build has no model for `resource`; a writer that validates
/// against a newer spec uses this to keep to what the UDR can serve.
pub fn check(resource: &str, doc: &Value) -> Option<Result<(), String>> {
    fn fits<T: DeserializeOwned>(doc: &Value) -> Result<(), String> {
        T::deserialize(doc).map(drop).map_err(|e| e.to_string())
    }
    Some(match resource {
        AUTHENTICATION_SUBSCRIPTION => fits::<AuthenticationSubscription>(doc),
        AM_DATA => fits::<SubscriptionDataAccessAndMobilitySubscriptionData>(doc),
        SMF_SELECTION_DATA => fits::<SubscriptionDataSmfSelectionSubscriptionData>(doc),
        SM_DATA => fits::<Vec<SessionManagementSubscriptionData>>(doc),
        SMS_DATA => fits::<SubscriptionDataSmsSubscriptionData>(doc),
        SMS_MNG_DATA => fits::<SubscriptionDataSmsManagementSubscriptionData>(doc),
        TRACE_DATA => fits::<TraceDataOrSharedTraceDataId>(doc),
        EE_PROFILE_DATA => fits::<EeProfileData>(doc),
        PP_PROFILE_DATA => fits::<PpProfileData>(doc),
        IDENTITY_DATA => fits::<IdentityData>(doc).and_then(|()| {
            match ["supiList", "gpsiList"].iter().find(|list| doc.get(**list).is_some()) {
                Some(list) => Err(format!("{list} is not kept here: a UE's GPSIs are in its am-data")),
                None => Ok(()),
            }
        }),
        SHARED_DATA => fits::<NudmSdmSharedData>(doc),
        GROUP_IDENTIFIERS => fits::<SubscriptionDataGroupIdentifiers>(doc),
        POLICY_AM_DATA => fits::<AmPolicyData>(doc),
        POLICY_SM_DATA => fits::<SmPolicyData>(doc),
        POLICY_UE_POLICY_SET => fits::<UePolicySet>(doc),
        IMS_PROFILE_DATA => fits::<ImsProfileData>(doc),
        IMS_PRIVATE_IDENTITIES => fits::<PrivateIdentities>(doc),
        IMS_SCSCF_REGISTRATION => fits::<ScscfRegistration>(doc),
        IMS_REPOSITORY_DATA => fits::<RepositoryData>(doc),
        IMS_SDM_SUBSCRIPTIONS => fits::<ImsSdmSubscription>(doc),
        _ => return None,
    })
}
