//! Resource names of subscription data in the store, as TS 29.505 names the
//! resources.

pub const AUTHENTICATION_SUBSCRIPTION: &str = "authentication-subscription";
pub const AUTHENTICATION_STATUS: &str = "authentication-status";
pub const AM_DATA: &str = "am-data";
pub const SMF_SELECTION_DATA: &str = "smf-selection-subscription-data";
pub const SM_DATA: &str = "sm-data";

use corus_sbi_models::{
    AuthenticationSubscription, SessionManagementSubscriptionData, SubscriptionDataAccessAndMobilitySubscriptionData,
    SubscriptionDataSmfSelectionSubscriptionData,
};
use serde::de::DeserializeOwned;
use serde_json::Value;

/// The resources the UDR serves to NFs, by store name.
pub const SERVED: &[&str] = &[AUTHENTICATION_SUBSCRIPTION, AM_DATA, SMF_SELECTION_DATA, SM_DATA];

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
        _ => return None,
    })
}
