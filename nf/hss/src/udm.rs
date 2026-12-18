//! The UDM, for the HSS (NU1, TS 23.632 §6.2). The identifier towards the
//! UDM is the subscriber's IMSI-based SUPI (TS 23.632 §4.4).

use corus_sbi::client::ClientError;
use corus_sbi::{Cause, SbiError};
use http::StatusCode;
use serde_json::{Value, json};

use crate::Hss;

/// The most vectors the UDM gives for one request (TS 29.503
/// `NumOfRequestedVectors`).
pub const MAX_VECTORS: u64 = 5;

/// `Nudm_UEAU` GetHssAv for IMS AKA (TS 29.503 §5.4.2.4): `count` vectors,
/// after resynchronisation with the UE's `(RAND, AUTS)` if given. Each
/// vector is the UDM's `AvImsGbaEapAka`.
pub async fn ims_aka_vectors(
    hss: &Hss,
    supi: &str,
    count: u64,
    resync: Option<(String, String)>,
) -> Result<Vec<Value>, SbiError> {
    let root = hss.udm_api_root().await?;
    let url = format!("{root}/nudm-ueau/v1/{supi}/hss-security-information/IMS_AKA/generate-av");
    let mut request = json!({
        "hssAuthType": "IMS_AKA",
        "numOfRequestedVectors": count.clamp(1, MAX_VECTORS),
    });
    if let Some((rand, auts)) = resync {
        request["resynchronizationInfo"] = json!({ "rand": rand, "auts": auts });
    }
    match hss.client.post::<_, Value>(&url, &request).await {
        Ok(response) => {
            let vectors = response
                .body
                .and_then(|b| b["hssAuthenticationVectors"].as_array().cloned())
                .unwrap_or_default();
            if vectors.is_empty() {
                return Err(SbiError::new(Cause::SystemFailure, "the UDM returned no vectors"));
            }
            Ok(vectors)
        }
        // The UDM's answer for the subscriber (unknown, or AUTS rejected) is
        // the HSS's answer too.
        Err(ClientError::Problem(p)) if matches!(p.status, StatusCode::NOT_FOUND | StatusCode::FORBIDDEN) => Err(p),
        Err(e) => {
            tracing::error!(%supi, error = %e, "GetHssAv failed");
            Err(SbiError::new(Cause::SystemFailure, "the UDM could not give vectors"))
        }
    }
}

/// `Nudm_UECM` P-CSCF-RestorationTrigger (TS 29.503 §5.3.2.8; TS 23.380
/// §5.8.4.2 steps 1-5): the UDM tells the SMFs of the UE's IMS sessions,
/// or its AMF. An error if none of them takes it: the UDM's answer (404
/// `CONTEXT_NOT_FOUND`) passed on.
pub async fn restore_pcscf(hss: &Hss, supi: &str) -> Result<(), SbiError> {
    let root = hss.udm_service_root("nudm-uecm").await?;
    let url = format!("{root}/nudm-uecm/v1/restore-pcscf");
    match hss.client.post::<_, Value>(&url, &json!({ "supi": supi })).await {
        Ok(_) => Ok(()),
        Err(ClientError::Problem(p)) if p.status == StatusCode::NOT_FOUND => Err(p),
        Err(e) => {
            tracing::error!(%supi, error = %e, "P-CSCF-RestorationTrigger failed");
            Err(SbiError::new(
                Cause::SystemFailure,
                "the UDM could not trigger P-CSCF restoration",
            ))
        }
    }
}
