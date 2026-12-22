//! The `Naanf_AKMA` service (TS 29.535 §4.2.2, TS 33.535 §6.1, §6.2.1,
//! §6.6).
//!
//! - `register-anchorkey`: the AUSF stores a UE's K_AKMA and A-KID; they
//!   replace any earlier ones of the SUPI (TS 33.535 §6.1 NOTE 1a).
//! - `retrieve-applicationkey`: an AF gives an A-KID and its AF_ID, and
//!   gets K_AF with its expiry, and the SUPI unless it asked anonymously.
//!   An AF that the operator's policy does not list is refused; an A-KID
//!   this AAnF does not hold is 403 `K_AKMA_NOT_PRESENT`.
//! - `remove-context`: forget a SUPI's AKMA context, or 404
//!   `AKMA_CONTEXT_NOT_FOUND`.
//!
//! Keys travel as hexadecimal strings. AF_ID is the AF's FQDN followed by
//! the octets of its Ua* security protocol identifier (TS 33.535 Annex
//! A.4), each octet a character of the `afId` string.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use corus_crypto::akma;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{AkmaAfKeyRequest, AkmaKeyInfo, CtxRemove};
use http::StatusCode;
use serde_json::json;

use crate::Aanf;

/// API name and version in request paths.
pub const BASE_PATH: &str = "/naanf-akma/v1";

/// A UE's AKMA context.
#[derive(Debug, Clone)]
struct Context {
    a_kid: String,
    kakma: [u8; 32],
}

/// The AKMA contexts, by SUPI, and the SUPI of each A-KID.
#[derive(Debug, Default)]
pub struct Contexts(Mutex<Inner>);

#[derive(Debug, Default)]
struct Inner {
    by_supi: HashMap<String, Context>,
    supi_of: HashMap<String, String>,
}

impl Contexts {
    fn store(&self, supi: &str, context: Context) {
        let mut inner = self.0.lock().unwrap();
        if let Some(old) = inner.by_supi.remove(supi) {
            inner.supi_of.remove(&old.a_kid);
        }
        inner.supi_of.insert(context.a_kid.clone(), supi.to_string());
        inner.by_supi.insert(supi.to_string(), context);
    }

    fn by_a_kid(&self, a_kid: &str) -> Option<(String, Context)> {
        let inner = self.0.lock().unwrap();
        let supi = inner.supi_of.get(a_kid)?;
        Some((supi.clone(), inner.by_supi.get(supi)?.clone()))
    }

    fn remove(&self, supi: &str) -> bool {
        let mut inner = self.0.lock().unwrap();
        match inner.by_supi.remove(supi) {
            Some(context) => {
                inner.supi_of.remove(&context.a_kid);
                true
            }
            None => false,
        }
    }
}

pub fn router(aanf: Arc<Aanf>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/register-anchorkey"), post(register))
        .route(&format!("{BASE_PATH}/retrieve-applicationkey"), post(application_key))
        .route(&format!("{BASE_PATH}/remove-context"), post(remove))
        .with_state(aanf)
}

/// `POST /register-anchorkey` (TS 29.535 §4.2.2.2).
async fn register(State(aanf): State<Arc<Aanf>>, Json(info): Json<AkmaKeyInfo>) -> Result<Response, SbiError> {
    let Some(supi) = info.supi.as_ref().map(|s| s.to_string()) else {
        // Without AKMA_GPSI_Support, the SUPI is mandatory.
        return Err(SbiError::new(Cause::MandatoryIeMissing, "no SUPI").with_invalid_param("/supi", "missing"));
    };
    let Some(kakma) = hex::decode(&info.k_akma)
        .ok()
        .and_then(|k| <[u8; 32]>::try_from(k).ok())
    else {
        return Err(
            SbiError::new(Cause::MandatoryIeIncorrect, "K_AKMA is not 256 bits in hexadecimal")
                .with_invalid_param("/kAkma", "not 64 hexadecimal digits"),
        );
    };
    let a_kid = info.a_k_id.0.clone();
    if !a_kid.contains('@') {
        return Err(SbiError::new(Cause::MandatoryIeIncorrect, "the A-KID is not an NAI")
            .with_invalid_param("/aKId", "not username@realm"));
    }
    aanf.contexts.store(
        &supi,
        Context {
            a_kid: a_kid.clone(),
            kakma,
        },
    );
    tracing::info!(%supi, %a_kid, "AKMA anchor key registered");
    Ok((StatusCode::OK, Json(info)).into_response())
}

/// `POST /retrieve-applicationkey` (TS 29.535 §4.2.2.3, TS 33.535 §6.2).
async fn application_key(
    State(aanf): State<Arc<Aanf>>,
    Json(request): Json<AkmaAfKeyRequest>,
) -> Result<Response, SbiError> {
    let af_id = request.af_id.to_string();
    // The FQDN: what precedes the Ua* security protocol identifier.
    let fqdn: String = af_id.chars().take_while(|c| c.is_ascii_graphic()).collect();
    if fqdn.is_empty() || fqdn.len() == af_id.len() {
        return Err(
            SbiError::new(Cause::MandatoryIeIncorrect, "afId is not an FQDN and a Ua* protocol")
                .with_invalid_param("/afId", "FQDN followed by a Ua* security protocol identifier"),
        );
    }
    let policy = &aanf.config.policy;
    if !policy.afs.is_empty() && !policy.afs.iter().any(|a| a.eq_ignore_ascii_case(&fqdn)) {
        tracing::warn!(
            af = fqdn,
            "an AF the policy does not allow asked for an application key"
        );
        return Err(SbiError::without_cause(
            StatusCode::FORBIDDEN,
            "the AF is not allowed AKMA",
        ));
    }
    let a_kid = request.a_k_id.0.as_str();
    let Some((supi, context)) = aanf.contexts.by_a_kid(a_kid) else {
        return Err(SbiError::new(
            Cause::Other(StatusCode::FORBIDDEN, "K_AKMA_NOT_PRESENT".into()),
            "no K_AKMA for the A-KID",
        ));
    };
    let kaf = akma::kaf(&context.kakma, af_id.as_bytes());
    let expiry = chrono::Utc::now() + chrono::Duration::seconds(policy.kaf_lifetime.into());
    let mut data = json!({
        "kaf": hex::encode(kaf),
        "expiry": expiry.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    });
    if request.anon_ind != Some(true) {
        data["supi"] = json!(supi);
    }
    tracing::info!(%supi, af = fqdn, "AKMA application key derived");
    Ok((StatusCode::OK, Json(data)).into_response())
}

/// `POST /remove-context` (TS 29.535 §4.2.2.4).
async fn remove(State(aanf): State<Arc<Aanf>>, Json(request): Json<CtxRemove>) -> Result<StatusCode, SbiError> {
    let Some(supi) = request.supi.as_ref().map(|s| s.to_string()) else {
        return Err(SbiError::new(Cause::MandatoryIeMissing, "no SUPI").with_invalid_param("/supi", "missing"));
    };
    if aanf.contexts.remove(&supi) {
        tracing::info!(%supi, "AKMA context removed");
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "AKMA_CONTEXT_NOT_FOUND".into()),
            "no AKMA context for the SUPI",
        ))
    }
}
