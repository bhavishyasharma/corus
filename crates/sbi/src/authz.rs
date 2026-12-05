//! Static authorization (TS 33.501 §13.3.0): without access tokens, "the
//! NF Service Producer shall check authorization of the NF Service Consumer
//! based on its local policy". The policy here: a service's consumers are
//! the NF types TS 23.502 §5.2 names as its known or example consumers.
//!
//! - A producer refuses a request to one of its services whose client
//!   certificate names none of them (403). An SCP's requests pass: they may
//!   be other NFs' it forwards, authenticated hop by hop (§13.3.2.2).
//! - Its NF profile lists them as each service's `allowedNfTypes` (TS
//!   29.510 §6.1.6.2.3), so the NRF lets only them discover it (§13.3.1.3).
//! - In cleartext nothing is checked: NDS/IP or physical security
//!   authenticates (§13.1).
//! - A service not listed has no restriction: the UDSF's, which "Any NF"
//!   uses, and those corus does not serve.

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::StatusCode;

use crate::SbiError;
use crate::server::ClientIdentity;

/// The NF types that may consume each service, by service name (TS 29.510
/// `ServiceName`).
const CONSUMERS: &[(&str, &[&str])] = &[
    // TS 23.502 table 5.2.2.1-1 (the AMF's).
    (
        "namf-comm",
        &["AMF", "SMF", "SMSF", "PCF", "NEF", "UDM", "LMF", "CBCF", "TSCTSF"],
    ),
    ("namf-evts", &["NEF", "SMF", "UDM", "NWDAF", "LMF", "GMLC", "TSCTSF"]),
    // Table 5.2.3.1-1 (the UDM's).
    (
        "nudm-sdm",
        &["AMF", "SMF", "SMSF", "NEF", "5G_DDNMF", "TSCTSF", "NWDAF", "GMLC"],
    ),
    (
        "nudm-uecm",
        &["AMF", "SMF", "SMSF", "NEF", "GMLC", "NWDAF", "TSCTSF", "SMS_GMSC"],
    ),
    ("nudm-ueau", &["AUSF"]),
    ("nudm-ee", &["NEF", "NWDAF", "SMS_GMSC"]),
    // Table 5.2.5.1-1 (the PCF's).
    ("npcf-am-policy-control", &["AMF"]),
    ("npcf-smpolicycontrol", &["SMF"]),
    ("npcf-policyauthorization", &["AF", "NEF", "TSCTSF", "NWDAF", "PCF"]),
    ("npcf-ue-policy-control", &["AMF", "PCF"]),
    // Table 5.2.8.1-1 (the SMF's): V-SMF, I-SMF and H-SMF are SMFs.
    ("nsmf-pdusession", &["AMF", "SMF"]),
    // Table 5.2.9.1-1 (the SMSF's).
    ("nsmsf-sms", &["AMF", "SMS_GMSC", "IP_SM_GW", "SMS_ROUTER"]),
    // Table 5.2.10.1-1 (the AUSF's).
    ("nausf-auth", &["AMF"]),
    // Table 5.2.12.1-1 (the UDR's Data Management).
    ("nudr-dr", &["UDM", "PCF", "NEF"]),
    // Table 5.2.13.1-1 (the BSF's).
    ("nbsf-management", &["PCF", "NEF", "AF", "NWDAF", "TSCTSF", "5G_DDNMF"]),
    // Table 5.2.16.1-1 (the NSSF's).
    ("nnssf-nsselection", &["AMF", "NSSF", "SMF", "NWDAF"]),
    ("nnssf-nssaiavailability", &["AMF", "NSSF"]),
    // §5.2.4.2.1: the 5G-EIR's service "can be consumed by AMF".
    ("n5g-eir-eic", &["AMF"]),
    // Table 5.2.17.1-1 (the CHF's).
    ("nchf-spendinglimitcontrol", &["PCF"]),
    // TS 32.290: the NFs with converged charging, TS 32.255 (SMF), 32.256
    // (AMF), 32.274 (SMSF) and 32.254 (NEF).
    ("nchf-convergedcharging", &["SMF", "AMF", "SMSF", "NEF"]),
];

/// The NF types that may consume `service`, if it is restricted.
pub fn consumers(service: &str) -> Option<&'static [&'static str]> {
    CONSUMERS.iter().find(|(s, _)| *s == service).map(|(_, c)| *c)
}

/// Middleware: refuse a request to a restricted service from a client whose
/// certificate names none of its consumers' NF types.
pub(crate) async fn authorize(client: ClientIdentity, request: Request, next: Next) -> Response {
    let service = request
        .uri()
        .path()
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or("");
    let Some(allowed) = consumers(service) else {
        return next.run(request).await;
    };
    let refused = match &client {
        ClientIdentity::Cleartext => None,
        ClientIdentity::Anonymous => Some("the client has no certificate".to_string()),
        ClientIdentity::Certificate(identity) if identity.is_scp() => None,
        ClientIdentity::Certificate(identity) if allowed.iter().any(|t| identity.has_type(t)) => None,
        ClientIdentity::Certificate(identity) => Some(format!(
            "{service} is for {allowed:?}; the client's certificate names {:?}",
            identity.nf_types
        )),
    };
    match refused {
        None => next.run(request).await,
        Some(detail) => {
            tracing::debug!(%service, %detail, "request refused");
            SbiError::without_cause(StatusCode::FORBIDDEN, detail).into_response()
        }
    }
}
