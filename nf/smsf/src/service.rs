//! `Nsmsf_SMService` (TS 29.540 §5.2): activation and deactivation of a
//! UE's SMS context, and the UE's SMS from the AMF (`UplinkSMS`).

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{post, put};
use corus_sbi::client::ClientError;
use corus_sbi::multipart::Multipart;
use corus_sbi::{Cause, Json, SbiError};
use http::{HeaderMap, StatusCode, header};
use serde_json::{Value, json};

use crate::{Smsf, UdmRegistration, UeContext};

pub const BASE_PATH: &str = "/nsmsf-sms/v2";

pub fn router(smsf: Arc<Smsf>) -> Router {
    Router::new()
        .route(
            &format!("{BASE_PATH}/ue-contexts/{{supi}}"),
            put(activate).delete(deactivate),
        )
        .route(&format!("{BASE_PATH}/ue-contexts/{{supi}}/sendsms"), post(send_sms))
        .with_state(smsf)
}

fn not_found(supi: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "CONTEXT_NOT_FOUND".into()),
        format!("no SMS context for {supi}"),
    )
}

impl Smsf {
    /// The UDM offering `service`, if one is configured or found.
    async fn udm_api_root(&self, service: &str) -> Option<String> {
        match (&self.config.udm_api_root, &self.nrf) {
            (Some(root), _) => Some(root.trim_end_matches('/').to_string()),
            (None, Some(nrf)) => nrf.discover_api_root("UDM", "SMSF", service).await.ok().flatten(),
            (None, None) => None,
        }
    }

    /// Register at the UDM as the SMSF serving the UE in `plmn` over 3GPP
    /// access (TS 23.502 §4.13.3.1, TS 29.503 §5.3.2.2.5). `None` without a
    /// UDM; an error, for the AMF, if the UDM does not take it.
    async fn register_at_udm(&self, supi: &str, plmn: &Value) -> Result<Option<UdmRegistration>, SbiError> {
        if plmn.is_null() {
            tracing::warn!(%supi, "no GUAMI from the AMF: the serving PLMN is unknown, not registering at the UDM");
            return Ok(None);
        }
        let Some(root) = self.udm_api_root("nudm-uecm").await else {
            return Ok(None);
        };
        let body = json!({ "smsfInstanceId": self.nf_instance_id, "plmnId": plmn });
        let url = format!("{root}/nudm-uecm/v1/{supi}/registrations/smsf-3gpp-access");
        match self.client.put::<_, Value>(&url, &body).await {
            Ok(r) => Ok(Some(UdmRegistration {
                etag: r
                    .headers
                    .get(header::ETAG)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string),
            })),
            Err(e) => {
                tracing::warn!(%supi, error = %e, "registering at the UDM failed");
                Err(match e {
                    ClientError::Problem(p) if p.status == StatusCode::NOT_FOUND => SbiError::new(
                        Cause::Other(StatusCode::NOT_FOUND, "USER_NOT_FOUND".into()),
                        format!("the UDM does not know {supi}"),
                    ),
                    ClientError::Problem(p) if p.status == StatusCode::FORBIDDEN => SbiError::new(
                        Cause::Other(StatusCode::FORBIDDEN, "SERVICE_NOT_ALLOWED".into()),
                        format!("the UDM does not allow SMS for {supi}"),
                    ),
                    _ => SbiError::new(Cause::SystemFailure, "registering at the UDM failed"),
                })
            }
        }
    }

    /// End the registration at the UDM, unless another has replaced it.
    async fn deregister_at_udm(&self, supi: &str, registration: UdmRegistration) {
        let Some(root) = self.udm_api_root("nudm-uecm").await else {
            return;
        };
        let client = match registration.etag {
            Some(etag) => self.client.with_header(header::IF_MATCH, etag),
            None => self.client.clone(),
        };
        let url = format!("{root}/nudm-uecm/v1/{supi}/registrations/smsf-3gpp-access");
        match client.delete::<Value>(&url).await {
            Ok(_) => {}
            Err(ClientError::Problem(p))
                if matches!(p.status, StatusCode::NOT_FOUND | StatusCode::PRECONDITION_FAILED) =>
            {
                tracing::debug!(%supi, "the registration at the UDM is already gone or replaced");
            }
            Err(e) => tracing::warn!(%supi, error = %e, "deregistering at the UDM failed"),
        }
    }

    /// What the UE may do: (MO, MT), from its SMS management subscription
    /// data at the UDM. Without a UDM to ask, both.
    async fn sms_management(&self, supi: &str) -> (bool, bool) {
        let Some(root) = self.udm_api_root("nudm-sdm").await else {
            return (true, true);
        };
        match self
            .client
            .get::<Value>(&format!("{root}/nudm-sdm/v2/{supi}/sms-mng-data"))
            .await
        {
            Ok(r) => {
                let data = r.body.unwrap_or_default();
                (data["moSmsSubscribed"] == true, data["mtSmsSubscribed"] == true)
            }
            Err(e) => {
                tracing::warn!(%supi, error = %e, "no SMS management data; SMS barred");
                (false, false)
            }
        }
    }
}

/// `PUT /ue-contexts/{supi}` (TS 29.540 §5.2.2.2, Activate): the UE is
/// registered for SMS, with this SMSF registered for it at the UDM;
/// messages kept for it are delivered.
async fn activate(
    State(smsf): State<Arc<Smsf>>,
    Path(supi): Path<String>,
    headers: HeaderMap,
    Json(data): Json<Value>,
) -> Result<Response, SbiError> {
    let missing = |field: &str| {
        SbiError::new(Cause::MandatoryIeMissing, format!("UeSmsContextData: no {field}"))
            .with_invalid_param(format!("/{field}"), "missing")
    };
    for field in ["supi", "accessType"] {
        data.get(field).ok_or_else(|| missing(field))?;
    }
    let amf_id = data["amfId"].as_str().ok_or_else(|| missing("amfId"))?.to_string();
    let msisdn = data["gpsi"]
        .as_str()
        .and_then(|g| g.strip_prefix("msisdn-"))
        .map(str::to_string);
    let registration = smsf.register_at_udm(&supi, &data["guamis"][0]["plmnId"]).await?;
    let (mo, mt) = smsf.sms_management(&supi).await;
    use corus_sbi::binding::{Binding, OTHER_SERVICE};
    let amf_set = Binding::for_scope(&Binding::from_headers(&headers), OTHER_SERVICE)
        .and_then(|b| b.nf_set().map(str::to_string));
    let context = UeContext {
        msisdn: msisdn.clone(),
        amf_id,
        amf_set,
        registration,
        mo,
        mt,
        next_ti: 0,
        next_mr: 0,
        in_flight: Default::default(),
    };
    let existed = smsf.ues().insert(supi.clone(), context).is_some();
    tracing::info!(%supi, ?msisdn, mo, mt, "SMS context activated");
    if let Some(msisdn) = msisdn {
        tokio::spawn(crate::relay::deliver_stored(smsf.clone(), msisdn));
    }
    let status = if existed { StatusCode::OK } else { StatusCode::CREATED };
    Ok((status, Json(data)).into_response())
}

/// `DELETE /ue-contexts/{supi}` (§5.2.2.3, Deactivate).
async fn deactivate(State(smsf): State<Arc<Smsf>>, Path(supi): Path<String>) -> Result<StatusCode, SbiError> {
    let removed = smsf.ues().remove(&supi);
    match removed {
        Some(context) => {
            if let Some(registration) = context.registration {
                smsf.deregister_at_udm(&supi, registration).await;
            }
            tracing::info!(%supi, "SMS context deactivated");
            Ok(StatusCode::NO_CONTENT)
        }
        None => Err(not_found(&supi)),
    }
}

/// `POST /ue-contexts/{supi}/sendsms` (§5.2.2.4, UplinkSMS): a CP message
/// from the UE. The SMSF takes it at once and answers the UE in the
/// background, through its AMF.
async fn send_sms(
    State(smsf): State<Arc<Smsf>>,
    Path(supi): Path<String>,
    Multipart { json: data, parts }: Multipart<Value>,
) -> Result<Json<Value>, SbiError> {
    if !smsf.ues().contains_key(&supi) {
        return Err(not_found(&supi));
    }
    let record = data["smsRecordId"].as_str().unwrap_or_default().to_string();
    let payload = data["smsPayload"]["contentId"]
        .as_str()
        .and_then(|id| parts.iter().find(|p| p.content_id == id))
        .map(|p| p.body.clone())
        .ok_or_else(|| {
            SbiError::new(Cause::MandatoryIeMissing, "SmsRecordData: no smsPayload")
                .with_invalid_param("/smsPayload", "missing")
        })?;
    let cp = corus_nas::sms::Cp::decode(&payload)
        .map_err(|e| SbiError::new(Cause::MandatoryIeIncorrect, format!("SMS payload: {e}")))?;
    tokio::spawn(crate::relay::from_ue(smsf, supi, cp));
    Ok(Json(
        json!({ "smsRecordId": record, "deliveryStatus": "SMS_DELIVERY_SMSF_ACCEPTED" }),
    ))
}
