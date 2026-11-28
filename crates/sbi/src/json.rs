use axum::extract::{FromRequest, Request};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http::{StatusCode, header};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::{APPLICATION_JSON, Cause, SbiError};

/// A JSON request or response body.
///
/// As an extractor it accepts `application/json` and any `+json` media type
/// (such as `application/json-patch+json`). It rejects other media types with
/// 415, and bodies that do not parse with 400 `INVALID_MSG_FORMAT` or
/// `MANDATORY_IE_MISSING`, both as `ProblemDetails`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Json<T>(pub T);

impl<T, S> FromRequest<S> for Json<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = SbiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let content_type = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !is_json(content_type) {
            return Err(SbiError::new(
                Cause::Other(StatusCode::UNSUPPORTED_MEDIA_TYPE, "UNSUPPORTED_MEDIA_TYPE".into()),
                format!("expected a JSON body, got content type {content_type:?}"),
            ));
        }
        let body = Bytes::from_request(req, state)
            .await
            .map_err(|e| SbiError::new(Cause::UnspecifiedMsgFailure, e.body_text()))?;
        parse_json(&body).map(Json)
    }
}

/// Parse a JSON body into `T`, mapping a missing field to `MANDATORY_IE_MISSING` and
/// any other failure to `INVALID_MSG_FORMAT`.
pub fn parse_json<T: DeserializeOwned>(body: &[u8]) -> Result<T, SbiError> {
    let de = &mut serde_json::Deserializer::from_slice(body);
    serde_path_to_error::deserialize(de).map_err(|e| {
        let pointer = json_pointer(e.path());
        let message = e.inner().to_string();
        let cause = if message.starts_with("missing field") {
            Cause::MandatoryIeMissing
        } else {
            Cause::InvalidMsgFormat
        };
        SbiError::new(cause, message.clone()).with_invalid_param(pointer, message)
    })
}

/// Convert a serde path (`a.b[0].c`) to a JSON pointer (`/a/b/0/c`).
fn json_pointer(path: &serde_path_to_error::Path) -> String {
    use serde_path_to_error::Segment;
    let mut out = String::new();
    for segment in path.iter() {
        out.push('/');
        match segment {
            Segment::Seq { index } => out.push_str(&index.to_string()),
            Segment::Map { key } => out.push_str(&key.replace('~', "~0").replace('/', "~1")),
            Segment::Enum { variant } => out.push_str(variant),
            Segment::Unknown => out.push('?'),
        }
    }
    if out.is_empty() { "/".into() } else { out }
}

pub(crate) fn is_json(content_type: &str) -> bool {
    let essence = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    essence == APPLICATION_JSON || (essence.starts_with("application/") && essence.ends_with("+json"))
}

impl<T: Serialize> IntoResponse for Json<T> {
    fn into_response(self) -> Response {
        match serde_json::to_vec(&self.0) {
            Ok(body) => ([(header::CONTENT_TYPE, APPLICATION_JSON)], body).into_response(),
            Err(e) => SbiError::new(Cause::SystemFailure, format!("serializing response: {e}")).into_response(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_media_types() {
        assert!(is_json("application/json"));
        assert!(is_json("application/json; charset=utf-8"));
        assert!(is_json("application/json-patch+json"));
        assert!(is_json("application/merge-patch+json"));
        assert!(!is_json("text/plain"));
        assert!(!is_json(""));
    }

    #[derive(Debug, serde::Deserialize)]
    #[allow(dead_code)]
    struct Body {
        name: String,
        items: Vec<Item>,
    }

    #[derive(Debug, serde::Deserialize)]
    #[allow(dead_code)]
    struct Item {
        port: u16,
    }

    #[test]
    fn missing_field_is_mandatory_ie_missing() {
        let err = parse_json::<Body>(br#"{"items": []}"#).unwrap_err();
        assert_eq!(err.cause(), Some("MANDATORY_IE_MISSING"));
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn wrong_type_points_at_the_ie() {
        let err = parse_json::<Body>(br#"{"name": "x", "items": [{"port": "eighty"}]}"#).unwrap_err();
        assert_eq!(err.cause(), Some("INVALID_MSG_FORMAT"));
        assert_eq!(err.problem.invalid_params[0].param, "/items/0/port");
    }
}
