//! JSON Patch (RFC 6902) on SBI resources.

use corus_sbi_models::PatchItem;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::{Cause, SbiError, parse_json};

/// Apply `ops` to `current` and parse the result back into `T`, so a patch
/// cannot leave a resource that breaks its data model.
///
/// An empty patch, an unknown operation or a patch that does not apply is 400
/// `INVALID_MSG_FORMAT` (or `MANDATORY_IE_INCORRECT` for an empty patch); a
/// result that does not parse is the error [`parse_json`] gives, such as
/// `MANDATORY_IE_MISSING` after removing a required attribute.
pub fn apply_patch<T: Serialize + DeserializeOwned>(current: &T, ops: &[PatchItem]) -> Result<T, SbiError> {
    if ops.is_empty() {
        return Err(SbiError::new(Cause::MandatoryIeIncorrect, "the JSON Patch is empty"));
    }
    let patch: json_patch::Patch = serde_json::to_value(ops)
        .and_then(serde_json::from_value)
        .map_err(|e| SbiError::new(Cause::InvalidMsgFormat, format!("invalid JSON Patch: {e}")))?;
    let mut doc = serde_json::to_value(current)
        .map_err(|e| SbiError::new(Cause::SystemFailure, format!("serializing the resource: {e}")))?;
    json_patch::patch(&mut doc, &patch)
        .map_err(|e| SbiError::new(Cause::InvalidMsgFormat, format!("JSON Patch does not apply: {e}")))?;
    let bytes = serde_json::to_vec(&doc)
        .map_err(|e| SbiError::new(Cause::SystemFailure, format!("serializing the resource: {e}")))?;
    parse_json(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, Serialize, serde::Deserialize)]
    struct Resource {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port: Option<u16>,
    }

    fn ops(json: serde_json::Value) -> Vec<PatchItem> {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn applies_and_reparses() {
        let current = Resource {
            name: "a".into(),
            port: None,
        };
        let patched = apply_patch(
            &current,
            &ops(serde_json::json!([{ "op": "add", "path": "/port", "value": 80 }])),
        )
        .unwrap();
        assert_eq!(patched.port, Some(80));
    }

    #[test]
    fn rejects_bad_patches() {
        let current = Resource {
            name: "a".into(),
            port: None,
        };
        let err = apply_patch(&current, &[]).unwrap_err();
        assert_eq!(err.cause(), Some("MANDATORY_IE_INCORRECT"));
        let err = apply_patch(&current, &ops(serde_json::json!([{ "op": "remove", "path": "/name" }]))).unwrap_err();
        assert_eq!(err.cause(), Some("MANDATORY_IE_MISSING"));
        let err = apply_patch(&current, &ops(serde_json::json!([{ "op": "remove", "path": "/nope" }]))).unwrap_err();
        assert_eq!(err.cause(), Some("INVALID_MSG_FORMAT"));
        let err = apply_patch(
            &current,
            &ops(serde_json::json!([{ "op": "frobnicate", "path": "/name" }])),
        )
        .unwrap_err();
        assert_eq!(err.cause(), Some("INVALID_MSG_FORMAT"));
    }
}
