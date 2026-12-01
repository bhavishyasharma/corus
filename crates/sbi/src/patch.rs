//! JSON Patch (RFC 6902) and JSON Merge Patch (RFC 7396) on SBI resources.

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

/// Apply a JSON Merge Patch (RFC 7396) to `current` and parse the result
/// back into `T`, as for [`apply_patch`]. A patch that is not an object is
/// 400 `INVALID_MSG_FORMAT`.
pub fn apply_merge_patch<T: Serialize + DeserializeOwned>(
    current: &T,
    patch: &serde_json::Value,
) -> Result<T, SbiError> {
    if !patch.is_object() {
        return Err(SbiError::new(
            Cause::InvalidMsgFormat,
            "the merge patch is not an object",
        ));
    }
    let mut doc = serde_json::to_value(current)
        .map_err(|e| SbiError::new(Cause::SystemFailure, format!("serializing the resource: {e}")))?;
    json_patch::merge(&mut doc, patch);
    let bytes = serde_json::to_vec(&doc)
        .map_err(|e| SbiError::new(Cause::SystemFailure, format!("serializing the resource: {e}")))?;
    parse_json(&bytes)
}

/// A merge patch without its `null`s (removals), at any depth: to check a
/// patch against its model, whose nullable (`…Rm`) types the generated
/// models do not mark as such where they are map values.
pub fn without_nulls(patch: &serde_json::Value) -> serde_json::Value {
    match patch {
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.iter()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, v)| (k.clone(), without_nulls(v)))
                .collect(),
        ),
        other => other.clone(),
    }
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

    #[test]
    fn merge_patch() {
        let current = Resource {
            name: "a".into(),
            port: Some(1),
        };
        let patched: Resource = apply_merge_patch(&current, &serde_json::json!({ "port": null })).unwrap();
        assert_eq!(
            patched,
            Resource {
                name: "a".into(),
                port: None
            }
        );
        let patched: Resource = apply_merge_patch(&current, &serde_json::json!({ "name": "b" })).unwrap();
        assert_eq!(patched.name, "b");
        assert!(apply_merge_patch::<Resource>(&current, &serde_json::json!({ "name": null })).is_err());
        assert!(apply_merge_patch::<Resource>(&current, &serde_json::json!([1])).is_err());
    }

    #[test]
    fn nulls_taken_out() {
        let patch = serde_json::json!({ "a": null, "b": { "c": null, "d": 1 }, "e": [null] });
        assert_eq!(
            without_nulls(&patch),
            serde_json::json!({ "b": { "d": 1 }, "e": [null] })
        );
    }
}
