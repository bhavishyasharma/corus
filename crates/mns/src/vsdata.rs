//! Vendor-specific configuration in a `VsDataContainer` (TS 28.622 §4.3.9:
//! "a container for vendor specific data"), for what the NRM has no
//! attribute for. Each corus NF reads one container under its function MOI,
//! with `vsDataType` `corus-<nf>` and `vsDataFormatVersion`
//! `corus-<nf>/1`; `vsData` holds the settings.

use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::MnsError;

/// The `vsDataType` of an NF's settings.
pub fn data_type(nf: &str) -> String {
    format!("corus-{nf}")
}

/// The `vsDataFormatVersion` this build reads.
pub fn format_version(nf: &str) -> String {
    format!("corus-{nf}/1")
}

/// The NF's settings from the `VsDataContainer` under `function`, or the
/// default if there is none.
pub fn read<T: DeserializeOwned + Default>(function: &Map<String, Value>, nf: &str) -> Result<T, MnsError> {
    let ty = data_type(nf);
    let mut found = crate::children(function, "VsDataContainer")
        .into_iter()
        .filter(|c| crate::attributes(c).get("vsDataType").and_then(Value::as_str) == Some(ty.as_str()));
    let Some(container) = found.next() else {
        return Ok(T::default());
    };
    if found.next().is_some() {
        return Err(MnsError::validation(format!(
            "more than one VsDataContainer of type {ty}"
        )));
    }
    let attrs = crate::attributes(container);
    let version = attrs
        .get("vsDataFormatVersion")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if version != format_version(nf) {
        return Err(MnsError::validation(format!(
            "vsDataFormatVersion {version:?} is not supported: use {:?}",
            format_version(nf)
        ))
        .with_bad("badAttributes", vec!["vsDataFormatVersion".into()]));
    }
    serde_json::from_value(attrs.get("vsData").cloned().unwrap_or(Value::Object(Map::new()))).map_err(|e| {
        MnsError::validation(format!("vsData of {ty}: {e}")).with_bad("badAttributes", vec!["vsData".into()])
    })
}
