//! Provisioning subscribers directly in the store, for labs and tests.
//!
//! TS 29.505 gives no operation for creating authentication data (an
//! operator's provisioning system writes the UDR's store), so this writes the
//! store, checking each resource against its TS 29.505 model.

use corus_sbi_models::AuthenticationSubscription;
use serde_json::{Value, json};

use crate::store::{Key, SubscriberStore};

/// A subscriber's 5G-AKA credentials.
#[derive(Debug, Clone)]
pub struct Credentials {
    /// SUPI, such as `imsi-001010000000001`.
    pub supi: String,
    /// The long-term key K, 32 hex digits.
    pub k: String,
    /// OPc, 32 hex digits.
    pub opc: String,
    /// The authentication management field, 4 hex digits (usually `8000`).
    pub amf: String,
    /// The last SQN used, 12 hex digits.
    pub sqn: String,
}

/// Create or replace a subscriber's authentication subscription. Returns
/// whether it was created.
pub async fn add(store: &SubscriberStore, c: &Credentials) -> anyhow::Result<bool> {
    anyhow::ensure!(
        c.supi.starts_with("imsi-") && c.supi.len() > 5 && c.supi[5..].bytes().all(|b| b.is_ascii_digit()),
        "SUPI must be imsi-<digits>"
    );
    for (name, value, len) in [
        ("K", &c.k, 32),
        ("OPc", &c.opc, 32),
        ("AMF", &c.amf, 4),
        ("SQN", &c.sqn, 12),
    ] {
        anyhow::ensure!(
            value.len() == len && value.bytes().all(|b| b.is_ascii_hexdigit()),
            "{name} must be {len} hex digits"
        );
    }
    let doc = json!({
        "authenticationMethod": "5G_AKA",
        "encPermanentKey": c.k.to_ascii_lowercase(),
        "encOpcKey": c.opc.to_ascii_lowercase(),
        "authenticationManagementField": c.amf.to_ascii_lowercase(),
        "algorithmId": "milenage",
        "sequenceNumber": { "sqnScheme": "NON_TIME_BASED", "sqn": c.sqn.to_ascii_lowercase() },
    });
    // Check against the model before storing.
    serde_json::from_value::<AuthenticationSubscription>(doc.clone())?;
    Ok(store
        .put(&Key::new(&c.supi, "authentication-subscription"), doc)
        .await?)
}

/// A subscriber's authentication subscription, if provisioned.
pub async fn show(store: &SubscriberStore, supi: &str) -> anyhow::Result<Option<Value>> {
    Ok(store.get(&Key::new(supi, "authentication-subscription")).await?)
}

/// Remove a subscriber's authentication data. Returns whether there was any.
pub async fn delete(store: &SubscriberStore, supi: &str) -> anyhow::Result<bool> {
    let mut any = store.delete(&Key::new(supi, "authentication-subscription")).await?;
    any |= store.delete(&Key::new(supi, "authentication-status")).await?;
    Ok(any)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn creds() -> Credentials {
        Credentials {
            supi: "imsi-001010000000001".into(),
            k: "465B5CE8B199B49FAA5F0A2EE238A6BC".into(),
            opc: "cd63cb71954a9f4e48a5994e37a02baf".into(),
            amf: "8000".into(),
            sqn: "000000000000".into(),
        }
    }

    #[tokio::test]
    async fn add_show_delete() {
        let store = SubscriberStore::memory();
        assert!(add(&store, &creds()).await.unwrap());
        assert!(!add(&store, &creds()).await.unwrap(), "replaced");
        let doc = show(&store, "imsi-001010000000001").await.unwrap().unwrap();
        assert_eq!(doc["encPermanentKey"], "465b5ce8b199b49faa5f0a2ee238a6bc");
        assert!(delete(&store, "imsi-001010000000001").await.unwrap());
        assert!(show(&store, "imsi-001010000000001").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn rejects_bad_input() {
        let store = SubscriberStore::memory();
        let mut c = creds();
        c.k = "1234".into();
        assert!(add(&store, &c).await.is_err());
        let mut c = creds();
        c.supi = "001010000000001".into();
        assert!(add(&store, &c).await.is_err());
    }
}
