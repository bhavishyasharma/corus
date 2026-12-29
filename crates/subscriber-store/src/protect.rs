//! Subscribers' long-term keys at rest ([`corus_crypto::protection`]): a
//! provisioning system protects them as it writes them, and the UDM alone
//! decrypts them. The store and the UDR do not need the protection key.

use anyhow::Context;
use corus_crypto::protection::{ProtectionKey, ProtectionKeys};
use corus_sbi::{Cause, SbiError};
use serde_json::{Value, json};

use crate::resource::AUTHENTICATION_SUBSCRIPTION;
use crate::store::{Key, SubscriberStore};

/// The attributes of an `AuthenticationSubscription` that are keys.
pub const KEYS: [&str; 3] = ["encPermanentKey", "encOpcKey", "encTopcKey"];

/// Names what the keys are protected with; without it they are in the clear.
pub const PARAMETER_ID: &str = "protectionParameterId";

/// Whether a key's value is one in the clear: 128 or 256 bits in hex. A
/// protected one is longer.
pub fn is_clear(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|v| [32, 64].contains(&v.len()) && v.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The keys in a document, all in the clear.
fn clear_keys(doc: &Value) -> anyhow::Result<Vec<(&'static str, Vec<u8>)>> {
    KEYS.into_iter()
        .filter(|name| !doc[name].is_null())
        .map(|name| {
            anyhow::ensure!(is_clear(&doc[name]), "{name} is not a key of 128 or 256 bits in hex");
            // Not with the error's text, which has a part of the key.
            let value = hex::decode(doc[name].as_str().unwrap_or_default()).ok();
            Ok((name, value.context("not hex")?))
        })
        .collect()
}

/// Protect the keys of a subscriber's authentication subscription, which
/// are in the clear.
pub fn protect(doc: &mut Value, supi: &str, with: &ProtectionKey) -> anyhow::Result<()> {
    anyhow::ensure!(doc[PARAMETER_ID].is_null(), "the keys are protected already");
    let keys = clear_keys(doc)?;
    if keys.is_empty() {
        return Ok(());
    }
    for (name, value) in keys {
        doc[name] = json!(with.seal(supi, name, &value)?);
    }
    doc[PARAMETER_ID] = json!(with.id());
    Ok(())
}

/// Put the keys, protected with one of `keys`, in the clear.
fn unprotect(doc: &mut Value, supi: &str, keys: &ProtectionKeys) -> anyhow::Result<()> {
    let Some(id) = doc[PARAMETER_ID].as_str().map(str::to_string) else {
        return Ok(());
    };
    let key = keys.get(&id).with_context(|| format!("no protection key {id}"))?;
    for name in KEYS {
        if let Some(value) = doc[name].as_str() {
            let clear = key.open(supi, name, value).with_context(|| name.to_string())?;
            doc[name] = json!(hex::encode(clear));
        }
    }
    if let Some(doc) = doc.as_object_mut() {
        doc.remove(PARAMETER_ID);
    }
    Ok(())
}

/// What [`protect_all`] did.
#[derive(Debug, Default)]
pub struct Protected {
    /// Subscribers whose keys were protected, or protected anew.
    pub done: usize,
    /// Those whose keys were protected with the key already.
    pub already: usize,
    /// Those left as they were, and why.
    pub failed: Vec<(String, String)>,
}

/// Protect the keys of all subscribers with `with`: those in the clear, and
/// those protected with one of the `old` keys. The UDMs need the key first.
/// Everything else stays as it is, also while the UDM claims SQNs.
pub async fn protect_all(
    store: &SubscriberStore,
    with: &ProtectionKey,
    old: &ProtectionKeys,
) -> anyhow::Result<Protected> {
    const PAGE: usize = 500;
    let mut result = Protected::default();
    let mut after: Option<String> = None;
    loop {
        let page = store.ue_ids("", after.as_deref(), PAGE).await?;
        for supi in &page {
            let key = Key::new(supi, AUTHENTICATION_SUBSCRIPTION);
            let Some(doc) = store.get(&key).await? else { continue };
            if KEYS.iter().all(|name| doc[name].is_null()) {
                continue;
            }
            if doc[PARAMETER_ID] == with.id() {
                result.already += 1;
                continue;
            }
            // On the document as it is by then.
            let mut failure = None;
            let updated = store
                .update(&key, |mut doc| {
                    if doc[PARAMETER_ID] == with.id() {
                        return Ok(doc);
                    }
                    match unprotect(&mut doc, supi, old).and_then(|()| protect(&mut doc, supi, with)) {
                        Ok(()) => Ok(doc),
                        Err(e) => {
                            failure = Some(format!("{e:#}"));
                            Err(SbiError::new(Cause::SystemFailure, "not protected"))
                        }
                    }
                })
                .await;
            match (updated, failure) {
                (_, Some(reason)) => result.failed.push((supi.clone(), reason)),
                (updated, None) => result.done += usize::from(updated?.is_some()),
            }
        }
        if page.len() < PAGE {
            return Ok(result);
        }
        after = page.last().cloned();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: &str = "465b5ce8b199b49faa5f0a2ee238a6bc";
    const OPC: &str = "cd63cb71954a9f4e48a5994e37a02baf";

    fn key(id: &str) -> ProtectionKey {
        ProtectionKey::new(id, &[id.len() as u8; 32]).unwrap()
    }

    fn doc() -> Value {
        json!({ "authenticationMethod": "5G_AKA", "encPermanentKey": K, "encOpcKey": OPC,
                "sequenceNumber": { "sqn": "000000000020" } })
    }

    #[test]
    fn a_document() {
        let supi = "imsi-001010000000001";
        let mut sub = doc();
        protect(&mut sub, supi, &key("k1")).unwrap();
        assert_eq!(sub[PARAMETER_ID], "k1");
        assert!(!is_clear(&sub["encPermanentKey"]) && !is_clear(&sub["encOpcKey"]));
        assert!(protect(&mut sub, supi, &key("k1")).is_err());
        assert!(unprotect(&mut sub.clone(), supi, &ProtectionKeys::default()).is_err());
        unprotect(&mut sub, supi, &ProtectionKeys::new([key("k1")]).unwrap()).unwrap();
        assert_eq!(sub, doc());

        let mut bad = json!({ "encPermanentKey": "46" });
        assert!(protect(&mut bad, supi, &key("k1")).is_err());
    }

    #[tokio::test]
    async fn all_subscribers() {
        let store = SubscriberStore::memory();
        let at = |n: u32| Key::new(format!("imsi-00101{n:010}"), AUTHENTICATION_SUBSCRIPTION);
        for n in 0..1100 {
            store.put(&at(n), doc()).await.unwrap();
        }
        store.put(&Key::new("imsi-1", "am-data"), json!({})).await.unwrap();
        let mut unknown = doc();
        protect(&mut unknown, &at(7).ue_id, &key("lost")).unwrap();
        store.put(&at(7), unknown.clone()).await.unwrap();

        let none = ProtectionKeys::default();
        let r = protect_all(&store, &key("k1"), &none).await.unwrap();
        assert_eq!((r.done, r.already, r.failed.len()), (1099, 0, 1));
        assert_eq!(r.failed[0].0, at(7).ue_id);
        assert_eq!(store.get(&at(7)).await.unwrap().unwrap(), unknown);
        let r = protect_all(&store, &key("k1"), &none).await.unwrap();
        assert_eq!((r.done, r.already, r.failed.len()), (0, 1099, 1));

        // Another key takes its place.
        let old = ProtectionKeys::new([key("k1"), key("lost")]).unwrap();
        let r = protect_all(&store, &key("key-2"), &old).await.unwrap();
        assert_eq!((r.done, r.already, r.failed.len()), (1100, 0, 0));
        let mut now = store.get(&at(1099)).await.unwrap().unwrap();
        assert_eq!(now[PARAMETER_ID], "key-2");
        unprotect(&mut now, &at(1099).ue_id, &ProtectionKeys::new([key("key-2")]).unwrap()).unwrap();
        assert_eq!(now, doc());
    }
}
