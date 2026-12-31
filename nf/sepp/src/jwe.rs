//! A message as PRINS sends it: a JSON Web Encryption object (RFC 7516
//! §7.2.2, the flattened syntax; TS 33.501 §13.2.4.4), whose additional
//! authenticated data is what is in the clear.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use corus_sbi_models::FlatJweJson;
use serde_json::{Value, json};

use crate::prins::{Kind, N32fContext, NotOpened, Sealed, UsedUp};
use crate::reformat::Block;

/// What the cipher authenticates (RFC 7516 §5.1, step 14).
fn authenticated(protected: &str, aad: &str) -> Vec<u8> {
    format!("{protected}.{aad}").into_bytes()
}

/// `reformattedData`, for the peer.
pub fn seal(keys: &N32fContext, kind: Kind, block: &Block, secret: &[Value]) -> Result<Value, UsedUp> {
    let header = json!({ "alg": "dir", "enc": keys.suite.name() });
    let protected = URL_SAFE_NO_PAD.encode(header.to_string());
    let aad = URL_SAFE_NO_PAD.encode(serde_json::to_vec(block).expect("JSON serializes"));
    let secret = json!({ "dataToEncrypt": secret }).to_string();
    let sealed = keys.seal(kind, &authenticated(&protected, &aad), secret.as_bytes())?;
    Ok(json!({
        "protected": protected,
        "aad": aad,
        "iv": URL_SAFE_NO_PAD.encode(sealed.iv),
        "ciphertext": URL_SAFE_NO_PAD.encode(&sealed.ciphertext),
        "tag": URL_SAFE_NO_PAD.encode(sealed.tag),
    }))
}

/// A message that has come, before it is known to be the peer's: only for
/// finding the keys to know it by.
#[derive(Debug, Clone)]
pub struct Received {
    pub block: Block,
    /// The same as it came: what roaming intermediaries' patches are of.
    pub clear: Value,
    authenticated: Vec<u8>,
    sealed: Sealed,
    cipher: String,
}

impl Received {
    /// None if it is not such an object.
    pub fn parse(jwe: &FlatJweJson) -> Option<Received> {
        let decode = |text: &str| URL_SAFE_NO_PAD.decode(text).ok();
        let (protected, aad) = (jwe.protected.as_ref()?, jwe.aad.as_ref()?);
        let header: Value = serde_json::from_slice(&decode(protected)?).ok()?;
        // With a key that both have there is none in it (RFC 7518 §4.5).
        // An extension that must be understood is not.
        let has_key = jwe.encrypted_key.as_ref().is_some_and(|k| !k.is_empty());
        if header["alg"] != "dir" || header.get("crit").is_some() || header.get("zip").is_some() || has_key {
            return None;
        }
        let clear: Value = serde_json::from_slice(&decode(aad)?).ok()?;
        Some(Received {
            block: serde_json::from_value(clear.clone()).ok()?,
            clear,
            authenticated: authenticated(protected, aad),
            sealed: Sealed {
                iv: decode(jwe.iv.as_ref()?)?.try_into().ok()?,
                ciphertext: decode(&jwe.ciphertext)?,
                tag: decode(jwe.tag.as_ref()?)?.try_into().ok()?,
            },
            cipher: header["enc"].as_str()?.to_string(),
        })
    }

    /// Its authentication tag.
    pub fn tag(&self) -> [u8; 16] {
        self.sealed.tag
    }

    /// What is in the clear, now known to be the peer's, and what was
    /// encrypted.
    pub fn open(self, keys: &N32fContext, kind: Kind) -> Result<(Block, Vec<Value>), NotOpened> {
        if self.cipher != keys.suite.name() {
            return Err(NotOpened::Forged);
        }
        let secret = keys.open(kind, &self.authenticated, self.sealed)?;
        let secret: Value = serde_json::from_slice(&secret).unwrap_or_default();
        // None is as good as none that is referred to.
        let secret = secret["dataToEncrypt"].as_array().cloned().unwrap_or_default();
        Ok((self.block, secret))
    }
}

/// The only part, `metaData`, of a message that a roaming intermediary made
/// (TS 29.573 §5.5.3.3.2, §5.5.3.4.2); none if it is not one. Nothing in it
/// is authentic but what the intermediary signed.
pub fn made_by_an_intermediary(jwe: &FlatJweJson) -> Option<Value> {
    let is_empty = |part: &Option<String>| part.as_ref().is_none_or(|p| p.is_empty());
    let clear = URL_SAFE_NO_PAD.decode(jwe.aad.as_ref()?).ok()?;
    let clear: Value = serde_json::from_slice(&clear).ok()?;
    let is_alone = clear.as_object()?.len() == 1 && clear["metaData"]["authorizedIpxId"] == "";
    (is_alone && jwe.ciphertext.is_empty() && is_empty(&jwe.tag)).then_some(clear)
}

/// The answer to one (TS 29.573 §5.5.4.2). It is not protected, as the
/// intermediary's own messages are not: with this SEPP's keys it could be
/// passed off to the partner as an answer to a request of its own.
pub fn for_an_intermediary(block: &Block) -> Value {
    let aad = serde_json::to_vec(block).expect("JSON serializes");
    json!({ "aad": URL_SAFE_NO_PAD.encode(aad), "ciphertext": "" })
}
