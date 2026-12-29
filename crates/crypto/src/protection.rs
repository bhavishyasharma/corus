//! Protection of subscribers' long-term keys at rest: the
//! `encPermanentKey`, `encOpcKey` and `encTopcKey` of an
//! `AuthenticationSubscription` (TS 29.505), which its
//! `protectionParameterId` says how to decrypt. 3GPP leaves the algorithm
//! to the operator; here the ID names a [`ProtectionKey`], and the
//! algorithm is AES-256-GCM.
//!
//! A protected value is, in hex, a random 96-bit nonce, the ciphertext, and
//! the 128-bit tag. The key's ID, the subscriber's SUPI and the attribute's
//! name are authenticated with it, so that a value moved to another
//! subscriber or attribute does not decrypt.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};

#[derive(Debug, thiserror::Error)]
pub enum ProtectionError {
    #[error("reading the protection key {0}: {1}")]
    Read(PathBuf, std::io::Error),
    #[error("a protection key is 32 octets in hex")]
    NotAKey,
    #[error("a protection key needs an ID")]
    NoId,
    #[error("protection key {0} is given twice")]
    Twice(String),
    #[error("no randomness")]
    Random,
    #[error("the value does not decrypt with protection key {0}")]
    Invalid(String),
}

/// A key that protects subscribers' keys, by its ID.
pub struct ProtectionKey {
    id: String,
    key: LessSafeKey,
}

impl std::fmt::Debug for ProtectionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtectionKey").field("id", &self.id).finish()
    }
}

impl ProtectionKey {
    pub fn new(id: impl Into<String>, key: &[u8]) -> Result<Self, ProtectionError> {
        let id = id.into();
        if id.is_empty() {
            return Err(ProtectionError::NoId);
        }
        let key = UnboundKey::new(&AES_256_GCM, key).map_err(|_| ProtectionError::NotAKey)?;
        Ok(ProtectionKey {
            id,
            key: LessSafeKey::new(key),
        })
    }

    /// The key in a file: 32 octets in hex.
    pub fn from_file(id: impl Into<String>, file: &Path) -> Result<Self, ProtectionError> {
        let text = std::fs::read_to_string(file).map_err(|e| ProtectionError::Read(file.into(), e))?;
        Self::from_hex(id, &text)
    }

    /// The key in hex, with any white space around it.
    pub fn from_hex(id: impl Into<String>, key: &str) -> Result<Self, ProtectionError> {
        Self::new(id, &hex::decode(key.trim()).map_err(|_| ProtectionError::NotAKey)?)
    }

    /// The `protectionParameterId`.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// What is authenticated with a value. A newline is in none of the
    /// parts but perhaps the ID, whose length tells it apart.
    fn context(&self, supi: &str, attribute: &str) -> Vec<u8> {
        format!("corus-key\n{}\n{}\n{supi}\n{attribute}", self.id.len(), self.id).into_bytes()
    }

    /// Protect the value of a subscriber's `attribute`.
    pub fn seal(&self, supi: &str, attribute: &str, value: &[u8]) -> Result<String, ProtectionError> {
        let mut nonce = [0u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| ProtectionError::Random)?;
        let mut sealed = value.to_vec();
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(self.context(supi, attribute)),
                &mut sealed,
            )
            .map_err(|_| ProtectionError::NotAKey)?;
        Ok(hex::encode([&nonce[..], &sealed].concat()))
    }

    /// The value of a subscriber's `attribute`.
    pub fn open(&self, supi: &str, attribute: &str, protected: &str) -> Result<Vec<u8>, ProtectionError> {
        let invalid = || ProtectionError::Invalid(self.id.clone());
        let bytes = hex::decode(protected).map_err(|_| invalid())?;
        let (nonce, sealed) = bytes.split_first_chunk::<NONCE_LEN>().ok_or_else(invalid)?;
        let mut sealed = sealed.to_vec();
        let value = self
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(self.context(supi, attribute)),
                &mut sealed,
            )
            .map_err(|_| invalid())?;
        Ok(value.to_vec())
    }
}

/// Protection keys, by ID: the current one, and those that data is still
/// protected with.
#[derive(Debug, Default)]
pub struct ProtectionKeys(HashMap<String, ProtectionKey>);

impl ProtectionKeys {
    pub fn new(keys: impl IntoIterator<Item = ProtectionKey>) -> Result<Self, ProtectionError> {
        let mut map = HashMap::new();
        for key in keys {
            if let Some(twice) = map.insert(key.id.clone(), key) {
                return Err(ProtectionError::Twice(twice.id));
            }
        }
        Ok(ProtectionKeys(map))
    }

    pub fn get(&self, id: &str) -> Option<&ProtectionKey> {
        self.0.get(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUPI: &str = "imsi-001010000000001";

    #[test]
    fn protects_and_opens() {
        let key = ProtectionKey::new("k1", &[7; 32]).unwrap();
        let k = [0x46; 16];
        let sealed = key.seal(SUPI, "encPermanentKey", &k).unwrap();
        assert_eq!(sealed.len(), 2 * (12 + 16 + 16));
        assert_ne!(sealed, key.seal(SUPI, "encPermanentKey", &k).unwrap());
        assert_eq!(key.open(SUPI, "encPermanentKey", &sealed).unwrap(), k);

        // Another subscriber's, another attribute's, another key's, changed.
        assert!(key.open("imsi-001010000000002", "encPermanentKey", &sealed).is_err());
        assert!(key.open(SUPI, "encOpcKey", &sealed).is_err());
        for other in [("k2", [7; 32]), ("k1", [8; 32])] {
            let other = ProtectionKey::new(other.0, &other.1).unwrap();
            assert!(other.open(SUPI, "encPermanentKey", &sealed).is_err());
        }
        let last = if sealed.ends_with('0') { "1" } else { "0" };
        let changed = format!("{}{last}", &sealed[..sealed.len() - 1]);
        assert!(key.open(SUPI, "encPermanentKey", &changed).is_err());
        for short in ["", "zz", &"00".repeat(20)] {
            assert!(key.open(SUPI, "encPermanentKey", short).is_err());
        }
    }

    #[test]
    fn keys() {
        assert!(ProtectionKey::new("", &[7; 32]).is_err());
        assert!(ProtectionKey::new("k1", &[7; 16]).is_err());
        let key = || ProtectionKey::new("k1", &[7; 32]).unwrap();
        assert!(ProtectionKeys::new([key(), key()]).is_err());
        assert!(ProtectionKeys::new([key()]).unwrap().get("k1").is_some());
        assert_eq!(format!("{:?}", key()), r#"ProtectionKey { id: "k1" }"#);
    }
}
