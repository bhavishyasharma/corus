//! The UDSF's Records (TS 29.598 §5.2.2.1): in each Realm and Storage, by
//! Record ID, a Record's meta (tags, a TTL, a callback) and its Blocks.
//! Each change gives the Record a new version, its ETag.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use corus_sbi_models::RecordMeta;

/// A Block: opaque content of any media type, by its ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub id: String,
    pub content_type: String,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Record {
    pub meta: RecordMeta,
    pub blocks: Vec<Block>,
    pub version: u64,
    pub modified: DateTime<Utc>,
}

impl Record {
    /// Its strong validator (RFC 9110 §8.8.3).
    pub fn etag(&self) -> String {
        format!("\"{}\"", self.version)
    }

    /// Its Last-Modified (an HTTP date).
    pub fn last_modified(&self) -> String {
        self.modified.format("%a, %d %b %Y %H:%M:%S GMT").to_string()
    }

    pub fn expired(&self, now: DateTime<Utc>) -> bool {
        self.meta.ttl.is_some_and(|ttl| ttl <= now)
    }

    pub fn block(&self, id: &str) -> Option<&Block> {
        self.blocks.iter().find(|b| b.id == id)
    }
}

/// A Record's place: Realm, Storage and Record ID.
pub type Key = (String, String, String);

/// What a put did.
#[derive(Debug)]
pub enum Put {
    Created,
    /// Replaced, with the Record before.
    Updated(Box<Record>),
}

#[derive(Debug, Default)]
pub struct Store {
    records: HashMap<(String, String), HashMap<String, Record>>,
    version: u64,
}

impl Store {
    fn next_version(&mut self) -> u64 {
        self.version += 1;
        self.version
    }

    /// The Record, unless it has expired.
    pub fn get(&self, realm: &str, storage: &str, id: &str, now: DateTime<Utc>) -> Option<&Record> {
        self.records
            .get(&(realm.to_string(), storage.to_string()))?
            .get(id)
            .filter(|r| !r.expired(now))
    }

    fn get_mut(&mut self, realm: &str, storage: &str, id: &str, now: DateTime<Utc>) -> Option<&mut Record> {
        self.records
            .get_mut(&(realm.to_string(), storage.to_string()))?
            .get_mut(id)
            .filter(|r| !r.expired(now))
    }

    /// Create or replace a Record.
    pub fn put(
        &mut self,
        (realm, storage, id): Key,
        meta: RecordMeta,
        blocks: Vec<Block>,
        now: DateTime<Utc>,
    ) -> (Put, &Record) {
        let version = self.next_version();
        let records = self.records.entry((realm, storage)).or_default();
        let record = Record {
            meta,
            blocks,
            version,
            modified: now,
        };
        let previous = records.insert(id.clone(), record).filter(|r| !r.expired(now));
        let put = match previous {
            Some(p) => Put::Updated(Box::new(p)),
            None => Put::Created,
        };
        (put, &records[&id])
    }

    pub fn remove(&mut self, realm: &str, storage: &str, id: &str, now: DateTime<Utc>) -> Option<Record> {
        self.records
            .get_mut(&(realm.to_string(), storage.to_string()))?
            .remove(id)
            .filter(|r| !r.expired(now))
    }

    /// Change a Record with `change`; it gets a new version if `change`
    /// says it changed (returns `true`). `None` if there is no such Record.
    pub fn modify<T>(
        &mut self,
        realm: &str,
        storage: &str,
        id: &str,
        now: DateTime<Utc>,
        change: impl FnOnce(&mut Record) -> (bool, T),
    ) -> Option<T> {
        let version = self.version + 1;
        let record = self.get_mut(realm, storage, id, now)?;
        let (changed, out) = change(record);
        if changed {
            record.version = version;
            record.modified = now;
            self.version = version;
        }
        Some(out)
    }

    /// The Records of a Storage (not expired), by ID, in ID order.
    pub fn records(&self, realm: &str, storage: &str, now: DateTime<Utc>) -> Vec<(&str, &Record)> {
        let mut out: Vec<(&str, &Record)> = self
            .records
            .get(&(realm.to_string(), storage.to_string()))
            .into_iter()
            .flatten()
            .filter(|(_, r)| !r.expired(now))
            .map(|(id, r)| (id.as_str(), r))
            .collect();
        out.sort_by_key(|(id, _)| *id);
        out
    }

    /// Remove the Records whose TTL has passed: each, with its place.
    pub fn take_expired(&mut self, now: DateTime<Utc>) -> Vec<(Key, Record)> {
        let mut out = Vec::new();
        for ((realm, storage), records) in &mut self.records {
            let expired: Vec<String> = records
                .iter()
                .filter(|(_, r)| r.expired(now))
                .map(|(id, _)| id.clone())
                .collect();
            for id in expired {
                if let Some(r) = records.remove(&id) {
                    out.push(((realm.clone(), storage.clone(), id), r));
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn key(id: &str) -> Key {
        ("r".into(), "s".into(), id.into())
    }

    #[test]
    fn records() {
        let now = Utc::now();
        let mut s = Store::default();
        let (put, r) = s.put(key("a"), RecordMeta::default(), vec![], now);
        assert!(matches!(put, Put::Created));
        let v1 = r.version;
        let (put, r) = s.put(key("a"), RecordMeta::default(), vec![], now);
        assert!(matches!(put, Put::Updated(_)));
        assert!(r.version > v1);
        let v2 = r.version;
        s.modify("r", "s", "a", now, |r| {
            r.blocks.push(Block {
                id: "b".into(),
                content_type: "text/plain".into(),
                body: b"x".to_vec(),
            });
            (true, ())
        })
        .unwrap();
        let r = s.get("r", "s", "a", now).unwrap();
        assert!(r.version > v2);
        assert_eq!(r.block("b").unwrap().body, b"x");
        assert!(s.get("r", "other", "a", now).is_none());
        assert!(s.remove("r", "s", "a", now).is_some());
        assert!(s.get("r", "s", "a", now).is_none());
    }

    #[test]
    fn expiry() {
        let now = Utc::now();
        let mut s = Store::default();
        let meta = RecordMeta {
            ttl: Some(now + Duration::seconds(1)),
            ..Default::default()
        };
        s.put(key("a"), meta, vec![], now);
        s.put(key("b"), RecordMeta::default(), vec![], now);
        assert!(s.take_expired(now).is_empty());
        let later = now + Duration::seconds(2);
        assert!(s.get("r", "s", "a", later).is_none(), "expired, not yet swept");
        let expired = s.take_expired(later);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].0, key("a"));
        assert_eq!(s.records("r", "s", later).len(), 1);
    }
}
