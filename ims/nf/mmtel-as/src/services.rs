//! The users this AS serves, and their service settings: TS 24.623
//! simservs documents, kept in the HSS as repository data under one
//! service indication ([`crate::config::HssConfig::service_indication`]).
//!
//! A user is known from its third-party registration (TS 24.229
//! §5.4.1.7) until its deregistration or expiry. Its settings are read
//! from the HSS then, and kept up to date by a subscription to changes
//! of them. The identities of its implicit registration set, from the
//! P-Associated-URI of the REGISTER's response when the S-CSCF includes
//! it, share them. The settings of a user not registered here are read
//! when a request needs them.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

use crate::hss::Subscription;

/// The service indication by default.
pub const SERVICE_INDICATION: &str = "mmtel-simservs";

/// A user's settings, as the HSS last gave them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceData {
    pub sequence: u64,
    /// The simservs XML document.
    pub document: String,
}

/// A registered user.
#[derive(Debug, Clone)]
pub struct User {
    pub impu: String,
    pub until: Instant,
    /// None until read, or if it has none.
    pub data: Option<ServiceData>,
    pub subscription: Option<Subscription>,
}

#[derive(Debug, Default)]
struct Inner {
    /// By the registered IMPU.
    users: HashMap<String, User>,
    /// Each identity of a registration set: its registered IMPU.
    aliases: HashMap<String, String>,
}

#[derive(Debug, Default)]
pub struct Users(Mutex<Inner>);

fn same(a: &str) -> String {
    a.to_ascii_lowercase()
}

impl Users {
    /// A registration, or its refresh: whether the user was known.
    pub fn registered(&self, impu: &str, until: Instant, set: &[String]) -> bool {
        let mut inner = self.0.lock().expect("users");
        let key = same(impu);
        for alias in set.iter().chain(std::iter::once(&impu.to_owned())) {
            inner.aliases.insert(same(alias), key.clone());
        }
        match inner.users.get_mut(&key) {
            Some(u) => {
                u.until = until;
                true
            }
            None => {
                inner.users.insert(
                    key,
                    User {
                        impu: impu.to_owned(),
                        until,
                        data: None,
                        subscription: None,
                    },
                );
                false
            }
        }
    }

    /// Removes the user; returns it.
    pub fn deregistered(&self, impu: &str) -> Option<User> {
        let mut inner = self.0.lock().expect("users");
        let key = inner.aliases.get(&same(impu)).cloned().unwrap_or_else(|| same(impu));
        inner.aliases.retain(|_, v| *v != key);
        inner.users.remove(&key)
    }

    /// The registered user an identity belongs to.
    pub fn get(&self, impu: &str) -> Option<User> {
        let inner = self.0.lock().expect("users");
        let key = inner.aliases.get(&same(impu)).cloned().unwrap_or_else(|| same(impu));
        inner.users.get(&key).cloned()
    }

    pub fn set_subscription(&self, impu: &str, subscription: Subscription) {
        if let Some(u) = self.0.lock().expect("users").users.get_mut(&same(impu)) {
            u.subscription = Some(subscription);
        }
    }

    /// New settings for a registered user.
    pub fn set_data(&self, impu: &str, data: Option<ServiceData>) {
        if let Some(u) = self.0.lock().expect("users").users.get_mut(&same(impu)) {
            u.data = data;
        }
    }

    /// The registered IMPU of the user whose subscription watches
    /// `monitored`.
    pub fn watching(&self, monitored: &str) -> Option<String> {
        self.0
            .lock()
            .expect("users")
            .users
            .values()
            .find(|u| u.subscription.as_ref().is_some_and(|s| s.monitored == monitored))
            .map(|u| u.impu.clone())
    }

    /// Removes the users whose registration has ended; returns them.
    pub fn expire(&self, now: Instant) -> Vec<User> {
        let mut inner = self.0.lock().expect("users");
        let gone: Vec<User> = inner.users.values().filter(|u| u.until <= now).cloned().collect();
        for u in &gone {
            let key = same(&u.impu);
            inner.users.remove(&key);
            inner.aliases.retain(|_, v| *v != key);
        }
        gone
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn a_registration_set_shares_its_user() {
        let users = Users::default();
        let later = Instant::now() + Duration::from_secs(60);
        assert!(!users.registered("sip:a@ims", later, &["tel:+1555".into()]));
        users.set_data(
            "sip:a@ims",
            Some(ServiceData {
                sequence: 3,
                document: "<simservs/>".into(),
            }),
        );
        assert_eq!(users.get("tel:+1555").unwrap().data.unwrap().sequence, 3);
        assert!(users.registered("sip:a@ims", later, &[]));
        assert!(users.deregistered("tel:+1555").is_some());
        assert!(users.get("sip:a@ims").is_none());
        users.registered("sip:b@ims", Instant::now(), &[]);
        assert_eq!(users.expire(Instant::now()).len(), 1);
    }
}
