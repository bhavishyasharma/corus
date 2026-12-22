//! The UDR over Ud (TS 29.335): where every subscriber's IMS data is, and
//! where the HSS keeps its run-time state. The HSS holds none of it itself.
//!
//! One LDAP connection, bound as this front end, made when first needed
//! and made again if it fails.

use corus_sbi::{Cause, SbiError};
use corus_ud::client::{self, Change, Client, Entry};
use corus_ud::ldap::SearchRequestScope;
use corus_ud::schema::{self, Dn};
use serde_json::Value;
use tokio::sync::Mutex;

use crate::config::UdConfig;

/// The store's resources the HSS reads and writes (see [`corus_ud::schema`]).
pub mod resource {
    pub const PROFILE: &str = "ims-profile-data";
    pub const PRIVATE_IDENTITIES: &str = "ims-private-identities";
    pub const SCSCF_REGISTRATION: &str = "ims-scscf-registration";
    pub const REPOSITORY_DATA: &str = "ims-repository-data";
    pub const SDM_SUBSCRIPTIONS: &str = "ims-sdm-subscriptions";
}

/// An IMS identity a subscriber is looked up by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identity {
    Impu(String),
    Impi(String),
}

impl Identity {
    /// An `imsUeId` (TS 29.562 `ImsUeId`): `impu-<IMPU>`, `impi-<IMPI>`,
    /// or an identity without prefix, which is an IMPU if it is a `sip:`
    /// or `tel:` URI and an IMPI otherwise.
    pub fn from_ims_ue_id(id: &str) -> Identity {
        if let Some(impu) = id.strip_prefix("impu-") {
            Identity::Impu(impu.to_string())
        } else if let Some(impi) = id.strip_prefix("impi-") {
            Identity::Impi(impi.to_string())
        } else if id.starts_with("sip:") || id.starts_with("sips:") || id.starts_with("tel:") {
            Identity::Impu(id.to_string())
        } else {
            Identity::Impi(id.to_string())
        }
    }

    pub fn value(&self) -> &str {
        match self {
            Identity::Impu(v) | Identity::Impi(v) => v,
        }
    }
}

impl std::fmt::Display for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Identity::Impu(v) => write!(f, "IMPU {v}"),
            Identity::Impi(v) => write!(f, "IMPI {v}"),
        }
    }
}

/// An IMS subscriber as the UDR holds it.
#[derive(Debug, Clone)]
pub struct Subscriber {
    pub supi: String,
    pub msisdns: Vec<String>,
    pub impis: Vec<String>,
    pub impus: Vec<String>,
    /// `ImsProfileData`.
    pub profile: Value,
    /// `PrivateIdentities`.
    pub private_identities: Option<Value>,
    /// `ScscfRegistration`: the S-CSCF serving the subscriber's IMPUs, and
    /// how they are registered. None when no S-CSCF is assigned.
    pub registration: Option<Value>,
}

impl Subscriber {
    /// The service profile that holds `impu`: its implicit registration
    /// set (TS 23.228 §5.2.1a, one IRS per service profile here).
    pub fn service_profile(&self, impu: &str) -> Option<&Value> {
        self.profile["imsServiceProfiles"].as_array()?.iter().find(|p| {
            p["publicIdentifierList"]
                .as_array()
                .is_some_and(|l| l.iter().any(|i| i["publicIdentity"]["imsPublicId"] == impu))
        })
    }

    /// The default IMPU (TS 23.228 §4.3.3.3): the IRS default, else the first.
    pub fn default_impu(&self) -> Option<&str> {
        let ids = self.profile["imsServiceProfiles"]
            .as_array()?
            .iter()
            .flat_map(|p| p["publicIdentifierList"].as_array().into_iter().flatten())
            .map(|i| &i["publicIdentity"]);
        let mut first = None;
        for id in ids {
            if id["irsIsDefault"] == true {
                return id["imsPublicId"].as_str();
            }
            first = first.or(id["imsPublicId"].as_str());
        }
        first
    }
}

#[derive(Debug)]
pub struct Repository {
    config: UdConfig,
    client: Mutex<Option<Client>>,
}

impl Repository {
    pub fn new(config: UdConfig) -> Repository {
        Repository {
            config,
            client: Mutex::new(None),
        }
    }

    /// The bound connection, made if there is none.
    async fn client(&self) -> Result<Client, corus_ud::Error> {
        let mut client = self.client.lock().await;
        if let Some(c) = &*client {
            return Ok(c.clone());
        }
        let c = Client::connect(self.config.addr).await?;
        c.bind(&self.config.name, &self.config.password).await?;
        tracing::info!(addr = %self.config.addr, name = %self.config.name, "Ud connected");
        *client = Some(c.clone());
        Ok(c)
    }

    /// Run `op` on the connection, once more on a new connection if the
    /// first one failed.
    async fn with<T, F, Fut>(&self, op: F) -> Result<T, SbiError>
    where
        F: Fn(Client) -> Fut,
        Fut: Future<Output = Result<T, corus_ud::Error>>,
    {
        for attempt in 0..2 {
            let result = match self.client().await {
                Ok(c) => op(c).await,
                Err(e) => Err(e),
            };
            match result {
                Err(e @ (corus_ud::Error::Io(_) | corus_ud::Error::Closed)) if attempt == 0 => {
                    tracing::warn!(error = %e, "Ud connection lost; reconnecting");
                    *self.client.lock().await = None;
                }
                Err(e) => {
                    if matches!(e, corus_ud::Error::Io(_) | corus_ud::Error::Closed) {
                        *self.client.lock().await = None;
                    }
                    tracing::error!(error = %e, "Ud request failed");
                    return Err(SbiError::new(Cause::SystemFailure, "the subscriber repository failed"));
                }
                Ok(v) => return Ok(v),
            }
        }
        unreachable!("the second attempt returns")
    }

    /// The IMS subscriber with `identity`, with its documents: the end
    /// user by identity, then the documents under it. None if there is
    /// none, or it has no IMS subscription.
    pub async fn subscriber(&self, identity: &Identity) -> Result<Option<Subscriber>, SbiError> {
        let attribute = match identity {
            Identity::Impu(_) => schema::IMPU,
            Identity::Impi(_) => schema::IMPI,
        };
        let users = self
            .with(|c| async move {
                c.search(
                    schema::SUBSCRIBERS,
                    SearchRequestScope::SingleLevel,
                    client::equal(attribute, identity.value()),
                    &[],
                )
                .await
            })
            .await?;
        let Some(user) = users.first() else {
            return Ok(None);
        };
        if users.len() > 1 {
            tracing::error!(%identity, "identity shared by several subscribers");
        }
        let Some(supi) = user.strings(schema::SUPI).first().map(|s| s.to_string()) else {
            return Ok(None);
        };
        let base = Dn::end_user(&supi);
        let entries = self
            .with(|c| {
                let base = base.clone();
                async move {
                    c.search(
                        &base,
                        SearchRequestScope::SingleLevel,
                        client::equal(schema::OBJECT_CLASS, schema::DOCUMENT),
                        &[],
                    )
                    .await
                }
            })
            .await?;
        let document = |resource: &str| -> Result<Option<Value>, SbiError> {
            let dn = Dn::document(&supi, resource, "");
            entries
                .iter()
                .find(|e| e.dn.eq_ignore_ascii_case(&dn))
                .map(Entry::document)
                .transpose()
                .map_err(|e| {
                    tracing::error!(%supi, resource, error = %e, "unreadable Ud document");
                    SbiError::new(Cause::SystemFailure, "the subscriber repository failed")
                })
        };
        let Some(profile) = document(resource::PROFILE)? else {
            return Ok(None);
        };
        let strings = |a: &str| user.strings(a).into_iter().map(str::to_string).collect();
        Ok(Some(Subscriber {
            msisdns: strings(schema::MSISDN),
            impis: strings(schema::IMPI),
            impus: strings(schema::IMPU),
            private_identities: document(resource::PRIVATE_IDENTITIES)?,
            registration: document(resource::SCSCF_REGISTRATION)?,
            profile,
            supi,
        }))
    }

    /// The documents of a keyed resource of the subscriber's, by key.
    pub async fn documents(&self, supi: &str, resource: &str) -> Result<Vec<(String, Value)>, SbiError> {
        let base = Dn::document(supi, resource, "");
        let entries = self
            .with(|c| {
                let base = base.clone();
                async move {
                    match c
                        .search(
                            &base,
                            SearchRequestScope::SingleLevel,
                            client::equal(schema::OBJECT_CLASS, schema::DOCUMENT),
                            &[],
                        )
                        .await
                    {
                        Err(corus_ud::Error::Result {
                            code: corus_ud::ldap::ResultCode::NoSuchObject,
                            ..
                        }) => Ok(Vec::new()),
                        other => other,
                    }
                }
            })
            .await?;
        let mut out = Vec::new();
        for e in entries {
            let Some(Dn::Document { key, .. }) = Dn::parse(&e.dn) else {
                continue;
            };
            let doc = e.document().map_err(|err| {
                tracing::error!(%supi, resource, error = %err, "unreadable Ud document");
                SbiError::new(Cause::SystemFailure, "the subscriber repository failed")
            })?;
            out.push((key, doc));
        }
        Ok(out)
    }

    /// Store a writable document: create it, or replace the one there.
    /// `key` is empty for a resource with one document.
    pub async fn put(
        &self,
        supi: &str,
        resource: &str,
        key: &str,
        exists: bool,
        document: &Value,
    ) -> Result<(), SbiError> {
        let dn = Dn::document(supi, resource, key);
        let data = serde_json::to_vec(document).expect("JSON values serialise");
        let data_type = schema::document_kind(resource).map(|k| k.data_type).unwrap_or_default();
        self.with(|c| {
            let (dn, data) = (dn.clone(), data.clone());
            async move {
                if exists {
                    c.modify(
                        &dn,
                        vec![Change::Replace(schema::DOCUMENT_DATA.into(), vec![data])],
                        None,
                    )
                    .await
                } else {
                    let attributes = vec![
                        (
                            schema::OBJECT_CLASS.to_string(),
                            vec![schema::DOCUMENT.as_bytes().to_vec()],
                        ),
                        (schema::CN.to_string(), vec![resource.as_bytes().to_vec()]),
                        (schema::DOCUMENT_TYPE.to_string(), vec![data_type.as_bytes().to_vec()]),
                        (schema::DOCUMENT_DATA.to_string(), vec![data]),
                    ];
                    let mut attributes = attributes;
                    if !key.is_empty() {
                        attributes.push((schema::KEY.to_string(), vec![key.as_bytes().to_vec()]));
                    }
                    c.add(&dn, attributes, None).await
                }
            }
        })
        .await
    }

    pub async fn delete(&self, supi: &str, resource: &str, key: &str) -> Result<(), SbiError> {
        let dn = Dn::document(supi, resource, key);
        self.with(|c| {
            let dn = dn.clone();
            async move {
                match c.delete(&dn, None).await {
                    Err(corus_ud::Error::Result {
                        code: corus_ud::ldap::ResultCode::NoSuchObject,
                        ..
                    }) => Ok(()),
                    other => other,
                }
            }
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TS 29.562 `ImsUeId`: prefixed, or told apart by URI scheme.
    #[test]
    fn ims_ue_ids() {
        let impu = |s: &str| Identity::Impu(s.into());
        let impi = |s: &str| Identity::Impi(s.into());
        assert_eq!(
            Identity::from_ims_ue_id("impu-sip:a@ims.example.org"),
            impu("sip:a@ims.example.org")
        );
        assert_eq!(Identity::from_ims_ue_id("impu-tel:+15550001"), impu("tel:+15550001"));
        assert_eq!(
            Identity::from_ims_ue_id("impi-a@ims.example.org"),
            impi("a@ims.example.org")
        );
        assert_eq!(
            Identity::from_ims_ue_id("sip:a@ims.example.org"),
            impu("sip:a@ims.example.org")
        );
        assert_eq!(Identity::from_ims_ue_id("a@ims.example.org"), impi("a@ims.example.org"));
    }
}
