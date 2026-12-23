//! K_AUSF kept after primary authentication (TS 33.501 §6.14, §6.15; TS
//! 33.535 §6.1): the latest successful authentication's, for each SUPI,
//! with the SoR and UPU counters that go with it. A new successful
//! authentication replaces it; a failed one leaves it. Kept in the
//! [`Store`] (the UDSF, if there is one), until replaced, withdrawn or the
//! UE is deregistered.

use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::store::{Condition, Store};

/// The Storage of K_AUSF Records, by SUPI.
const STORAGE: &str = "kausf";

/// How many times a counter update is tried when another worker updates
/// the same K_AUSF at once.
const ATTEMPTS: usize = 5;

/// A SUPI's K_AUSF.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Kept {
    #[serde(with = "crate::store::hex_octets")]
    pub kausf: [u8; 32],
    pub serving_network_name: String,
    /// The authentication it came from.
    pub auth_ctx_id: Uuid,
    /// CounterSoR and CounterUPU (TS 33.501 §6.14.2.1, §6.15.2.1): the next
    /// value to use, 1 when K_AUSF is derived (0 is never used).
    pub counter_sor: u16,
    pub counter_upu: u16,
}

impl fmt::Debug for Kept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Kept")
            .field("serving_network_name", &self.serving_network_name)
            .field("auth_ctx_id", &self.auth_ctx_id)
            .field("counter_sor", &self.counter_sor)
            .field("counter_upu", &self.counter_upu)
            .finish_non_exhaustive()
    }
}

/// K_AUSF by SUPI.
#[derive(Debug, Clone)]
pub struct Keys(Arc<Store>);

impl Keys {
    pub fn new(store: Arc<Store>) -> Self {
        Keys(store)
    }

    /// Keep the K_AUSF of a successful authentication, replacing the
    /// SUPI's previous one, its counters reset to 1.
    pub async fn keep(
        &self,
        supi: &str,
        kausf: [u8; 32],
        serving_network_name: &str,
        auth_ctx_id: Uuid,
    ) -> anyhow::Result<()> {
        let kept = Kept {
            kausf,
            serving_network_name: serving_network_name.to_string(),
            auth_ctx_id,
            counter_sor: 1,
            counter_upu: 1,
        };
        self.0
            .put(
                STORAGE,
                supi,
                &serde_json::to_value(&kept)?,
                supi,
                None,
                Condition::Always,
            )
            .await?;
        Ok(())
    }

    /// The SUPI's K_AUSF, if there is one.
    pub async fn get(&self, supi: &str) -> anyhow::Result<Option<Kept>> {
        Ok(self.read(supi).await?.map(|(kept, _)| kept))
    }

    async fn read(&self, supi: &str) -> anyhow::Result<Option<(Kept, String)>> {
        let Some(entry) = self.0.get(STORAGE, supi).await? else {
            return Ok(None);
        };
        Ok(Some((serde_json::from_value(entry.value)?, entry.version)))
    }

    /// Run `f` on the SUPI's K_AUSF and keep the result (to step a
    /// counter), if there is one; what `f` returned.
    pub async fn update<T>(&self, supi: &str, f: impl Fn(&mut Kept) -> T) -> anyhow::Result<Option<T>> {
        for _ in 0..ATTEMPTS {
            let Some((mut kept, version)) = self.read(supi).await? else {
                return Ok(None);
            };
            let out = f(&mut kept);
            let value = serde_json::to_value(&kept)?;
            if self
                .0
                .put(STORAGE, supi, &value, supi, None, Condition::Version(version))
                .await?
            {
                return Ok(Some(out));
            }
        }
        anyhow::bail!("K_AUSF of {supi} kept changing")
    }

    /// Drop the SUPI's K_AUSF if it came from this authentication, whose
    /// result the SEAF withdrew.
    pub async fn withdraw(&self, supi: &str, auth_ctx_id: Uuid) -> anyhow::Result<()> {
        if self.get(supi).await?.is_some_and(|k| k.auth_ctx_id == auth_ctx_id) {
            self.0.delete(STORAGE, supi).await?;
        }
        Ok(())
    }

    /// Drop the SUPI's K_AUSF; whether there was one.
    pub async fn forget(&self, supi: &str) -> anyhow::Result<bool> {
        self.0.delete(STORAGE, supi).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUPI: &str = "imsi-001010000000001";
    const SN: &str = "5G:mnc001.mcc001.3gppnetwork.org";

    #[tokio::test]
    async fn latest_kept() {
        let keys = Keys::new(Arc::new(Store::memory()));
        let (first, second) = (Uuid::new_v4(), Uuid::new_v4());
        keys.keep(SUPI, [1; 32], SN, first).await.unwrap();
        assert_eq!(
            keys.update(SUPI, |k| {
                k.counter_sor += 1;
                k.counter_sor
            })
            .await
            .unwrap(),
            Some(2)
        );
        assert_eq!(keys.get(SUPI).await.unwrap().unwrap().counter_sor, 2);
        keys.keep(SUPI, [2; 32], SN, second).await.unwrap();
        let kept = keys.get(SUPI).await.unwrap().unwrap();
        assert_eq!(kept.kausf, [2; 32]);
        assert_eq!(kept.counter_sor, 1, "counters reset with a new K_AUSF");

        // Withdrawing an older authentication leaves the newer key.
        keys.withdraw(SUPI, first).await.unwrap();
        assert!(keys.get(SUPI).await.unwrap().is_some());
        keys.withdraw(SUPI, second).await.unwrap();
        assert!(keys.get(SUPI).await.unwrap().is_none());

        keys.keep(SUPI, [3; 32], SN, first).await.unwrap();
        assert!(keys.forget(SUPI).await.unwrap());
        assert!(!keys.forget(SUPI).await.unwrap());
        assert_eq!(keys.update(SUPI, |_| ()).await.unwrap(), None);
    }

    #[test]
    fn debug_hides_the_key() {
        let kept = Kept {
            kausf: [0xab; 32],
            serving_network_name: SN.into(),
            auth_ctx_id: Uuid::nil(),
            counter_sor: 0,
            counter_upu: 0,
        };
        assert!(!format!("{kept:?}").contains("171"));
        let json = serde_json::to_value(&kept).unwrap();
        assert_eq!(json["kausf"], "ab".repeat(32));
        let back: Kept = serde_json::from_value(json).unwrap();
        assert_eq!(back.kausf, kept.kausf);
    }
}
