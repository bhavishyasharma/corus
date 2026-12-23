//! K_AUSF kept after primary authentication (TS 33.501 §6.14, §6.15; TS
//! 33.535 §6.1): the latest successful authentication's, for each SUPI,
//! with the SoR and UPU counters that go with it. A new successful
//! authentication replaces it; a failed one leaves it.
//!
//! In memory for now: AUSF A7 moves it to the UDSF.

use std::collections::HashMap;
use std::fmt;

use tokio::sync::Mutex;
use uuid::Uuid;

/// A SUPI's K_AUSF.
#[derive(Clone)]
pub struct Kept {
    pub kausf: [u8; 32],
    pub serving_network_name: String,
    /// The authentication it came from.
    pub auth_ctx_id: Uuid,
    /// CounterSoR and CounterUPU (TS 33.501 §6.14.2.1, §6.15.2.1): 0 when
    /// K_AUSF is derived.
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
#[derive(Debug, Default)]
pub struct Keys(Mutex<HashMap<String, Kept>>);

impl Keys {
    /// Keep the K_AUSF of a successful authentication, replacing the
    /// SUPI's previous one, its counters reset.
    pub async fn keep(&self, supi: &str, kausf: [u8; 32], serving_network_name: &str, auth_ctx_id: Uuid) {
        let kept = Kept {
            kausf,
            serving_network_name: serving_network_name.to_string(),
            auth_ctx_id,
            counter_sor: 0,
            counter_upu: 0,
        };
        self.0.lock().await.insert(supi.to_string(), kept);
    }

    /// The SUPI's K_AUSF, if there is one.
    pub async fn get(&self, supi: &str) -> Option<Kept> {
        self.0.lock().await.get(supi).cloned()
    }

    /// Run `f` on the SUPI's K_AUSF (to step a counter), if there is one.
    pub async fn update<T>(&self, supi: &str, f: impl FnOnce(&mut Kept) -> T) -> Option<T> {
        self.0.lock().await.get_mut(supi).map(f)
    }

    /// Drop the SUPI's K_AUSF if it came from this authentication, whose
    /// result the SEAF withdrew.
    pub async fn withdraw(&self, supi: &str, auth_ctx_id: Uuid) {
        let mut keys = self.0.lock().await;
        if keys.get(supi).is_some_and(|k| k.auth_ctx_id == auth_ctx_id) {
            keys.remove(supi);
        }
    }

    /// Drop the SUPI's K_AUSF; whether there was one.
    pub async fn forget(&self, supi: &str) -> bool {
        self.0.lock().await.remove(supi).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUPI: &str = "imsi-001010000000001";
    const SN: &str = "5G:mnc001.mcc001.3gppnetwork.org";

    #[tokio::test]
    async fn latest_kept() {
        let keys = Keys::default();
        let (first, second) = (Uuid::new_v4(), Uuid::new_v4());
        keys.keep(SUPI, [1; 32], SN, first).await;
        keys.update(SUPI, |k| k.counter_sor += 1).await;
        keys.keep(SUPI, [2; 32], SN, second).await;
        let kept = keys.get(SUPI).await.unwrap();
        assert_eq!(kept.kausf, [2; 32]);
        assert_eq!(kept.counter_sor, 0, "counters reset with a new K_AUSF");

        // Withdrawing an older authentication leaves the newer key.
        keys.withdraw(SUPI, first).await;
        assert!(keys.get(SUPI).await.is_some());
        keys.withdraw(SUPI, second).await;
        assert!(keys.get(SUPI).await.is_none());

        keys.keep(SUPI, [3; 32], SN, first).await;
        assert!(keys.forget(SUPI).await);
        assert!(!keys.forget(SUPI).await);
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
    }
}
