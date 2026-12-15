//! SSC modes 2 and 3 (TS 23.501 §5.6.9, TS 23.502 §4.3.5, ADR 0018):
//! moving a PDU session to an anchor UPF nearer the UE.
//!
//! After a mobility event gives the SMF the UE's tracking area (a path
//! switch, a handover), a session in SSC mode 2 or 3 whose anchor does not
//! serve that area, while another associated UPF does, is moved, once:
//!
//! - SSC mode 2: released, with cause #39 "reactivation requested"; the UE
//!   establishes a new session, at the new anchor.
//! - SSC mode 3: the UE is sent a PDU SESSION MODIFICATION COMMAND with
//!   cause #39 and the address lifetime. It establishes a new session
//!   naming this one (`oldPduSessionId`), and this one is released when
//!   the lifetime ends, if the UE has not released it first.

use std::sync::Arc;

use crate::Smf;
use crate::gsm::{self, cause};
use crate::session::{PendingKind, Relocating};

/// How long to wait before trying again while the UE has a command to
/// answer.
const PENDING_RETRY: std::time::Duration = std::time::Duration::from_secs(1);

impl Smf {
    /// Move the session to another anchor, if its SSC mode allows and the
    /// UE's tracking area calls for it.
    pub(crate) fn relocate_anchor<'a>(
        self: &'a Arc<Self>,
        reference: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(self.relocate_anchor_now(reference))
    }

    async fn relocate_anchor_now(self: &Arc<Self>, reference: &str) {
        let Ok(c) = self.context(reference) else { return };
        // Not in a home-routed session (ADR 0019): its anchor is the H-SMF's.
        if c.ssc_mode == gsm::SSC_MODE_1
            || c.relocating.is_some()
            || c.emergency
            || c.home.is_some()
            || c.visited.is_some()
        {
            return;
        }
        let Some(tac) = c.tac.as_deref() else { return };
        if self.upfs[c.upf].serves(&c.dnn, &c.s_nssai, Some(tac)) {
            return;
        }
        let Some(nearer) = crate::upf::select(&self.upfs, &c.dnn, &c.s_nssai, Some(tac), |i| self.sessions_on(i))
            .filter(|u| *u != c.upf)
        else {
            return;
        };
        let (supi, psi) = (&c.supi, c.pdu_session_id);
        tracing::info!(%supi, psi, ssc_mode = c.ssc_mode, tac, upf = %self.n4(nearer).upf(), "a nearer anchor: the session moves");
        if c.ssc_mode == gsm::SSC_MODE_2 {
            self.with_context(reference, |c| c.relocating = Some(Relocating::Released));
            self.release_by_network(reference, cause::REACTIVATION_REQUESTED).await;
            return;
        }
        // SSC mode 3: one command at a time.
        if c.pending.is_some() {
            let (smf, reference) = (self.clone(), reference.to_string());
            tokio::spawn(async move {
                tokio::time::sleep(PENDING_RETRY).await;
                smf.relocate_anchor(&reference).await;
            });
            return;
        }
        let lifetime = self.config.ssc_mode_3_lifetime;
        let until = chrono::Utc::now() + chrono::Duration::seconds(i64::from(lifetime));
        self.with_context(reference, |c| c.relocating = Some(Relocating::Until(until)));
        let command = gsm::relocation_command(psi, lifetime);
        // The UE keeps its QoS: nothing to undo if it refuses.
        let unchanged = PendingKind::Modification {
            policy: c.policy_at_ue,
            qos: Box::new(c.qos_at_ue.clone()),
        };
        let id = self.expect_answer(reference, unchanged, command.clone());
        match self.n1n2_transfer(&c, Some(command), None).await {
            Ok(_) => self.watch(reference, id),
            Err(e) => {
                tracing::warn!(%supi, psi, error = %e, "SSC mode 3 relocation: N1N2 transfer failed");
                self.answered(reference, false);
            }
        }
        self.watch_relocation(reference, until);
    }

    /// An SSC mode 3 session goes with no new session in its place: the UE
    /// never had both (SIM_CONN_FAIL), to subscribers and to the AFs whose
    /// traffic control data asks (`simConnFailEvent`).
    pub(crate) fn sim_conn_failed(&self, c: &crate::session::SmContext) {
        use crate::events::{Happened, Session};
        tracing::warn!(supi = %c.supi, psi = c.pdu_session_id, "SSC mode 3: no new session took the old one's place");
        let session = Session::from(c);
        self.events.happened(&session, &[Happened::SimConnFailure]);
        for (uri, id) in c.qos.sim_conn_fail_events() {
            self.events.notify(&uri, &id, &session, Happened::SimConnFailure, None);
        }
    }

    /// Release an SSC mode 3 session left for another at `until`, if it is
    /// still there.
    pub(crate) fn watch_relocation(self: &Arc<Self>, reference: &str, until: chrono::DateTime<chrono::Utc>) {
        let (smf, reference) = (self.clone(), reference.to_string());
        tokio::spawn(async move {
            let wait = (until - chrono::Utc::now()).to_std().unwrap_or_default();
            tokio::time::sleep(wait).await;
            let Ok(c) = smf.context(&reference) else { return };
            let releasing = c
                .pending
                .as_ref()
                .is_some_and(|p| matches!(p.kind, PendingKind::Release));
            if c.relocating == Some(Relocating::Until(until)) && !releasing {
                if c.successor.is_none() {
                    smf.sim_conn_failed(&c);
                }
                tracing::info!(supi = %c.supi, psi = c.pdu_session_id, "SSC mode 3: the address lifetime is over; released");
                smf.release_by_network(&reference, cause::REGULAR_DEACTIVATION).await;
            }
        });
    }
}
