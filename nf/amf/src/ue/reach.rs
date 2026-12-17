//! Reaching the UE for other NFs: Namf_MT EnableUEReachability (TS 29.518
//! §5.4.2.2), which the SMSF and the UDM use to have a UE in CM-IDLE paged
//! before they send it something, and the UE's whereabouts for
//! ProvideDomainSelectionInfo (§5.4.2.3) and Namf_Location (§5.5).
//!
//! A [`Reach`] comes to the UE's task as [`UeEvent::Reach`]. One that needs
//! no paging, or that the UE's state already answers, is answered at once
//! by `recv`; the others wait in the task. In CM-IDLE the AMF pages the UE
//! for them (TS 23.502 §4.2.3.3), and answers them once it is connected;
//! one that wants where the UE is now has, once connected, a location the
//! gNB gave after it asked: from the INITIAL UE MESSAGE of the UE's answer,
//! or from a LOCATION REPORT the AMF asks for directly (TS 38.413
//! §8.12.1, event type Direct). If paging gets no answer, or the UE's
//! context goes, they are dropped: the UE is not reachable.

use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::sync::oneshot;

use super::{Location, Step, Ue, UeEvent};
use crate::ngap;

/// Someone wants to reach the UE, or to know where it is.
#[derive(Debug)]
pub struct Reach {
    /// Page the UE if it is in CM-IDLE; answered once it is connected.
    pub page: bool,
    /// Where the UE is now: a location the gNB gave after this time.
    pub current: Option<DateTime<Utc>>,
    pub reply: oneshot::Sender<Whereabouts>,
}

/// Where the UE is, whether it is connected, and who it is.
#[derive(Debug, Clone)]
pub struct Whereabouts {
    pub supi: Option<String>,
    pub pei: Option<String>,
    /// Its MSISDN (`msisdn-…`), from its subscription.
    pub gpsi: Option<String>,
    /// Its last known location, and when it was learnt.
    pub location: Option<Location>,
    pub located_at: Option<DateTime<Utc>>,
    /// In CM-IDLE since then; `None` in CM-CONNECTED.
    pub idle_since: Option<DateTime<Utc>>,
}

impl Whereabouts {
    /// The location is from after `since`.
    pub fn located_since(&self, since: DateTime<Utc>) -> bool {
        self.located_at.is_some_and(|at| at >= since)
    }
}

/// How long to wait for a UE in CM-IDLE to answer paging and be connected:
/// every paging attempt, and the context setup after (TS 24.501 §5.6.2).
pub(crate) fn paging_time(t3513: u64) -> Duration {
    Duration::from_secs(t3513.max(1)) * u32::from(super::idle::PAGING_ATTEMPTS) + Duration::from_secs(10)
}

impl Ue {
    pub(super) fn whereabouts(&self) -> Whereabouts {
        Whereabouts {
            supi: self.supi.clone(),
            pei: self.pei.clone(),
            gpsi: self.subscription.as_ref().and_then(|s| s.msisdn.clone()),
            location: self.tai.clone(),
            located_at: self.located_at,
            idle_since: self.idle_since,
        }
    }

    /// Answered now if `reach` can be: given back if it must wait.
    fn answer(&self, reach: Reach) -> Option<Reach> {
        let now = self.whereabouts();
        let answered =
            !reach.page || (now.idle_since.is_none() && reach.current.is_none_or(|since| now.located_since(since)));
        if !answered {
            return Some(reach);
        }
        let _ = reach.reply.send(now);
        None
    }

    /// From `recv`: answer `reach` now, or keep it until the UE is
    /// reachable. `true` if kept.
    pub(super) fn reach(&mut self, reach: Reach) -> bool {
        match self.answer(reach) {
            Some(waiting) => {
                self.waiting.push(waiting);
                true
            }
            None => false,
        }
    }

    /// Answer those waiting whom the UE's state now answers.
    pub(super) fn answer_waiting(&mut self) {
        for reach in std::mem::take(&mut self.waiting) {
            if reach.reply.is_closed() {
                continue;
            }
            if let Some(waiting) = self.answer(reach) {
                self.waiting.push(waiting);
            }
        }
        if self.waiting.is_empty() {
            self.location_asked = false;
        }
    }

    /// In CM-CONNECTED: answer those waiting, and ask the gNB where the UE
    /// is for those that want its location now (LOCATION REPORTING
    /// CONTROL, event type Direct).
    pub(super) async fn reach_connected(&mut self) -> Step<()> {
        self.answer_waiting();
        if self.waiting.is_empty() || self.location_asked {
            return Ok(());
        }
        tracing::info!(amf_ue_ngap_id = self.amf_ue_ngap_id, "direct location report asked");
        let pdu = ngap::location_reporting_control(
            self.amf_ue_ngap_id,
            self.ran_ue_ngap_id,
            ngap::LocationReporting::Direct,
        );
        self.location_asked = true;
        self.send_ngap(&pdu).await
    }

    /// Paging got no answer: those waiting cannot reach the UE.
    pub(super) fn unreachable(&mut self) {
        self.waiting.clear();
        self.location_asked = false;
    }

    /// The UE's location changed, or was confirmed, now.
    pub(super) fn located_now(&mut self) {
        self.located_at = Some(Utc::now());
    }
}

/// Reach the UE `ue` sends to: its whereabouts once reachable, or `None`
/// if it cannot be reached within `wait`.
pub(crate) async fn reach(
    ue: &tokio::sync::mpsc::Sender<UeEvent>,
    page: bool,
    current: bool,
    wait: Duration,
) -> Option<Whereabouts> {
    let (reply, answer) = oneshot::channel();
    let reach = Reach {
        page,
        current: current.then(Utc::now),
        reply,
    };
    ue.send(UeEvent::Reach(reach)).await.ok()?;
    tokio::time::timeout(wait, answer).await.ok()?.ok()
}
