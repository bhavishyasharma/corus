//! One task per UE: registration (TS 23.502 §4.2.2.2, TS 24.501 §5.5.1),
//! with 5G-AKA through the AUSF (TS 33.501 §6.1.3.2) and NAS security mode
//! control (TS 24.501 §5.4.2), then the registered UE's NAS messages, until
//! deregistration. In between, the UE may go to CM-IDLE and come back with a
//! Service Request ([`idle`]), and update its registration ([`update`]).
//!
//! The procedures read as sequential code: each NAS exchange sends a message
//! and waits for the answer, retransmitting on T3560 or T3550 expiry.

mod configuration;
pub(crate) mod context;
mod deregistration;
mod equipment;
mod handover;
mod idle;
mod ladn;
mod nssaa;
mod policy;
mod positioning;
pub(crate) mod reach;
pub(crate) mod relocation;
pub mod restrictions;
mod sdm;
pub mod security;
mod sessions;
mod slices;
mod sms;
pub mod subscription;
mod takeover;
mod transfer;
pub mod ue_update;
mod update;

pub use deregistration::Deregistration;
pub use handover::{Admitted, PathSwitch, Required};
pub use policy::AmPolicyUpdate;
pub(crate) use sessions::snssai_json;
pub use sessions::{N1N2, Reached};

use std::sync::Arc;
use std::time::Duration;

use corus_crypto::kdf;
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::security::{Protected, header_type};
use corus_nas::types::{
    Guti, MobileIdentity, NasSecurityAlgorithms, Ngksi, Nssai, PartialTaiList, SNssai, TaiList, UeSecurityCapability,
};
use corus_nas::{NasMessage, decode};
use serde_json::{Value, json};
use subtle_ct::ct_eq16;
use tokio::sync::mpsc;

use crate::ngap::{self, InitialContextSetup, cause};
use crate::{Amf, N2Out};
use security::SecurityContext;

/// 5GMM causes the AMF sends (TS 24.501 §9.11.3.2).
mod gmm_cause {
    pub const PEI_NOT_ACCEPTED: u8 = 5;
    pub const FIVEGS_SERVICES_NOT_ALLOWED: u8 = 7;
    pub const PLMN_NOT_ALLOWED: u8 = 11;
    pub const TRACKING_AREA_NOT_ALLOWED: u8 = 12;
    pub const NO_SUITABLE_CELLS_IN_TRACKING_AREA: u8 = 15;
    pub const CONGESTION: u8 = 22;
    pub const N1_MODE_NOT_ALLOWED: u8 = 27;
    pub const RESTRICTED_SERVICE_AREA: u8 = 28;
    pub const UE_IDENTITY_CANNOT_BE_DERIVED: u8 = 9;
    pub const UE_SECURITY_CAPABILITIES_MISMATCH: u8 = 23;
    pub const NO_NETWORK_SLICES_AVAILABLE: u8 = 62;
    pub const MAC_FAILURE: u8 = 20;
    pub const SYNCH_FAILURE: u8 = 21;
    pub const NON_5G_AUTHENTICATION_UNACCEPTABLE: u8 = 26;
    pub const INVALID_MANDATORY_INFORMATION: u8 = 96;
    pub const MESSAGE_TYPE_NON_EXISTENT: u8 = 97;
    pub const MESSAGE_TYPE_NOT_COMPATIBLE: u8 = 98;
    pub const PROTOCOL_ERROR: u8 = 111;
    pub const SERVING_NETWORK_NOT_AUTHORIZED: u8 = 73;
    pub const TEMPORARILY_NOT_AUTHORIZED_FOR_SNPN: u8 = 74;
    pub const PERMANENTLY_NOT_AUTHORIZED_FOR_SNPN: u8 = 75;
    pub const PAYLOAD_NOT_FORWARDED: u8 = 90;
    pub const DNN_NOT_SUPPORTED_IN_SLICE: u8 = 91;
}

/// The AMF UE NGAP ID of a UE with no N2 connection (restored in CM-IDLE):
/// above the 40-bit range of real ones (TS 38.413 §9.3.3.1).
pub(crate) const NO_CONNECTION: u64 = u64::MAX;

/// Retransmissions before a procedure is aborted (TS 24.501 §10.2: on the
/// fifth expiry of T3550 or T3560).
const MAX_RETRANSMISSIONS: usize = 4;

/// How many recent DL NAS TRANSPORT messages are kept, to be found by a
/// NAS Non Delivery Indication.
const RECENT_DL: usize = 8;

/// What the gNB task passes to a UE task.
#[derive(Debug)]
pub enum UeEvent {
    /// A NAS-PDU from UPLINK NAS TRANSPORT.
    Uplink(Vec<u8>),
    /// INITIAL CONTEXT SETUP RESPONSE, with the PDU sessions set up and
    /// those that failed (each with its transfer octets).
    InitialContextSetupResponse {
        setup: Vec<(u8, Vec<u8>)>,
        failed: Vec<(u8, Vec<u8>)>,
    },
    InitialContextSetupFailure,
    /// The gNB asks to release the UE context (UE CONTEXT RELEASE REQUEST).
    /// With the gNB's cause.
    ReleaseRequest(Option<corus_ngap::Cause>),
    ReleaseComplete,
    /// The N2 association went away (the one this sender reaches).
    N2Lost(mpsc::Sender<N2Out>),
    /// An N1N2 message transfer from an SMF.
    N1N2(N1N2),
    /// N2 SM information from the gNB for the sessions' SMFs: PDU Session
    /// Resource Notify, failures to modify.
    SessionN2(Vec<(u8, &'static str, Vec<u8>)>),
    /// PDU SESSION RESOURCE MODIFY INDICATION: each session's transfer.
    ModifyIndication(Vec<(u8, Vec<u8>)>),
    /// The SMF released the SM context of this PDU session
    /// (SMContextStatusNotify, TS 29.502 §5.2.2.5).
    SmContextReleased(u8),
    /// The gNB's Secondary RAT data usage, for each session (TS 38.413
    /// §8.17.1): to the SMFs, whatever the UE is doing.
    SecondaryRatUsage(Vec<(u8, Vec<u8>)>),
    /// The gNB's LOCATION REPORT (TS 38.413 §8.12.2): where the UE is now.
    Located(Location),
    /// Event subscriptions for the UE's location changed.
    LocationWanted,
    /// UPLINK UE ASSOCIATED NRPPA TRANSPORT (TS 38.413 §8.13.1): an NRPPa
    /// PDU from the UE's gNB for the LMF its Routing ID names.
    Nrppa {
        routing: Vec<u8>,
        pdu: Vec<u8>,
    },
    /// Namf_Communication UEContextTransfer from a new AMF (TS 29.518
    /// §5.2.2.2.1): the UE's context, if the REGISTRATION REQUEST the UE
    /// sent there verifies with its NAS security context.
    ContextTransfer {
        request: Vec<u8>,
        reply: tokio::sync::oneshot::Sender<Option<serde_json::Value>>,
    },
    /// Namf_Communication RegistrationStatusUpdate (§5.2.2.2.2): whether
    /// the new AMF took the UE; answered whether this one had it pending.
    TransferStatus {
        transferred: bool,
        reply: tokio::sync::oneshot::Sender<bool>,
    },
    /// N2InfoNotify `HANDOVER_COMPLETED` from the target AMF of a handover
    /// to another AMF's gNB (TS 29.518 §5.2.2.3.6).
    HandedOver,
    /// CancelRelocateUEContext from the source AMF (§5.2.2.2.4).
    RelocationCancelled,
    /// UE RADIO CAPABILITY INFO INDICATION: the UE's radio capability.
    RadioCapability(ngap::RadioCapability),
    /// NAS NON DELIVERY INDICATION: a NAS PDU the gNB could not deliver,
    /// and whether a handover is why.
    NasNotDelivered {
        nas: Vec<u8>,
        handover: bool,
    },
    /// PDU SESSION RESOURCE SETUP RESPONSE: the sessions set up and those
    /// that failed, each with its transfer octets.
    SessionSetupResponse {
        setup: Vec<(u8, Vec<u8>)>,
        failed: Vec<(u8, Vec<u8>)>,
    },
    /// PDU SESSION RESOURCE RELEASE RESPONSE.
    SessionReleaseResponse(Vec<(u8, Vec<u8>)>),
    /// PDU SESSION RESOURCE MODIFY RESPONSE: the sessions modified, each
    /// with its transfer octets.
    SessionModifyResponse(Vec<(u8, Vec<u8>)>),
    /// The UE, in CM-IDLE, is back on a new N2 connection.
    Reconnect(Reconnect),
    /// The UE registered afresh in another task: this one ends.
    Superseded,
    /// PATH SWITCH REQUEST: the UE moved to another gNB over Xn.
    PathSwitch(PathSwitch),
    /// HANDOVER REQUIRED from the source gNB.
    HandoverRequired(Required),
    /// HANDOVER REQUEST ACKNOWLEDGE from the target gNB.
    HandoverRequestAcknowledge(Admitted),
    /// HANDOVER FAILURE from the target gNB.
    HandoverFailure,
    /// HANDOVER NOTIFY: the UE is at the target, in this TAI.
    HandoverNotify(Option<Location>),
    /// HANDOVER CANCEL from the source gNB.
    HandoverCancel,
    /// UPLINK RAN STATUS TRANSFER from the source gNB, for the target.
    RanStatus(corus_ngap::RANStatusTransfer_TransparentContainer),
    /// A new AM policy from the PCF; already applied when a loop of the
    /// task receives it.
    AmPolicyUpdate(AmPolicyUpdate),
    /// An N1 message for no PDU session (UE policy, SMS), queued for the
    /// UE when a loop of the task receives this.
    N1Pending,
    /// The UDM deregistered the UE (Nudm_UECM_DeregistrationNotification);
    /// already noted when a loop of the task receives it.
    Deregister(Deregistration),
    /// The UDM notified a change of the UE's subscription data
    /// (Nudm_SDM_Notification); already noted when a loop of the task
    /// receives it.
    SubscriptionChanged,
    /// The NSSAAF asked for an S-NSSAI to be authenticated again, or
    /// revoked it ([`nssaa`]); already noted when a loop of the task
    /// receives it.
    Nssaa {
        s_nssai: SNssai,
        revoked: bool,
    },
    /// Another NF wants to reach the UE, or to know where it is
    /// ([`reach`]); taken by `recv`, which answers it or keeps it.
    Reach(reach::Reach),
    /// Someone waits for the UE to be reachable: in CM-IDLE, it is paged.
    ReachWanted,
}

/// Where the UE is: its TAI and NR cell (from User Location Information).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    /// The PLMN and TAC.
    pub tai: (corus_nas::types::PlmnId, u32),
    /// The NR cell global ID: its PLMN and 36-bit NR cell identity.
    pub ncgi: (corus_nas::types::PlmnId, u64),
    /// The NID of both, in lower case, in an SNPN.
    pub nid: Option<String>,
}

impl Location {
    /// As a `Tai` (TS 29.571).
    pub fn tai_json(&self) -> serde_json::Value {
        tai_json(&self.tai.0, self.tai.1, self.nid.as_deref())
    }

    /// As an `Ncgi` (TS 29.571).
    pub fn ncgi_json(&self) -> serde_json::Value {
        let (plmn, cell) = &self.ncgi;
        let mut ncgi = serde_json::json!({
            "plmnId": { "mcc": plmn.mcc, "mnc": plmn.mnc },
            "nrCellId": format!("{cell:09x}"),
        });
        if let Some(nid) = &self.nid {
            ncgi["nid"] = nid.as_str().into();
        }
        ncgi
    }
}

/// A `Tai` (TS 29.571), of an SNPN with `nid`.
pub(crate) fn tai_json(plmn: &corus_nas::types::PlmnId, tac: u32, nid: Option<&str>) -> serde_json::Value {
    let mut tai = serde_json::json!({
        "plmnId": { "mcc": plmn.mcc, "mnc": plmn.mnc },
        "tac": format!("{tac:06x}"),
    });
    if let Some(nid) = nid {
        tai["nid"] = nid.into();
    }
    tai
}

/// A new N2 connection for a UE in CM-IDLE: its INITIAL UE MESSAGE.
#[derive(Debug)]
pub struct Reconnect {
    pub amf_ue_ngap_id: u64,
    pub ran_ue_ngap_id: u32,
    pub gnb: mpsc::Sender<N2Out>,
    pub nas: Vec<u8>,
    pub tai: Option<Location>,
}

/// How one authentication attempt ended.
enum Attempt {
    /// Authenticated: the SUPI and K_SEAF.
    Done(String, [u8; 32]),
    /// 5G-AKA synch failure: try again with this resynchronisation info.
    Resynchronise(Value),
    /// The UE's answer was not a response.
    Failed(GmmMessage),
}

/// How the registered state ends.
enum Leave {
    /// The UE deregistered.
    Deregistered,
    /// The N2 connection was released: the UE is in CM-IDLE.
    Idle,
}

/// Why a UE task ended early.
#[derive(Debug)]
enum Abort {
    /// The procedure failed; the UE context is released with this cause.
    Release(corus_ngap::Cause),
    /// The association is gone, or the gNB released the UE: nothing to send.
    Gone,
}

type Step<T> = Result<T, Abort>;

pub(crate) struct Ue {
    amf: Arc<Amf>,
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    gnb: mpsc::Sender<N2Out>,
    events: mpsc::Receiver<UeEvent>,
    /// A sender to this task, for routing by SUPI.
    events_tx: mpsc::Sender<UeEvent>,
    /// The TAI the UE reported (in INITIAL UE MESSAGE).
    tai: Option<Location>,
    supi: Option<String>,
    /// The UE's PEI (`imeisv-…` or `imei-…`), once it gave it.
    pei: Option<String>,
    /// The UE's radio capability, as the gNB last indicated it.
    radio_capability: Option<ngap::RadioCapability>,
    /// The UE's DRX cycle, as it requested and the AMF accepted (TS 24.501
    /// §9.11.3.2A: 1 = 32 to 4 = 256 radio frames).
    drx: Option<u8>,
    /// The last DL NAS TRANSPORT messages sent: protected, plain, and
    /// whether it was sent again after a NAS Non Delivery Indication.
    recent_dl: std::collections::VecDeque<(Vec<u8>, Vec<u8>, bool)>,
    /// DL NAS TRANSPORT messages (plain) the gNB could not deliver for a
    /// handover, to send again once it ends (TS 24.501 §5.4.5.3.3).
    undelivered: Vec<Vec<u8>>,
    ue_security_capability: Option<UeSecurityCapability>,
    /// EAP-Success from the AUSF, for the SECURITY MODE COMMAND.
    eap_success: Option<Vec<u8>>,
    /// Secure exchange of NAS messages is established on this N1
    /// connection: a message passed the integrity check (TS 24.501
    /// §4.4.4.3).
    secure: bool,
    /// A 5GMM STATUS owed for a message that verified but was invalid.
    status_due: Option<u8>,
    requested_nssai: Option<Nssai>,
    /// The DNNs of the UE's LADN indication in its last REGISTRATION
    /// REQUEST, if it sent one (TS 24.501 §9.11.3.29).
    ladn_indication: Option<Vec<String>>,
    /// Registered for emergency services (TS 23.501 §5.16.4): its
    /// restrictions are not applied, and it has only emergency PDU sessions.
    emergency: bool,
    /// Registered for emergency services without authentication: no SUPI,
    /// the PEI its identity, NAS security with the null algorithms.
    unauthenticated: bool,
    /// The NSSF's selection for this registration, if it was asked.
    slice_selection: Option<slices::Selection>,
    /// Network slice-specific authentication and authorization.
    nssaa: nssaa::Nssaa,
    /// The gNB has no UE context for the UE, which was connected without
    /// INITIAL CONTEXT SETUP while it had no Allowed NSSAI: one is set up
    /// once it has.
    context_due: bool,
    security: Option<SecurityContext>,
    guti: Option<Guti>,
    /// The UE's previous 5G-GUTI, still valid until it confirms `guti`
    /// ([`configuration`]).
    old_guti: Option<Guti>,
    /// A REGISTRATION ACCEPT or CONFIGURATION UPDATE COMMAND waiting for
    /// the UE's COMPLETE.
    pending: Option<configuration::Pending>,
    /// The UE answered paging: it gets a new 5G-GUTI once connected.
    new_guti_due: bool,
    /// N1N2 transfers for the UE's PDU sessions that came while it was in
    /// CM-IDLE, held while it is paged (TS 23.502 §4.2.3.3): the sessions
    /// whose user plane the SMFs asked for, and N1 messages to deliver once
    /// it is connected.
    held: Vec<sessions::N1N2>,
    /// Where the gNB last reported the UE to be, not yet acted on.
    reported_location: Option<Location>,
    /// The UE's gNB reports each change of its serving cell (Location
    /// Reporting Control, TS 38.413 §8.12.1).
    location_reporting: bool,
    /// When the UE's location (`tai`) was last learnt.
    located_at: Option<chrono::DateTime<chrono::Utc>>,
    /// In CM-IDLE since then; `None` in CM-CONNECTED.
    idle_since: Option<chrono::DateTime<chrono::Utc>>,
    /// Those waiting to reach the UE ([`reach`]).
    waiting: Vec<reach::Reach>,
    /// The gNB was asked for a direct location report for them.
    location_asked: bool,
    /// Its NSSAI or service area changed in CM-IDLE: the UE gets them
    /// once connected.
    nssai_due: bool,
    /// The UDM notified a change of its subscription, not yet fetched.
    subscription_stale: bool,
    /// Steering of roaming information and a UE parameters update to send
    /// the UE, and those sent that it is to acknowledge ([`ue_update`]).
    sor_due: Option<ue_update::Delivery>,
    upu_due: Option<ue_update::Delivery>,
    sor_sent: Option<ue_update::Delivery>,
    upu_sent: Option<ue_update::Delivery>,
    /// Its subscription at the UDM to changes of its data (URI).
    sdm_subscription: Option<String>,
    sessions: std::collections::HashMap<u8, sessions::PduSession>,
    /// From the UDM; `None` if it could not be fetched.
    subscription: Option<subscription::Subscription>,
    /// The AM policy association at the PCF, if there is one.
    am_policy: Option<policy::AmPolicy>,
    /// The UE policy association at the PCF (its URI), if there is one.
    ue_policy: Option<String>,
    /// N1 messages for no PDU session (UE policy from the PCF, SMS from the
    /// SMSF, LPP from an LMF), and NRPPa for its gNB, not yet sent: the UE
    /// was not reachable, or a procedure was under way.
    n1_pending: Vec<positioning::ToUe>,
    /// The LCS correlation ID of the positioning each LMF (by its routing
    /// information) last sent the UE or its gNB a message for.
    lcs_correlations: std::collections::HashMap<Vec<u8>, String>,
    /// Whether the UE asked for SMS over NAS (5GS update type), and the
    /// SMSF that has its SMS context, once activated.
    sms_requested: bool,
    smsf: Option<String>,
    /// The initial NAS message of a reconnection, not yet handled.
    pending_nas: Vec<u8>,
    /// A reconnection that arrived while a release was under way.
    stashed: Option<Reconnect>,
    /// The UE's mobile reachable timer expired (for event exposure).
    implicitly_deregistered: bool,
    /// The UDM's deregistration of the UE, not yet acted on.
    deregistration: Option<Deregistration>,
    /// The gNB is to get a new Mobility Restriction List with the next
    /// DOWNLINK NAS TRANSPORT.
    restrictions_due: bool,
    /// This AMF is registered at the UDM for the UE (Nudm_UECM, U1): it
    /// purges the UE's context there when it goes (TS 23.502 §4.5.3).
    udm_registered: bool,
    /// The UE's PDU sessions moved to another AMF or the MME: not
    /// released when its context is.
    sessions_moved: bool,
    /// Restored from a context another AMF of the set saved: this AMF
    /// takes the UE over ([`Ue::take_over`]).
    taken_over: bool,
    /// The UE's context went to a new AMF, which has not yet said whether
    /// it took the UE (UEContextTransfer, TS 29.518 §5.2.2.2.1): how long
    /// the UDM's notification that the UE is registered there waits for it
    /// (TS 23.502 §4.2.2.2.2 steps 5 and 14d).
    transfer_pending: Option<tokio::time::Instant>,
    /// Another AMF serves the UE now: this one drops its context without
    /// deregistering it.
    successor: Option<deregistration::Successor>,
    /// Saves the UE's context in the UDSF ([`context`]), once started.
    writer: Option<tokio::sync::watch::Sender<context::Keep>>,
    /// The context last handed to it.
    last_kept: Option<context::Kept>,
    /// A restored UE's mobile reachable deadline, from its Record.
    reachable_until: Option<chrono::DateTime<chrono::Utc>>,
}

impl Ue {
    pub(crate) fn new(
        amf: Arc<Amf>,
        amf_ue_ngap_id: u64,
        ran_ue_ngap_id: u32,
        gnb: mpsc::Sender<N2Out>,
        events: (mpsc::Sender<UeEvent>, mpsc::Receiver<UeEvent>),
        tai: Option<Location>,
    ) -> Self {
        let (events_tx, events) = events;
        let mut ue = Ue {
            amf,
            amf_ue_ngap_id,
            ran_ue_ngap_id,
            gnb,
            events,
            events_tx,
            tai,
            supi: None,
            pei: None,
            radio_capability: None,
            drx: None,
            recent_dl: Default::default(),
            undelivered: Vec::new(),
            ue_security_capability: None,
            eap_success: None,
            secure: false,
            status_due: None,
            requested_nssai: None,
            ladn_indication: None,
            emergency: false,
            unauthenticated: false,
            slice_selection: None,
            nssaa: nssaa::Nssaa::default(),
            context_due: false,
            security: None,
            guti: None,
            old_guti: None,
            pending: None,
            new_guti_due: false,
            held: Vec::new(),
            reported_location: None,
            location_reporting: false,
            located_at: None,
            idle_since: None,
            waiting: Vec::new(),
            location_asked: false,
            nssai_due: false,
            subscription_stale: false,
            sor_due: None,
            upu_due: None,
            sor_sent: None,
            upu_sent: None,
            sdm_subscription: None,
            sessions: Default::default(),
            subscription: None,
            am_policy: None,
            ue_policy: None,
            n1_pending: Vec::new(),
            lcs_correlations: std::collections::HashMap::new(),
            sms_requested: false,
            smsf: None,
            pending_nas: Vec::new(),
            stashed: None,
            implicitly_deregistered: false,
            deregistration: None,
            udm_registered: false,
            restrictions_due: false,
            sessions_moved: false,
            taken_over: false,
            transfer_pending: None,
            successor: None,
            writer: None,
            last_kept: None,
            reachable_until: None,
        };
        if ue.tai.is_some() {
            ue.located_now();
        }
        ue
    }

    /// Run the UE until it deregisters, its registration fails, or it stays
    /// unreachable in CM-IDLE.
    pub(crate) async fn run(mut self, initial_nas: Vec<u8>) {
        let outcome = self.register(&initial_nas).await;
        if outcome.is_ok() {
            self.keep(true, false);
        }
        self.serve(outcome).await;
    }

    /// Run a UE restored from its kept context ([`context`]): it is in
    /// CM-IDLE until it comes back. One last saved in CM-CONNECTED has lost
    /// its N2 connection with the AMF that served it: its sessions' user
    /// plane is deactivated.
    pub(crate) async fn run_restored(
        mut self,
        connected: bool,
        reachable_until: Option<chrono::DateTime<chrono::Utc>>,
    ) {
        if let Some(supi) = self.supi.clone() {
            self.amf.add_supi(&supi, self.events_tx.clone());
        }
        if let Some(guti) = self.guti.clone() {
            self.amf.claim_guti(&guti, self.events_tx.clone());
        }
        if connected {
            self.deactivate_sessions().await;
        }
        if std::mem::take(&mut self.taken_over) {
            self.take_over().await;
        }
        self.reachable_until = reachable_until;
        self.report_status(false);
        let outcome = self.idle().await;
        self.serve(outcome).await;
    }

    /// A kept context nobody restored expired: the UE is implicitly
    /// deregistered, its sessions, policy associations and SMS context
    /// released.
    pub(crate) async fn expire(mut self) {
        self.implicitly_deregistered = true;
        self.last_kept = None;
        if let Some(supi) = self.supi.clone() {
            self.amf.add_supi(&supi, self.events_tx.clone());
        }
        self.serve(Err(Abort::Gone)).await;
    }

    /// A kept context whose UE another AMF or the MME serves now, by the
    /// UDM's notification: drop it, with what of it did not move.
    pub(crate) async fn drop_kept(mut self, deregistration: Deregistration) {
        self.udm_registered = false;
        self.leave_to_other(deregistration);
        if let Some(supi) = self.supi.clone() {
            self.amf.add_supi(&supi, self.events_tx.clone());
        }
        self.serve(Err(Abort::Gone)).await;
    }

    /// Serve the registered UE in CM-CONNECTED (after `outcome`, of
    /// registration or of coming back from CM-IDLE) until it deregisters or
    /// is lost, then release what it had.
    async fn serve(mut self, mut outcome: Step<()>) {
        while outcome.is_ok() {
            self.report_status(true);
            outcome = match self.registered().await {
                Ok(Leave::Deregistered) => break,
                Ok(Leave::Idle) => {
                    self.report_status(false);
                    self.idle().await
                }
                Err(abort) => Err(abort),
            };
        }
        match outcome {
            Ok(()) | Err(Abort::Gone) => {}
            Err(Abort::Release(cause)) => {
                let _ = self.release(cause).await;
            }
        }
        for guti in [&self.guti, &self.old_guti].into_iter().flatten() {
            self.amf.free_guti(guti);
        }
        if let Some(supi) = self.supi.clone() {
            let supi = &supi;
            self.amf.remove_supi(supi, &self.events_tx);
            if self.amf.ue_by_supi(supi).is_some() {
                // Registered afresh in another task.
            } else if let Some(successor) = self.successor {
                // Registered with another AMF, not deregistered: the AUSF
                // and the UDM are not told.
                if successor == deregistration::Successor::OtherSet {
                    self.forget();
                }
                self.amf.events.moved(supi);
            } else {
                self.forget();
                let reason = if self.implicitly_deregistered {
                    "MAX_DETECTION_TIME_EXPIRED"
                } else {
                    "DEREGISTERED"
                };
                self.amf
                    .events
                    .deregistered(&self.amf.nf_instance_id.to_string(), supi, reason);
                if !self.unauthenticated {
                    self.deregister_at_ausf(supi).await;
                }
                if self.udm_registered {
                    self.purge_at_udm(supi).await;
                }
            }
        }
        if self.successor == Some(deregistration::Successor::SameSet { took_over: true }) {
            // The AMF that took the UE over has them.
            self.sdm_subscription = None;
            self.am_policy = None;
            self.ue_policy = None;
        }
        if !self.sessions_moved {
            self.release_sessions().await;
        }
        self.unsubscribe_from_changes().await;
        self.delete_am_policy().await;
        self.delete_ue_policy().await;
        // With a new AMF, the UE's SMS context at the SMSF is that AMF's.
        if !self.sessions_moved && self.successor.is_none() {
            self.deactivate_sms().await;
        }
        self.amf.remove_ue(self.amf_ue_ngap_id);
        tracing::debug!(amf_ue_ngap_id = self.amf_ue_ngap_id, supi = ?self.supi, "UE context removed");
    }

    // ---- Event exposure --------------------------------------------------

    /// The UE's presence in the service area of `dnn`, if it is an LADN.
    pub(crate) fn ladn_presence(&self, dnn: Option<&str>) -> Option<&'static str> {
        let dnn = dnn?;
        let ladn = self.amf.config.ladns.iter().find(|l| l.dnn.eq_ignore_ascii_case(dnn))?;
        Some(ladn.presence(self.tai.as_ref().map(|l| l.tai.1)))
    }

    /// Have the UE's gNB report each change of its serving cell while an
    /// event subscription follows the UE's location or areas of interest,
    /// and stop it when none does (TS 38.413 §8.12.1, TS 23.502 §4.10).
    async fn follow_location(&mut self) -> Step<()> {
        let wanted = self
            .supi
            .as_deref()
            .is_some_and(|supi| self.amf.events.wants_location(supi, &self.identities()));
        if wanted == self.location_reporting {
            return Ok(());
        }
        tracing::debug!(
            amf_ue_ngap_id = self.amf_ue_ngap_id,
            wanted,
            "location reporting control"
        );
        let reporting = match wanted {
            true => ngap::LocationReporting::CellChanges,
            false => ngap::LocationReporting::Stop,
        };
        let pdu = ngap::location_reporting_control(self.amf_ue_ngap_id, self.ran_ue_ngap_id, reporting);
        self.send_ngap(&pdu).await?;
        self.location_reporting = wanted;
        Ok(())
    }

    /// The gNB reported where the UE is: event exposure hears it, and the
    /// SMFs too if its tracking area changed (TS 29.502 `ueLocation`).
    async fn located(&mut self, location: Location) {
        let moved = self.tai.as_ref().map(|l| &l.tai) != Some(&location.tai);
        self.tai = Some(location);
        self.located_now();
        self.report_status(true);
        if moved {
            self.report_location(&[]).await;
        }
    }

    /// What event subscriptions may know the UE by, other than its SUPI.
    fn identities(&self) -> crate::events::Identities {
        let subscription = self.subscription.as_ref();
        crate::events::Identities {
            gpsi: subscription.and_then(|s| s.msisdn.clone()),
            groups: subscription.map(|s| s.groups.clone()).unwrap_or_default(),
        }
    }

    /// Tell event exposure the registered UE's status
    /// ([`crate::events`]): in CM-CONNECTED or not, and where it is.
    pub(crate) fn report_status(&self, connected: bool) {
        let Some(supi) = &self.supi else {
            return;
        };
        let status = crate::events::UeStatus {
            connected,
            location: self.tai.clone(),
            identities: self.identities(),
        };
        self.amf
            .events
            .update(&self.amf.nf_instance_id.to_string(), supi, status);
    }

    /// Register this AMF as the UE's at the UDM (Nudm_UECM_Registration,
    /// TS 23.502 §4.2.2.2.2 step 14a), before the UE's subscription is
    /// fetched and its registration accepted. `initial`: an initial
    /// registration (`initialRegistrationInd`). The UDM's refusal, or its
    /// failure, rejects the registration; without a UDM at all the AMF
    /// carries on, as it does for the subscription.
    async fn register_at_udm(&mut self, initial: bool) -> Step<()> {
        let supi = self.supi.clone().expect("authenticated");
        let cause = match self.amf.register_at_udm(&supi, self.pei.as_deref(), initial).await {
            Ok(()) => {
                self.udm_registered = true;
                return Ok(());
            }
            Err(crate::UecmFailure::NoUdm(e)) => {
                tracing::warn!(%supi, error = %e, "no UDM to register at");
                return Ok(());
            }
            Err(crate::UecmFailure::Refused { status, cause }) => {
                tracing::warn!(%supi, %status, ?cause, "the UDM refused the UECM registration");
                match cause.as_deref() {
                    Some("ROAMING_NOT_ALLOWED") => {
                        self.not_authorized_for_snpn().unwrap_or(gmm_cause::PLMN_NOT_ALLOWED)
                    }
                    Some("USER_NOT_FOUND" | "UNKNOWN_5GS_SUBSCRIPTION") => self
                        .not_authorized_for_snpn()
                        .unwrap_or(gmm_cause::FIVEGS_SERVICES_NOT_ALLOWED),
                    // As for the subscription's own restrictions.
                    Some("ACCESS_NOT_ALLOWED") => gmm_cause::N1_MODE_NOT_ALLOWED,
                    Some("RAT_NOT_ALLOWED") => gmm_cause::NO_SUITABLE_CELLS_IN_TRACKING_AREA,
                    _ if status.is_client_error() => gmm_cause::FIVEGS_SERVICES_NOT_ALLOWED,
                    _ => gmm_cause::PROTOCOL_ERROR,
                }
            }
            Err(crate::UecmFailure::Failed(e)) => {
                tracing::warn!(%supi, error = %e, "UECM registration at the UDM failed");
                gmm_cause::PROTOCOL_ERROR
            }
        };
        self.reject_registration(cause).await?;
        Err(Abort::Release(cause::unspecified()))
    }

    /// The REGISTRATION REJECT cause in an SNPN for a UE that has no
    /// subscription, or whose home network does not authorize the SNPN (TS
    /// 23.501 §5.30.2.5): #75, so that it does not try again, or #74 if the
    /// SNPN's ID is not unique (a self-assigned NID, of assignment mode 1, TS
    /// 23.003 §12.7.1). The causes of a PLMN (#11, #73) mean nothing
    /// there. `None` in a PLMN.
    fn not_authorized_for_snpn(&self) -> Option<u8> {
        self.amf.config.guami.nid.as_deref().map(|nid| {
            if nid.starts_with('1') {
                gmm_cause::TEMPORARILY_NOT_AUTHORIZED_FOR_SNPN
            } else {
                gmm_cause::PERMANENTLY_NOT_AUTHORIZED_FOR_SNPN
            }
        })
    }

    /// Purge the deregistered UE's context at the UDM (TS 23.502 §4.5.3);
    /// a failure is logged.
    async fn purge_at_udm(&mut self, supi: &str) {
        match self.amf.purge_at_udm(supi).await {
            Ok(()) => tracing::info!(%supi, "UE context purged at the UDM"),
            Err(e) => tracing::warn!(%supi, error = %e, "purging the UE context at the UDM failed"),
        }
        self.udm_registered = false;
    }

    /// Tell the AUSF the deregistered UE's K_AUSF can go (AMF U5); a
    /// failure is logged.
    async fn deregister_at_ausf(&self, supi: &str) {
        match self.amf.ausf_deregister(supi).await {
            Ok(()) => tracing::debug!(%supi, "UE deregistered at the AUSF"),
            Err(e) => tracing::warn!(%supi, error = %e, "deregistering the UE at the AUSF failed"),
        }
    }

    // ---- Registration ----------------------------------------------------

    async fn register(&mut self, initial_nas: &[u8]) -> Step<()> {
        let request = self.initial_registration_request(initial_nas)?;
        let GmmBody::RegistrationRequest {
            registration_type,
            mobile_identity,
            ..
        } = &request.body
        else {
            unreachable!("checked by initial_registration_request")
        };
        let kind = registration_type.kind;
        tracing::info!(
            amf_ue_ngap_id = self.amf_ue_ngap_id,
            registration_type = kind,
            "registration request"
        );
        self.take_registration_ies(&request);
        // Emergency registration (TS 23.501 §5.16.4, TS 24.501 §5.5.1.2):
        // only where emergency services are supported, and for a UE that
        // can be authenticated; one known by its IMEI alone is not (#5,
        // TS 24.501 §5.5.1.2.6).
        if kind == corus_nas::gmm::RegistrationType::EMERGENCY {
            let by_pei = matches!(mobile_identity, MobileIdentity::Imei(_) | MobileIdentity::Imeisv(_));
            let cause = if !self.amf.config.emergency.supported {
                Some(gmm_cause::PROTOCOL_ERROR)
            } else if by_pei && !self.amf.config.emergency.unauthenticated {
                Some(gmm_cause::PEI_NOT_ACCEPTED)
            } else {
                None
            };
            if let Some(cause) = cause {
                tracing::warn!(
                    amf_ue_ngap_id = self.amf_ue_ngap_id,
                    cause,
                    "emergency registration refused"
                );
                self.reject_registration(cause).await?;
                return Err(Abort::Release(cause::unspecified()));
            }
            self.emergency = true;
        }

        // A 5G-GUTI of another AMF's: the UE's context from it, which spares
        // asking for its identity and authenticating it (ADR 0022 §2).
        let transfer = match mobile_identity {
            MobileIdentity::Guti(guti) if !self.emergency => {
                self.transfer_from(guti, initial_nas, kind == corus_nas::gmm::RegistrationType::INITIAL)
                    .await
            }
            _ => None,
        };
        let (old_amf, sessions) = match transfer {
            Some((old, status)) => {
                // An initial registration: the UE has no session.
                let status = if kind == corus_nas::gmm::RegistrationType::INITIAL {
                    Some(idle::to_psi_bitmap([]))
                } else {
                    status
                };
                (Some(old), Some(status))
            }
            None => (None, None),
        };
        if old_amf.is_none() {
            self.identify_and_secure(mobile_identity).await?;
        } else if self.ue_security_capability.is_none() {
            self.reject_registration(gmm_cause::UE_SECURITY_CAPABILITIES_MISMATCH)
                .await?;
            return Err(Abort::Release(cause::unspecified()));
        }
        let outcome = self.complete_registration(kind, sessions).await;
        if let Some(old) = &old_amf {
            self.report_transfer(old, outcome.is_ok()).await;
        }
        outcome
    }

    /// The UE's identity and NAS security context, for a UE whose context
    /// this AMF does not have.
    async fn identify_and_secure(&mut self, mobile_identity: &MobileIdentity) -> Step<()> {
        // Overloaded: a new registration backs off for T3346 (TS 23.501
        // §5.19.5.2, TS 24.501 §5.5.1.2.5), but for emergency services.
        if self.amf.overloaded() && !self.emergency {
            tracing::warn!(
                amf_ue_ngap_id = self.amf_ue_ngap_id,
                "registration refused: the AMF is overloaded"
            );
            self.reject_registration(gmm_cause::CONGESTION).await?;
            return Err(Abort::Release(cause::unspecified()));
        }

        // The UE's identity: a SUCI (asked for, if a 5G-GUTI this AMF has
        // no context for came: one it has goes to that UE's task), or for
        // emergency services where unauthenticated ones are allowed, its
        // IMEI (TS 33.501 §10.2.2, TS 23.501 §5.16.4.3).
        let suci = match mobile_identity {
            // Only for emergency services: checked above.
            MobileIdentity::Imei(imei) if self.emergency => {
                self.pei = Some(format!("imei-{imei}"));
                None
            }
            MobileIdentity::Imeisv(imeisv) if self.emergency => {
                self.pei = Some(format!("imeisv-{imeisv}"));
                None
            }
            identity => Some(match identity.suci_string() {
                Some(suci) => suci,
                None => self.identify().await?,
            }),
        };
        if self.ue_security_capability.is_none() {
            self.reject_registration(gmm_cause::UE_SECURITY_CAPABILITIES_MISMATCH)
                .await?;
            return Err(Abort::Release(cause::unspecified()));
        }
        // Authenticated, or, where it fails and unauthenticated emergency
        // services are allowed, not.
        let keys = match suci {
            None => None,
            Some(suci) => match self.authenticate(&suci).await {
                Ok(keys) => Some(keys),
                Err(Abort::Release(_)) if self.unauthenticated_allowed() => {
                    tracing::warn!(
                        amf_ue_ngap_id = self.amf_ue_ngap_id,
                        "authentication failed; registering for emergency services unauthenticated"
                    );
                    None
                }
                Err(e) => return Err(e),
            },
        };
        match keys {
            Some((ksi, kseaf)) => {
                self.security_mode(ksi, kseaf).await?;
            }
            None => {
                self.unauthenticated_security_mode().await?;
                // Its PEI is its identity.
                let Some(pei) = self.pei.clone() else {
                    tracing::warn!(
                        amf_ue_ngap_id = self.amf_ue_ngap_id,
                        "no PEI from an unauthenticated UE"
                    );
                    self.reject_registration(gmm_cause::PEI_NOT_ACCEPTED).await?;
                    return Err(Abort::Release(cause::unspecified()));
                };
                self.amf.add_supi(&pei, self.events_tx.clone());
            }
        }
        Ok(())
    }

    /// The rest of registration, once the UE's identity and NAS security
    /// context are known. `sessions`: for a context transferred from another
    /// AMF, the PDU session status the UE sent.
    async fn complete_registration(&mut self, kind: u8, sessions: Option<Option<Vec<u8>>>) -> Step<()> {
        self.check_equipment().await?;
        if !self.unauthenticated {
            self.register_at_udm(kind == corus_nas::gmm::RegistrationType::INITIAL)
                .await?;
            self.fetch_subscription().await?;
        }
        // Not for emergency services (TS 24.501 §5.5.1.2.4).
        if let Some(cause) = self.registration_restricted().filter(|_| !self.emergency) {
            tracing::warn!(
                amf_ue_ngap_id = self.amf_ue_ngap_id,
                cause,
                "registration restricted here"
            );
            self.reject_registration(cause).await?;
            return Err(Abort::Release(cause::unspecified()));
        }
        self.subscribe_to_changes().await;
        self.select_slices().await;
        if self.allowed_nssai().is_empty() && self.pending_nssai().is_empty() && !self.emergency {
            tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, "no subscribed slice is served");
            self.reject_registration(gmm_cause::NO_NETWORK_SLICES_AVAILABLE).await?;
            return Err(Abort::Release(cause::unspecified()));
        }
        // Sessions transferred from the old AMF: served from here, and those
        // the UE no longer has released (TS 23.502 §4.2.2.2.2 steps 18, 19).
        if let Some(status) = sessions {
            if let Some(supi) = self.supi.clone() {
                self.serve_sessions_here(&supi).await;
            }
            self.sync_sessions(status.as_deref()).await;
        }
        self.create_am_policy().await;
        self.create_ue_policy().await;
        self.activate_sms().await;
        self.accept_registration(kind).await
    }

    /// The initial NAS message must be a REGISTRATION REQUEST. One that is
    /// integrity protected (from a context this AMF does not have) is read
    /// without checking, and the UE is authenticated anew (TS 24.501
    /// §4.4.4.3).
    fn initial_registration_request(&self, octets: &[u8]) -> Step<GmmMessage> {
        let message = match decode(octets) {
            Ok(NasMessage::Gmm(m)) => m,
            Ok(NasMessage::Protected(p)) if !p.is_ciphered() => {
                GmmMessage::decode(&p.message).map_err(|_| Abort::Release(cause::unspecified()))?
            }
            _ => {
                tracing::warn!(
                    amf_ue_ngap_id = self.amf_ue_ngap_id,
                    "initial NAS message not understood"
                );
                return Err(Abort::Release(cause::unspecified()));
            }
        };
        if !matches!(message.body, GmmBody::RegistrationRequest { .. }) {
            tracing::warn!(
                amf_ue_ngap_id = self.amf_ue_ngap_id,
                message_type = message.message_type(),
                "only registration is supported as an initial NAS message"
            );
            return Err(Abort::Release(cause::unspecified()));
        }
        Ok(message)
    }

    fn take_registration_ies(&mut self, request: &GmmMessage) {
        if let Some(cap) = request.ies.get(iei::UE_SECURITY_CAPABILITY)
            && let Ok(cap) = UeSecurityCapability::decode(cap)
        {
            self.ue_security_capability = Some(cap);
        }
        if let Some(update) = request.ies.get(iei::UPDATE_TYPE_5GS) {
            self.sms_requested = update.first().is_some_and(|o| o & 0x01 != 0);
            // NG-RAN-RCU: the UE's radio capability changed; the gNB will
            // indicate the new one (TS 23.502 §5.4.4.1).
            if update.first().is_some_and(|o| o & 0x02 != 0) {
                self.radio_capability = None;
            }
        }
        if let Some(nssai) = request.ies.get(iei::REQUESTED_NSSAI)
            && let Ok(nssai) = Nssai::decode(nssai)
        {
            self.requested_nssai = Some(nssai);
        }
        // Each request says afresh which LADNs the UE asks about.
        self.ladn_indication = request.ies.get(iei::LADN_INDICATION).map(ladn::indicated_dnns);
        // Accepted as requested; "not specified" leaves the gNB's default
        // (TS 24.501 §5.5.1.2.4).
        if let Some(drx) = request.ies.get(iei::DRX_PARAMETERS) {
            self.drx = drx.first().map(|o| o & 0x0f).filter(|d| (1..=4).contains(d));
        }
        // MICO mode is not offered: without a MICO indication in the
        // accept, the UE does not use it (TS 24.501 §5.3.6).
        if request.ies.half(iei::MICO_INDICATION).is_some() {
            tracing::debug!(amf_ue_ngap_id = self.amf_ue_ngap_id, "MICO mode requested; not offered");
        }
    }

    /// IDENTITY REQUEST for the SUCI (TS 24.501 §5.4.3).
    async fn identify(&mut self) -> Step<String> {
        let request = GmmMessage::new(GmmBody::IdentityRequest { identity_type: 1 });
        let answer = self.exchange_plain(&request).await?;
        let suci = match answer.body {
            GmmBody::IdentityResponse { mobile_identity } => mobile_identity.suci_string(),
            _ => None,
        };
        match suci {
            Some(suci) => Ok(suci),
            None => {
                self.reject_registration(gmm_cause::UE_IDENTITY_CANNOT_BE_DERIVED)
                    .await?;
                Err(Abort::Release(cause::unspecified()))
            }
        }
    }

    /// Primary authentication, 5G-AKA (TS 33.501 §6.1.3.2) or EAP-AKA'
    /// (§6.1.3.1) as the AUSF chooses: returns the new key set's ngKSI, one
    /// the UE is not using (TS 24.501 §5.4.1.3.2), and K_SEAF.
    async fn authenticate(&mut self, supi_or_suci: &str) -> Step<(u8, [u8; 32])> {
        let ksi = self.security.as_ref().map_or(0, |c| (c.ngksi + 1) % 7);
        let serving_network_name = self.amf.serving_network_name();
        let mut resync: Option<Value> = None;
        // Who is authenticated: the UE's SUPI as the AMF has it, until the
        // UE gives its SUCI (once).
        let mut subject = supi_or_suci.to_string();
        let mut identified = subject.starts_with("suci-");
        // A resynchronisation, and an identification, each start a new
        // attempt.
        for _ in 0..3 {
            let started = self
                .amf
                .ausf_authenticate(&subject, &serving_network_name, resync.take())
                .await;
            let ctx = match started {
                Ok(ctx) => ctx,
                Err(e) => {
                    tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, error = %e, "authentication at the AUSF failed");
                    // The UE is to look for another network (TS 24.501
                    // §5.5.1.2.5), unless it goes on unauthenticated.
                    let cause = if e.is::<crate::ServingNetworkNotAuthorized>() {
                        self.not_authorized_for_snpn()
                            .or(Some(gmm_cause::SERVING_NETWORK_NOT_AUTHORIZED))
                    } else if e.is::<crate::NoSubscription>() {
                        self.not_authorized_for_snpn()
                    } else {
                        None
                    };
                    if let Some(cause) = cause.filter(|_| !self.unauthenticated_allowed()) {
                        self.reject_registration(cause).await?;
                    }
                    return Err(Abort::Release(cause::authentication_failure()));
                }
            };
            let answer = match ctx {
                crate::AuthContext::FiveGAka(ctx) => match self.five_g_aka(ksi, &ctx).await? {
                    Attempt::Done(supi, kseaf) => return self.authenticated(ksi, supi, kseaf),
                    Attempt::Resynchronise(info) => {
                        resync = Some(info);
                        continue;
                    }
                    Attempt::Failed(answer) => answer,
                },
                crate::AuthContext::EapAkaPrime { payload, session } => {
                    match self.eap_aka_prime(ksi, payload, &session).await? {
                        Attempt::Done(supi, kseaf) => return self.authenticated(ksi, supi, kseaf),
                        Attempt::Resynchronise(_) => unreachable!("the AUSF resynchronises EAP-AKA'"),
                        Attempt::Failed(answer) => answer,
                    }
                }
            };
            match answer.body {
                // The UE did not accept the network: perhaps the SUPI the
                // AMF took from its 5G-GUTI is not the UE's. Ask for its
                // SUCI and authenticate that (TS 24.501 §5.4.1.3.7 c, d).
                GmmBody::AuthenticationFailure {
                    cause: gmm_cause::MAC_FAILURE | gmm_cause::NON_5G_AUTHENTICATION_UNACCEPTABLE,
                } if !identified => {
                    tracing::info!(
                        amf_ue_ngap_id = self.amf_ue_ngap_id,
                        "UE rejected authentication; identifying it"
                    );
                    identified = true;
                    subject = self.identify().await?;
                }
                GmmBody::AuthenticationFailure { cause } => {
                    tracing::warn!(
                        amf_ue_ngap_id = self.amf_ue_ngap_id,
                        cause,
                        "UE rejected authentication"
                    );
                    return Err(Abort::Release(ngap::cause::authentication_failure()));
                }
                _ => return self.reject_authentication(None).await,
            }
        }
        self.reject_authentication(None).await
    }

    /// The UE is authenticated as `supi`.
    fn authenticated(&mut self, ksi: u8, supi: String, kseaf: [u8; 32]) -> Step<(u8, [u8; 32])> {
        // The UE's SUCI is another subscriber's than the context the AMF
        // had for it: that context is not the UE's, which registers afresh.
        if self.supi.as_ref().is_some_and(|old| *old != supi) {
            tracing::warn!(
                amf_ue_ngap_id = self.amf_ue_ngap_id,
                %supi,
                old = ?self.supi,
                "the UE is not the subscriber of its context"
            );
            return Err(Abort::Release(cause::authentication_failure()));
        }
        tracing::info!(amf_ue_ngap_id = self.amf_ue_ngap_id, %supi, "authenticated");
        self.amf.add_supi(&supi, self.events_tx.clone());
        self.supi = Some(supi);
        Ok((ksi, kseaf))
    }

    /// One 5G-AKA challenge (TS 33.501 §6.1.3.2).
    async fn five_g_aka(&mut self, ksi: u8, ctx: &crate::FiveGAka) -> Step<Attempt> {
        let mut request = GmmMessage::new(GmmBody::AuthenticationRequest {
            ngksi: Ngksi { mapped: false, ksi },
            abba: kdf::ABBA_INITIAL.to_vec(),
        });
        request.ies.set(iei::RAND, ctx.rand.to_vec()).expect("RAND fits");
        request.ies.set(iei::AUTN, ctx.autn.to_vec()).expect("AUTN fits");
        let answer = self.exchange_plain(&request).await?;
        match answer.body {
            GmmBody::AuthenticationResponse => {
                let Some(res_star) = answer.ies.get(iei::RES).and_then(|r| <[u8; 16]>::try_from(r).ok()) else {
                    return self.reject_authentication(None).await;
                };
                // The SEAF's check (TS 33.501 §6.1.3.2 step 9).
                if !ct_eq16(&kdf::hres_star(&ctx.rand, &res_star), &ctx.hxres_star) {
                    tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, "HRES* does not match HXRES*");
                    return self.reject_authentication(None).await;
                }
                match self.amf.ausf_confirm(&ctx.confirmation, &res_star).await {
                    Ok((supi, kseaf)) => Ok(Attempt::Done(supi, kseaf)),
                    Err(e) => {
                        tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, error = %e, "AUSF rejected the response");
                        self.reject_authentication(None).await
                    }
                }
            }
            GmmBody::AuthenticationFailure {
                cause: gmm_cause::SYNCH_FAILURE,
            } => {
                let Some(auts) = answer.ies.get(iei::AUTS) else {
                    return self.reject_authentication(None).await;
                };
                tracing::info!(amf_ue_ngap_id = self.amf_ue_ngap_id, "synch failure; resynchronising");
                Ok(Attempt::Resynchronise(
                    json!({ "rand": hex::encode(ctx.rand), "auts": hex::encode(auts) }),
                ))
            }
            _ => Ok(Attempt::Failed(answer)),
        }
    }

    /// EAP-AKA' (TS 33.501 §6.1.3.1, TS 24.501 §5.4.1.2): the AUSF's EAP
    /// requests go to the UE in AUTHENTICATION REQUEST, the UE's answers
    /// back in AUTHENTICATION RESPONSE, until the AUSF ends it. EAP-Success
    /// goes in the SECURITY MODE COMMAND that follows; EAP-Failure in
    /// AUTHENTICATION REJECT.
    async fn eap_aka_prime(&mut self, ksi: u8, mut payload: Vec<u8>, session: &str) -> Step<Attempt> {
        // The AUSF sends a new request only after a resynchronisation.
        for _ in 0..3 {
            let mut request = GmmMessage::new(GmmBody::AuthenticationRequest {
                ngksi: Ngksi { mapped: false, ksi },
                abba: kdf::ABBA_INITIAL.to_vec(),
            });
            request.ies.set(iei::EAP_MESSAGE, payload).expect("EAP message fits");
            let answer = self.exchange_plain(&request).await?;
            let Some(eap) = answer
                .ies
                .get(iei::EAP_MESSAGE)
                .filter(|_| matches!(answer.body, GmmBody::AuthenticationResponse))
            else {
                return Ok(Attempt::Failed(answer));
            };
            match self.amf.ausf_eap(session, eap).await {
                Ok(crate::EapAnswer::Ongoing(next)) => payload = next,
                Ok(crate::EapAnswer::Success { payload, supi, kseaf }) => {
                    self.eap_success = Some(payload);
                    return Ok(Attempt::Done(supi, kseaf));
                }
                Ok(crate::EapAnswer::Failure(failure)) => {
                    tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, "EAP-AKA' failed");
                    return self.reject_authentication(Some(failure)).await;
                }
                Err(e) => {
                    tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, error = %e, "EAP session at the AUSF failed");
                    return Err(Abort::Release(cause::authentication_failure()));
                }
            }
        }
        self.reject_authentication(None).await
    }

    /// AUTHENTICATION REJECT, with EAP-Failure for EAP-AKA'.
    async fn reject_authentication<T>(&mut self, eap_failure: Option<Vec<u8>>) -> Step<T> {
        // No AUTHENTICATION REJECT where the UE goes on unauthenticated
        // for emergency services (TS 24.501 §5.4.1.3.5).
        if self.unauthenticated_allowed() {
            return Err(Abort::Release(cause::authentication_failure()));
        }
        let mut reject = GmmMessage::new(GmmBody::AuthenticationReject);
        if let Some(failure) = eap_failure {
            reject.ies.set(iei::EAP_MESSAGE, failure).expect("EAP message fits");
        }
        self.send_nas(reject.encode().expect("encodes")).await?;
        Err(Abort::Release(cause::authentication_failure()))
    }

    /// NAS security mode control (TS 24.501 §5.4.2): select algorithms,
    /// take the new context into use and, with the UE's SECURITY MODE
    /// COMPLETE, its full REGISTRATION REQUEST, which is returned.
    /// An emergency registration may go on unauthenticated.
    fn unauthenticated_allowed(&self) -> bool {
        self.emergency && self.amf.config.emergency.unauthenticated
    }

    /// NAS security for a UE registered for emergency services without
    /// authentication (TS 33.501 §10.2.2): the null algorithms NIA0 and
    /// NEA0, and a K_AMF of the AMF's own, at random, which the UE does
    /// not share and NIA0 does not use.
    async fn unauthenticated_security_mode(&mut self) -> Step<Option<GmmMessage>> {
        let mut kamf = [0u8; 32];
        getrandom::fill(&mut kamf).expect("randomness");
        self.unauthenticated = true;
        self.supi = None;
        use corus_crypto::nas::{CipheringAlgorithm, IntegrityAlgorithm};
        self.security_mode_with(0, kamf, IntegrityAlgorithm::Nia0, CipheringAlgorithm::Nea0)
            .await
    }

    async fn security_mode(&mut self, ksi: u8, kseaf: [u8; 32]) -> Step<Option<GmmMessage>> {
        let capability = self.ue_security_capability.clone().expect("checked before");
        let Some((integrity, ciphering)) = self.amf.algorithms.select(&capability) else {
            tracing::warn!(
                amf_ue_ngap_id = self.amf_ue_ngap_id,
                "no common NAS security algorithms"
            );
            self.reject_registration(gmm_cause::UE_SECURITY_CAPABILITIES_MISMATCH)
                .await?;
            return Err(Abort::Release(cause::unspecified()));
        };
        let supi = self.supi.clone().expect("authenticated");
        // The IMSI's digits or the NAI (TS 33.501 Annex A.7.0).
        let identity = supi.split_once('-').map_or(supi.as_str(), |(_, value)| value);
        let kamf = kdf::kamf(&kseaf, identity, &kdf::ABBA_INITIAL);
        self.security_mode_with(ksi, kamf, integrity, ciphering).await
    }

    /// SECURITY MODE COMMAND with these algorithms and K_AMF.
    async fn security_mode_with(
        &mut self,
        ksi: u8,
        kamf: [u8; 32],
        integrity: corus_crypto::nas::IntegrityAlgorithm,
        ciphering: corus_crypto::nas::CipheringAlgorithm,
    ) -> Step<Option<GmmMessage>> {
        let capability = self.ue_security_capability.clone().expect("checked before");
        self.security = Some(SecurityContext::new(ksi, kamf, integrity, ciphering));
        self.secure = false;

        let mut command = GmmMessage::new(GmmBody::SecurityModeCommand {
            algorithms: NasSecurityAlgorithms {
                ciphering: ciphering as u8,
                integrity: integrity as u8,
            },
            ngksi: Ngksi { mapped: false, ksi },
            replayed_ue_security_capability: capability,
        });
        command.ies.set(iei::IMEISV_REQUEST, vec![0x01]).expect("defined");
        if let Some(success) = self.eap_success.take() {
            command.ies.set(iei::EAP_MESSAGE, success).expect("defined");
        }
        // RINMR: ask for the full initial NAS message (TS 24.501 §9.11.3.12).
        command
            .ies
            .set(iei::ADDITIONAL_SECURITY_INFORMATION, vec![0x02])
            .expect("defined");
        let command = command.encode().expect("encodes");

        let answer = self
            .exchange(
                |ue| ue.protect(header_type::INTEGRITY_PROTECTED_NEW_CONTEXT, &command),
                self.amf.t3560(),
            )
            .await?;
        match answer.body {
            GmmBody::SecurityModeComplete => {
                self.take_imeisv(&answer);
                let full = answer
                    .ies
                    .get(iei::NAS_MESSAGE_CONTAINER)
                    .and_then(|c| GmmMessage::decode(c).ok())
                    .filter(|m| matches!(m.body, GmmBody::RegistrationRequest { .. }));
                if let Some(full) = &full {
                    self.take_registration_ies(full);
                }
                tracing::info!(
                    amf_ue_ngap_id = self.amf_ue_ngap_id,
                    ?integrity,
                    ?ciphering,
                    "NAS security established"
                );
                Ok(full)
            }
            GmmBody::SecurityModeReject { cause } => {
                tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, cause, "security mode rejected");
                Err(Abort::Release(ngap::cause::unspecified()))
            }
            _ => Err(Abort::Release(ngap::cause::unspecified())),
        }
    }

    /// REGISTRATION ACCEPT in INITIAL CONTEXT SETUP REQUEST, then wait for
    /// REGISTRATION COMPLETE (the accept carries a new 5G-GUTI), retransmitting
    /// the accept on T3550 expiry. A UE that asked for a registration
    /// update (with a 5G-GUTI this AMF had no context for) learns that it
    /// has no PDU sessions.
    async fn accept_registration(&mut self, kind: u8) -> Step<()> {
        let amf = self.amf.clone();
        let guti = Guti {
            plmn: amf.config.guami.plmn(),
            amf_region_id: amf.config.guami.region_id,
            amf_set_id: amf.config.guami.set_id,
            amf_pointer: amf.config.guami.pointer,
            tmsi: self.new_tmsi().await,
        };
        self.guti = Some(guti.clone());
        let allowed = self.allowed_nssai();
        let mut accept = self.registration_accept(Some(&guti), false);
        // Steering of roaming information from the UDM (TS 23.122 C.2).
        if let Some(sor) = self.sor_for_accept() {
            accept.ies.set(iei::SOR_TRANSPARENT_CONTAINER, sor).expect("defined");
        }
        if kind != corus_nas::gmm::RegistrationType::INITIAL {
            accept
                .ies
                .set(
                    iei::PDU_SESSION_STATUS,
                    idle::to_psi_bitmap(self.sessions.keys().copied()),
                )
                .expect("defined");
        }
        let accept = accept.encode().expect("encodes");

        let nas = self.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &accept)?;
        if allowed.is_empty() {
            // Nothing for the gNB to serve until NSSAA allows a slice: no UE
            // context yet (TS 23.502 §4.2.9.1).
            self.context_due = true;
            self.send_nas(nas).await?;
        } else {
            self.set_up_registered_context(nas, &allowed).await?;
        }
        self.await_registration_complete(&accept, &guti).await
    }

    /// INITIAL CONTEXT SETUP REQUEST with the REGISTRATION ACCEPT.
    async fn set_up_registered_context(&mut self, nas: Vec<u8>, allowed: &[SNssai]) -> Step<()> {
        let amf = self.amf.clone();
        let kgnb = self.security.as_mut().expect("security established").start_as();
        let pdu = ngap::initial_context_setup_request(
            &amf.config,
            InitialContextSetup {
                amf_ue_ngap_id: self.amf_ue_ngap_id,
                ran_ue_ngap_id: self.ran_ue_ngap_id,
                allowed_nssai: allowed,
                ue_security_capability: self.ue_security_capability.as_ref().expect("checked"),
                kgnb,
                nas,
                sessions: Vec::new(),
                ue_ambr: self.ue_ambr(),
                rfsp: self.rfsp(),
                radio_capability: self.radio_capability.as_ref(),
                mobility_restrictions: self.mobility_restriction_list(),
            },
        );
        self.send_ngap(&pdu).await
    }

    /// Wait for the context setup outcome and REGISTRATION COMPLETE, in
    /// either order, sending `accept` again on T3550 expiry.
    async fn await_registration_complete(&mut self, accept: &[u8], guti: &Guti) -> Step<()> {
        let amf = self.amf.clone();
        let mut retransmissions = 0;
        let mut setup_done = false;
        loop {
            match tokio::time::timeout(amf.t3550(), self.recv()).await {
                Err(_) => {
                    retransmissions += 1;
                    if retransmissions > MAX_RETRANSMISSIONS {
                        tracing::warn!(
                            amf_ue_ngap_id = self.amf_ue_ngap_id,
                            "T3550 expired; registration aborted"
                        );
                        return Err(Abort::Release(cause::unspecified()));
                    }
                    let nas = self.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, accept)?;
                    self.send_nas(nas).await?;
                }
                Ok(None) | Ok(Some(UeEvent::N2Lost(_))) => return Err(Abort::Gone),
                Ok(Some(UeEvent::InitialContextSetupResponse { .. })) => setup_done = true,
                Ok(Some(UeEvent::InitialContextSetupFailure)) => {
                    tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, "initial context setup failed");
                    return Err(Abort::Release(cause::unspecified()));
                }
                Ok(Some(UeEvent::ReleaseRequest(_))) => return Err(Abort::Release(cause::normal_release())),
                Ok(Some(UeEvent::ReleaseComplete)) | Ok(Some(UeEvent::Superseded)) => return Err(Abort::Gone),
                Ok(Some(
                    UeEvent::N1N2(_)
                    | UeEvent::Nrppa { .. }
                    | UeEvent::SessionSetupResponse { .. }
                    | UeEvent::SessionReleaseResponse(_)
                    | UeEvent::SessionModifyResponse(_)
                    | UeEvent::Reconnect(_)
                    | UeEvent::PathSwitch(_)
                    | UeEvent::HandoverRequired(_)
                    | UeEvent::HandoverRequestAcknowledge(_)
                    | UeEvent::HandoverFailure
                    | UeEvent::HandoverNotify(_)
                    | UeEvent::HandoverCancel
                    | UeEvent::RanStatus(_)
                    | UeEvent::AmPolicyUpdate(_)
                    | UeEvent::N1Pending
                    | UeEvent::SessionN2(_)
                    | UeEvent::ModifyIndication(_)
                    // Taken by `recv`.
                    | UeEvent::SmContextReleased(_)
                    | UeEvent::SecondaryRatUsage(_)
                    // Noted by `recv`, acted on once registered.
                    | UeEvent::Located(_)
                    | UeEvent::LocationWanted
                    | UeEvent::RadioCapability(_)
                    | UeEvent::NasNotDelivered { .. }
                    // Only in CM-IDLE: the reply dropped refuses.
                    | UeEvent::ContextTransfer { .. }
                    | UeEvent::TransferStatus { .. }
                    // Only during a handover to or from another AMF.
                    | UeEvent::HandedOver
                    | UeEvent::RelocationCancelled
                    // Noted by `recv`, acted on once registered.
                    | UeEvent::Deregister(_)
                    | UeEvent::SubscriptionChanged
                    | UeEvent::Nssaa { .. }
                    // Taken by `recv`; answered once registered.
                    | UeEvent::Reach(_)
                    | UeEvent::ReachWanted,
                )) => {}
                Ok(Some(UeEvent::Uplink(octets))) => match self.uplink(&octets) {
                    Some(message) if matches!(message.body, GmmBody::RegistrationComplete) => {
                        self.sor_acknowledged_in(&message);
                        tracing::info!(
                            amf_ue_ngap_id = self.amf_ue_ngap_id,
                            supi = self.supi.as_deref().unwrap_or(""),
                            tmsi = format!("{:08x}", guti.tmsi),
                            context_setup = setup_done,
                            "registered"
                        );
                        return Ok(());
                    }
                    Some(other) => tracing::debug!(message_type = other.message_type(), "ignored during registration"),
                    None => {}
                },
            }
        }
    }

    /// REGISTRATION ACCEPT: a new 5G-GUTI if given, the UE's PDU sessions
    /// for an update; the TAI list, the Allowed NSSAI and T3512.
    fn registration_accept(&self, guti: Option<&Guti>, update: bool) -> GmmMessage {
        let mut accept = GmmMessage::new(GmmBody::RegistrationAccept {
            // 3GPP access; SMS over NAS allowed if it is activated (TS
            // 24.501 §9.11.3.6).
            // Registered for emergency services: bit 6.
            // NSSAA to be performed, with no S-NSSAI allowed meanwhile: bit 5.
            result: vec![
                0x01 | if self.smsf.is_some() { 0x08 } else { 0 }
                    | if self.emergency { 0x20 } else { 0 }
                    | if self.allowed_nssai().is_empty() && !self.pending_nssai().is_empty() {
                        0x10
                    } else {
                        0
                    },
            ],
        });
        if let Some(guti) = guti {
            accept
                .ies
                .set(iei::GUTI, MobileIdentity::Guti(guti.clone()).encode().expect("encodes"))
                .expect("defined");
        }
        if update {
            accept
                .ies
                .set(
                    iei::PDU_SESSION_STATUS,
                    idle::to_psi_bitmap(self.sessions.keys().copied()),
                )
                .expect("defined");
        }
        accept
            .ies
            .set(iei::TAI_LIST, self.tai_list().encode().expect("encodes"))
            .expect("defined");
        let allowed = self.allowed_nssai();
        if !allowed.is_empty() {
            accept
                .ies
                .set(iei::ALLOWED_NSSAI, Nssai(allowed).encode())
                .expect("defined");
        }
        let pending = self.pending_nssai();
        if !pending.is_empty() {
            accept
                .ies
                .set(iei::PENDING_NSSAI, Nssai(pending).encode())
                .expect("defined");
        }
        if let Some(rejected) = self.rejected_nssai() {
            accept.ies.set(iei::REJECTED_NSSAI, rejected).expect("defined");
        }
        // The slices the UE may use in this PLMN, when it asked for none or
        // for some it was not allowed (TS 24.501 §5.5.1.2.4).
        let allowed = self.allowed_nssai();
        let plain = |s: &SNssai| SNssai::new(s.sst, s.sd);
        let all_allowed = self
            .requested_nssai
            .as_ref()
            .is_some_and(|r| r.0.iter().all(|s| allowed.contains(&plain(s))));
        if !all_allowed {
            accept
                .ies
                .set(iei::CONFIGURED_NSSAI, Nssai(self.configured_nssai()).encode())
                .expect("defined");
        }
        accept
            .ies
            .set(iei::NETWORK_FEATURE_SUPPORT, self.network_feature_support())
            .expect("defined");
        // The LADNs the UE may use in its registration area (TS 24.501
        // §5.5.1.2.4).
        let ladns = self.ladn_information();
        if !ladns.is_empty() {
            accept.ies.set(iei::LADN_INFORMATION, ladns).expect("defined");
        }
        accept
            .ies
            .set(
                iei::T3502,
                vec![corus_nas::types::GprsTimer::from_seconds(self.amf.config.timers.t3502).octet()],
            )
            .expect("defined");
        if let Some(drx) = self.drx {
            accept.ies.set(iei::DRX_PARAMETERS, vec![drx]).expect("defined");
        }
        if let Some(r) = self.restrictions().filter(|r| r.service_area.is_some()) {
            accept
                .ies
                .set(
                    iei::SERVICE_AREA_LIST,
                    r.service_area_list(&self.amf.config.guami.plmn()),
                )
                .expect("defined");
        }
        accept
            .ies
            .set(
                iei::T3512,
                vec![corus_nas::types::GprsTimer3::from_seconds(self.amf.config.timers.t3512).octet()],
            )
            .expect("defined");
        accept
    }

    /// The UE's subscription from the UDM. Without a UDM to ask, the AMF
    /// carries on with the slices it serves; a UE the UDM has no data for is
    /// rejected (#62) for want of subscribed slices.
    async fn fetch_subscription(&mut self) -> Step<()> {
        let supi = self.supi.clone().expect("authenticated");
        match self.amf.subscription(&supi).await {
            Ok(Some(s)) => {
                tracing::info!(
                    amf_ue_ngap_id = self.amf_ue_ngap_id,
                    slices = s.default_slices.len() + s.other_slices.len(),
                    "subscription"
                );
                self.subscription = Some(s);
                self.take_ue_updates();
            }
            Ok(None) => {
                tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, %supi, "no access and mobility data at the UDM");
                self.subscription = Some(subscription::Subscription::default());
            }
            Err(e) => {
                tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, error = %e, "no subscription data; using the served slices");
            }
        }
        Ok(())
    }

    /// The Allowed NSSAI: from the subscription when there is one, else the
    /// requested slices this AMF serves, or all it serves.
    /// The configured NSSAI for this PLMN: the subscribed slices the AMF
    /// serves, or all it serves without a subscription.
    fn configured_nssai(&self) -> Vec<SNssai> {
        let served = &self.amf.slices;
        match &self.subscription {
            Some(s) => s
                .default_slices
                .iter()
                .chain(&s.other_slices)
                .filter(|n| served.contains(n))
                .cloned()
                .collect(),
            None => served.clone(),
        }
    }

    /// 5GS network feature support (TS 24.501 §9.11.3.5): IMS voice over
    /// PS over 3GPP access if configured, and emergency services in NR
    /// connected to 5GC (EMC 01) if supported. No emergency services
    /// fallback (EMF), no interworking without N26, no CIoT optimisations.
    fn network_feature_support(&self) -> Vec<u8> {
        let emc = if self.amf.config.emergency.supported { 0x04 } else { 0 };
        vec![u8::from(self.amf.config.ims_voice_over_ps) | emc, 0x00]
    }

    /// The emergency S-NSSAI (Emergency Configuration Data), or the AMF's
    /// first slice.
    pub(super) fn emergency_slice(&self) -> SNssai {
        self.amf
            .config
            .emergency
            .slice
            .as_ref()
            .and_then(|s| s.s_nssai().ok())
            .unwrap_or(self.amf.slices[0])
    }

    /// The Allowed NSSAI; for a UE registered for emergency services with
    /// none, the emergency S-NSSAI.
    fn allowed_nssai(&self) -> Vec<SNssai> {
        let allowed = self.subscribed_allowed_nssai();
        if allowed.is_empty() && self.emergency {
            return vec![self.emergency_slice()];
        }
        allowed
    }

    /// The Rejected NSSAI IE's value, if any S-NSSAI is rejected: by the
    /// NSSF, or for failed NSSAA.
    fn rejected_nssai(&self) -> Option<Vec<u8>> {
        let mut rejected = self
            .slice_selection
            .as_ref()
            .map(|s| s.rejected.clone())
            .unwrap_or_default();
        rejected.extend(self.nssaa_rejected());
        slices::Selection {
            allowed: Vec::new(),
            rejected,
        }
        .rejected_ie()
    }

    /// The Allowed NSSAI of the subscription, without the S-NSSAIs NSSAA
    /// has not allowed.
    fn subscribed_allowed_nssai(&self) -> Vec<SNssai> {
        self.nssaa_allowed(self.candidate_nssai())
    }

    /// The S-NSSAIs the UE would be allowed but for NSSAA.
    fn candidate_nssai(&self) -> Vec<SNssai> {
        if let Some(selection) = &self.slice_selection {
            return selection.allowed.clone();
        }
        let served = &self.amf.slices;
        let plain = |s: &SNssai| SNssai::new(s.sst, s.sd);
        let requested: Vec<SNssai> = self
            .requested_nssai
            .as_ref()
            .map(|r| r.0.iter().map(plain).collect())
            .unwrap_or_default();
        if let Some(subscription) = &self.subscription {
            return subscription.allowed(&requested, served);
        }
        let allowed: Vec<SNssai> = requested.into_iter().filter(|s| served.contains(s)).collect();
        if allowed.is_empty() { served.clone() } else { allowed }
    }

    /// The UE-AMBR (uplink, downlink) in bit/s: as the PCF authorised it,
    /// or subscribed, or the default.
    fn ue_ambr(&self) -> (u64, u64) {
        self.am_policy
            .as_ref()
            .and_then(|p| p.ue_ambr)
            .or_else(|| self.subscription.as_ref().and_then(|s| s.ue_ambr))
            .unwrap_or((ngap::UE_AMBR_BPS, ngap::UE_AMBR_BPS))
    }

    /// The RFSP index for the gNB, from the PCF.
    fn rfsp(&self) -> Option<u16> {
        self.am_policy.as_ref().and_then(|p| p.rfsp)
    }

    /// The subscription's mobility restrictions ([`restrictions`]).
    fn restrictions(&self) -> Option<&restrictions::MobilityRestrictions> {
        self.subscription.as_ref().map(|s| &s.restrictions)
    }

    /// The Mobility Restriction List for the gNB, if the UE has
    /// restrictions, or is in an SNPN.
    fn mobility_restriction_list(&self) -> Option<corus_ngap::MobilityRestrictionList> {
        let guami = &self.amf.config.guami;
        match self.restrictions().filter(|r| !r.is_empty()) {
            Some(r) => Some(ngap::mobility_restriction_list(guami, r)),
            None if guami.nid.is_some() => Some(ngap::mobility_restriction_list(guami, &Default::default())),
            None => None,
        }
    }

    /// The REGISTRATION REJECT cause for a UE that may not register here
    /// (TS 23.501 §5.3.4.1.1), if any: 5GC restricted (#27), NR restricted
    /// (#15, so that it looks for another RAT), or a forbidden TA (#12).
    fn registration_restricted(&self) -> Option<u8> {
        let r = self.restrictions()?;
        if r.core_network_restricted("5GC") {
            return Some(gmm_cause::N1_MODE_NOT_ALLOWED);
        }
        if r.rat_restricted("NR") {
            return Some(gmm_cause::NO_SUITABLE_CELLS_IN_TRACKING_AREA);
        }
        let tac = self.tai.as_ref()?.tai.1;
        r.forbidden_in(tac).then_some(gmm_cause::TRACKING_AREA_NOT_ALLOWED)
    }

    /// Whether the UE is in a non-allowed area, or outside its allowed
    /// area (TS 23.501 §5.3.4.1.1): it may only register and answer paging.
    fn service_restricted(&self) -> bool {
        match (self.restrictions(), &self.tai) {
            (Some(r), Some(l)) => !r.allowed_in(l.tai.1),
            _ => false,
        }
    }

    /// The UE's registration area, as TACs in the GUAMI's PLMN: the
    /// configured ones, the UE's current one first; or only that one, if the
    /// registration area is the current TA.
    fn registration_area(&self) -> Vec<u32> {
        let mut tacs: Vec<u32> = self.amf.config.tacs.clone();
        if let Some(Location {
            tai: (plmn, current), ..
        }) = &self.tai
            && *plmn == self.amf.config.guami.plmn()
            && let Some(at) = tacs.iter().position(|t| t == current)
        {
            tacs[..=at].rotate_right(1);
            if self.amf.config.registration_area == crate::config::RegistrationArea::Current {
                tacs.truncate(1);
            }
        }
        tacs
    }

    /// The TAI list for the UE: its registration area.
    fn tai_list(&self) -> TaiList {
        let tacs = self
            .registration_area()
            .iter()
            .map(|t| ngap::tac(*t).0.try_into().expect("3 octets"))
            .collect();
        TaiList(vec![PartialTaiList::Tacs {
            plmn: self.amf.config.guami.plmn(),
            tacs,
        }])
    }

    async fn reject_registration(&mut self, cause: u8) -> Step<()> {
        let mut reject = GmmMessage::new(GmmBody::RegistrationReject { cause });
        if cause == gmm_cause::CONGESTION {
            reject.ies.set(iei::T3346, self.t3346()).expect("defined");
        }
        let reject = reject.encode().expect("encodes");
        let nas = match self.security {
            Some(_) => self.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &reject)?,
            None => reject,
        };
        self.send_nas(nas).await
    }

    /// The back-off timer T3346 for #22, as a T3346 value IE (GPRS timer 2).
    fn t3346(&self) -> Vec<u8> {
        vec![corus_nas::types::GprsTimer::from_seconds(self.amf.config.overload.t3346).octet()]
    }

    // ---- Registered ------------------------------------------------------

    async fn registered(&mut self) -> Step<Leave> {
        self.send_n1_pending().await?;
        self.deliver_held().await?;
        // A UE that answered paging gets a new 5G-GUTI (TS 33.501 §6.12.3);
        // one whose slices changed in CM-IDLE, its new NSSAI.
        let (new_guti, nssai) = (
            std::mem::take(&mut self.new_guti_due),
            std::mem::take(&mut self.nssai_due),
        );
        if new_guti || nssai {
            self.configuration_update(new_guti, nssai).await?;
        }
        // The UE's kept context is renewed before it would expire.
        let renew = self.amf.mobile_reachable() / 2;
        loop {
            self.advance_nssaa().await?;
            if let Some(deregistration) = self.deregistration.take() {
                return self.network_deregistration(deregistration).await;
            }
            if std::mem::take(&mut self.subscription_stale) {
                self.subscription_changed(true).await?;
                continue;
            }
            self.deliver_ue_updates().await?;
            if let Some(location) = self.reported_location.take() {
                self.located(location).await;
            }
            self.reach_connected().await?;
            self.follow_location().await?;
            self.keep(true, false);
            let renew_at = tokio::time::Instant::now() + renew;
            let wake = [self.pending_deadline(), self.nssaa.deadline()]
                .into_iter()
                .flatten()
                .fold(renew_at, tokio::time::Instant::min);
            let event = match tokio::time::timeout_at(wake, self.recv()).await {
                Ok(event) => event,
                Err(_) if self.nssaa.deadline().is_some_and(|d| d <= tokio::time::Instant::now()) => {
                    self.nssaa_expired().await?;
                    continue;
                }
                Err(_)
                    if self
                        .pending_deadline()
                        .is_some_and(|d| d <= tokio::time::Instant::now()) =>
                {
                    self.pending_expired().await?;
                    continue;
                }
                Err(_) => {
                    self.keep(true, true);
                    continue;
                }
            };
            // Out of CM-CONNECTED, a pending procedure is over; both
            // 5G-GUTIs stay valid.
            if matches!(
                event,
                Some(UeEvent::N2Lost(_) | UeEvent::ReleaseComplete | UeEvent::ReleaseRequest(_))
            ) {
                self.pending = None;
                self.nssaa.connection_lost();
            }
            match event {
                None | Some(UeEvent::Superseded) => return Err(Abort::Gone),
                // The gNB lost the UE, or the association went down: the UE
                // is in CM-IDLE (TS 23.502 §4.2.6).
                Some(UeEvent::N2Lost(_)) | Some(UeEvent::ReleaseComplete) => {
                    self.deactivate_sessions().await;
                    return Ok(Leave::Idle);
                }
                // AN release (TS 23.502 §4.2.6), as for user inactivity.
                Some(UeEvent::ReleaseRequest(ran_cause)) => {
                    self.release(cause::normal_release()).await?;
                    self.deactivate_sessions_with(ran_cause.as_ref().and_then(corus_ngap::cause_indices))
                        .await;
                    return Ok(Leave::Idle);
                }
                Some(UeEvent::Reconnect(r)) => {
                    // A new connection while this one stands: the old one is
                    // stale (TS 38.413 §8.6.1).
                    tracing::info!(
                        amf_ue_ngap_id = self.amf_ue_ngap_id,
                        "new N2 connection; old one released"
                    );
                    let _ = self.release(cause::normal_release()).await;
                    self.deactivate_sessions().await;
                    self.amf.remove_ue(self.amf_ue_ngap_id);
                    self.connect(r);
                    match self.resume(false).await {
                        idle::Resumed::Connected => self.report_status(true),
                        idle::Resumed::Idle | idle::Resumed::Updated => return Ok(Leave::Idle),
                        idle::Resumed::Deregistered => return Err(Abort::Gone),
                    }
                }
                Some(UeEvent::InitialContextSetupResponse { .. } | UeEvent::InitialContextSetupFailure) => {}
                Some(UeEvent::PathSwitch(request)) => {
                    if !self.path_switch(request).await? {
                        self.undelivered.clear();
                        self.deactivate_sessions().await;
                        return Ok(Leave::Idle);
                    }
                    self.send_undelivered().await?;
                }
                Some(UeEvent::HandoverRequired(required)) => {
                    self.handover(required).await?;
                    self.send_undelivered().await?;
                }
                // Left over from a handover that has ended.
                Some(
                    UeEvent::HandoverRequestAcknowledge(_)
                    | UeEvent::HandoverFailure
                    | UeEvent::HandoverNotify(_)
                    | UeEvent::HandoverCancel
                    | UeEvent::RanStatus(_)
                    // Taken by `recv`.
                    | UeEvent::SmContextReleased(_)
                    | UeEvent::SecondaryRatUsage(_)
                    // Noted by `recv`, acted on once registered.
                    | UeEvent::Located(_)
                    | UeEvent::LocationWanted
                    | UeEvent::RadioCapability(_)
                    | UeEvent::NasNotDelivered { .. }
                    // Only in CM-IDLE: the reply dropped refuses.
                    | UeEvent::ContextTransfer { .. }
                    | UeEvent::TransferStatus { .. }
                    // Only during a handover to or from another AMF.
                    | UeEvent::HandedOver
                    | UeEvent::RelocationCancelled
                    // Acted on at the top of the loop.
                    | UeEvent::Deregister(_)
                    | UeEvent::SubscriptionChanged
                    | UeEvent::Nssaa { .. }
                    // Taken by `recv`; answered at the top of the loop.
                    | UeEvent::Reach(_)
                    | UeEvent::ReachWanted,
                ) => {}
                Some(UeEvent::N1N2(transfer)) => self.n1n2(transfer).await?,
                Some(UeEvent::SessionN2(n2)) => self.session_n2_info(n2).await,
                Some(UeEvent::ModifyIndication(sessions)) => self.modify_indication(sessions).await?,
                Some(UeEvent::AmPolicyUpdate(update)) => self.send_am_policy(update).await?,
                Some(UeEvent::N1Pending) => self.send_n1_pending().await?,
                Some(UeEvent::Nrppa { routing, pdu }) => self.nrppa_from_ran(routing, pdu).await,
                Some(UeEvent::SessionSetupResponse { setup, failed }) => {
                    self.session_setup_response(setup, failed).await?;
                }
                Some(UeEvent::SessionReleaseResponse(released)) => self.session_release_response(released).await?,
                Some(UeEvent::SessionModifyResponse(modified)) => self.session_modify_response(modified).await?,
                Some(UeEvent::Uplink(octets)) => {
                    let Some(message) = self.uplink(&octets) else {
                        if let Some(cause) = self.status_due.take() {
                            self.status(cause).await?;
                        }
                        continue;
                    };
                    if self.completes_pending(&message) {
                        tracing::info!(amf_ue_ngap_id = self.amf_ue_ngap_id, "new 5G-GUTI confirmed");
                        continue;
                    }
                    match message.body {
                        GmmBody::RegistrationRequest { .. } => {
                            self.connected_update(message).await?;
                            continue;
                        }
                        GmmBody::ServiceRequest { .. } => {
                            self.connected_service_request(message).await?;
                            continue;
                        }
                        _ => {}
                    }
                    match message.body {
                        GmmBody::DeregistrationRequestUeOriginating {
                            deregistration_type, ..
                        } => {
                            self.deregister(deregistration_type).await?;
                            return Ok(Leave::Deregistered);
                        }
                        GmmBody::UlNasTransport {
                            payload_container_type,
                            payload_container,
                        } => {
                            self.ul_nas_transport(message.ies, payload_container_type, payload_container)
                                .await?;
                        }
                        GmmBody::NssaaComplete { s_nssai, eap_message } => {
                            self.nssaa_complete(s_nssai, eap_message).await?;
                        }
                        GmmBody::RegistrationComplete | GmmBody::ConfigurationUpdateComplete => {}
                        GmmBody::Status { cause } => {
                            tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, cause, "5GMM status from the UE");
                        }
                        // Unknown, or not implemented (TS 24.501 §7.4).
                        GmmBody::Other { message_type, .. } => {
                            tracing::debug!(message_type, "message type not implemented");
                            self.status(gmm_cause::MESSAGE_TYPE_NON_EXISTENT).await?;
                        }
                        other => {
                            tracing::debug!(message_type = other.message_type(), "not expected in this state");
                            self.status(gmm_cause::MESSAGE_TYPE_NOT_COMPATIBLE).await?;
                        }
                    }
                }
            }
        }
    }

    /// UE-initiated deregistration (TS 24.501 §5.5.2.2): never `Ok`; the
    /// UE context is released.
    async fn deregister(&mut self, deregistration_type: u8) -> Step<()> {
        let switch_off = deregistration_type & 0x08 != 0;
        tracing::info!(amf_ue_ngap_id = self.amf_ue_ngap_id, supi = ?self.supi, switch_off, "deregistration");
        self.release_sessions().await;
        if !switch_off {
            let accept = GmmMessage::new(GmmBody::DeregistrationAcceptUeOriginating)
                .encode()
                .expect("encodes");
            let nas = self.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &accept)?;
            self.send_nas(nas).await?;
        }
        Err(Abort::Release(cause::deregister()))
    }

    async fn status(&mut self, cause: u8) -> Step<()> {
        let status = GmmMessage::new(GmmBody::Status { cause }).encode().expect("encodes");
        let nas = match self.security {
            Some(_) => self.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &status)?,
            None => status,
        };
        self.send_nas(nas).await
    }

    // ---- Plumbing --------------------------------------------------------

    /// A 5G-TMSI for the UE's new 5G-GUTI, routed to this task: one no UE
    /// of this AMF or kept in the UDSF has.
    async fn new_tmsi(&self) -> u32 {
        loop {
            let tmsi = self.amf.allocate_tmsi(self.events_tx.clone());
            if !self.amf.keeps_ue_contexts() || !self.amf.tmsi_kept(tmsi).await {
                return tmsi;
            }
            self.amf.free_tmsi(tmsi);
        }
    }

    /// The next event, without notices of loss from associations the UE
    /// has left (as after a handover).
    async fn recv(&mut self) -> Option<UeEvent> {
        loop {
            match self.events.recv().await? {
                UeEvent::N2Lost(gnb) if !gnb.same_channel(&self.gnb) => continue,
                // Whatever the UE is doing, the session is gone.
                UeEvent::SmContextReleased(psi) => {
                    if self.sessions.remove(&psi).is_some() {
                        tracing::info!(
                            amf_ue_ngap_id = self.amf_ue_ngap_id,
                            psi,
                            "the SMF released the PDU session"
                        );
                    }
                    continue;
                }
                UeEvent::RadioCapability(radio) => {
                    self.radio_capability = Some(radio);
                    continue;
                }
                UeEvent::SecondaryRatUsage(reports) => {
                    self.forward_rat_usage(reports);
                    continue;
                }
                UeEvent::Located(location) => {
                    self.reported_location = Some(location.clone());
                    return Some(UeEvent::Located(location));
                }
                UeEvent::Deregister(deregistration) => {
                    // The UDM no longer names this AMF: nothing to purge.
                    self.udm_registered = false;
                    self.deregistration = Some(deregistration);
                    return Some(UeEvent::Deregister(deregistration));
                }
                UeEvent::SubscriptionChanged => {
                    self.subscription_stale = true;
                    return Some(UeEvent::SubscriptionChanged);
                }
                UeEvent::Nssaa { s_nssai, revoked } => {
                    self.nssaa_notified(s_nssai, revoked);
                    return Some(UeEvent::Nssaa { s_nssai, revoked });
                }
                UeEvent::NasNotDelivered { nas, handover } => {
                    self.not_delivered(&nas, handover);
                    continue;
                }
                UeEvent::Reach(reach) => {
                    if self.reach(reach) {
                        return Some(UeEvent::ReachWanted);
                    }
                    continue;
                }
                UeEvent::AmPolicyUpdate(update) => {
                    self.apply_am_policy(update);
                    return Some(UeEvent::AmPolicyUpdate(update));
                }
                // Sent once the UE is registered and reachable.
                UeEvent::N1N2(mut transfer) if transfer.container.is_some() || transfer.nrppa.is_some() => {
                    if let Some(reply) = transfer.reply.take() {
                        let _ = reply.send(sessions::Reached::Now);
                    }
                    self.hold_for_ue(transfer);
                    return Some(UeEvent::N1Pending);
                }
                event => return Some(event),
            }
        }
    }

    /// Send a plain message and wait for the UE's answer, retransmitting on
    /// T3560 expiry (TS 24.501 §5.4.1.3.7, §5.4.3.6).
    async fn exchange_plain(&mut self, message: &GmmMessage) -> Step<GmmMessage> {
        let octets = message.encode().expect("encodes");
        self.exchange(|_| Ok(octets.clone()), self.amf.t3560()).await
    }

    /// Send what `make` builds (again on each timer expiry) and return the
    /// next 5GMM message from the UE.
    async fn exchange(
        &mut self,
        mut make: impl FnMut(&mut Self) -> Step<Vec<u8>>,
        timer: Duration,
    ) -> Step<GmmMessage> {
        let mut sent = 0;
        loop {
            if sent > MAX_RETRANSMISSIONS {
                tracing::warn!(
                    amf_ue_ngap_id = self.amf_ue_ngap_id,
                    "no answer from the UE; procedure aborted"
                );
                return Err(Abort::Release(cause::unspecified()));
            }
            let nas = make(self)?;
            self.send_nas(nas).await?;
            sent += 1;
            let deadline = tokio::time::Instant::now() + timer;
            loop {
                match tokio::time::timeout_at(deadline, self.recv()).await {
                    Err(_) => break,
                    Ok(None) | Ok(Some(UeEvent::N2Lost(_))) | Ok(Some(UeEvent::ReleaseComplete)) => {
                        return Err(Abort::Gone);
                    }
                    Ok(Some(UeEvent::ReleaseRequest(_))) => return Err(Abort::Release(cause::normal_release())),
                    Ok(Some(UeEvent::Uplink(octets))) => {
                        if let Some(message) = self.uplink(&octets) {
                            return Ok(message);
                        }
                        if let Some(cause) = self.status_due.take() {
                            self.status(cause).await?;
                        }
                    }
                    Ok(Some(_)) => {}
                }
            }
        }
    }

    /// Read an uplink NAS message: checked and deciphered once a security
    /// context is in use (TS 24.501 §4.4.4.3). Until secure exchange of NAS
    /// messages is established on the connection, only the messages
    /// [`processed_unprotected`] are taken without integrity protection;
    /// after it, none are. Messages that fail are dropped; one that verified
    /// but does not decode leaves a 5GMM STATUS due ([`Ue::status_due`]).
    fn uplink(&mut self, octets: &[u8]) -> Option<GmmMessage> {
        let message = match (decode(octets), self.security.as_mut()) {
            (Ok(NasMessage::Gmm(m)), _) => {
                if self.secure || !processed_unprotected(&m.body) {
                    tracing::warn!(
                        amf_ue_ngap_id = self.amf_ue_ngap_id,
                        message_type = m.message_type(),
                        "unprotected NAS message discarded"
                    );
                    return None;
                }
                m
            }
            (Ok(NasMessage::Protected(p)), Some(context)) => match context.unprotect(&p) {
                Ok(plain) => {
                    // Integrity checked: secure exchange is established.
                    self.secure = true;
                    match GmmMessage::decode(&plain) {
                        Ok(m) => m,
                        // Too short: ignored (TS 24.501 §7.2). An invalid
                        // mandatory or unknown comprehension-required IE:
                        // #96 (§7.5, §7.6.1).
                        Err(corus_nas::Error::Truncated { .. }) => return None,
                        Err(e) => {
                            tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, error = %e, "uplink NAS message invalid");
                            self.status_due = Some(gmm_cause::INVALID_MANDATORY_INFORMATION);
                            return None;
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, error = %e, "uplink NAS message discarded");
                    return None;
                }
            },
            // Not checked: as unprotected.
            (Ok(NasMessage::Protected(p)), None) => {
                read_unverified(&p).filter(|m| !self.secure && processed_unprotected(&m.body))?
            }
            (Ok(NasMessage::Gsm(_)), _) | (Err(_), _) => {
                tracing::warn!(
                    amf_ue_ngap_id = self.amf_ue_ngap_id,
                    "uplink NAS message not understood"
                );
                return None;
            }
        };
        if matches!(
            message.body,
            GmmBody::AuthenticationFailure {
                cause: gmm_cause::MAC_FAILURE
            }
        ) {
            tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, "UE reports MAC failure");
        }
        Some(message)
    }

    fn protect(&mut self, header: u8, plain: &[u8]) -> Step<Vec<u8>> {
        let context = self.security.as_mut().ok_or(Abort::Release(cause::unspecified()))?;
        let protected = context.protect(header, plain).map_err(|e| {
            tracing::error!(error = %e, "protecting a NAS message failed");
            Abort::Release(cause::unspecified())
        })?;
        if plain.get(2) == Some(&corus_nas::gmm::message_type::DL_NAS_TRANSPORT) {
            if self.recent_dl.len() == RECENT_DL {
                self.recent_dl.pop_front();
            }
            self.recent_dl.push_back((protected.clone(), plain.to_vec(), false));
        }
        Ok(protected)
    }

    /// A NAS PDU the gNB could not deliver (NAS NON DELIVERY INDICATION,
    /// TS 38.413 §8.6.3). A DL NAS TRANSPORT that a handover stopped is
    /// sent again, once, when the handover ends with the UE connected (TS
    /// 24.501 §5.4.5.3.3). Other messages are not: the 5GMM procedures
    /// retransmit on their own timers, and the SMF, PCF and SMSF on
    /// theirs.
    fn not_delivered(&mut self, nas: &[u8], handover: bool) {
        let Some(at) = self.recent_dl.iter().position(|(p, _, _)| p == nas) else {
            tracing::info!(
                amf_ue_ngap_id = self.amf_ue_ngap_id,
                handover,
                "NAS message not delivered"
            );
            return;
        };
        let (_, plain, again) = self.recent_dl.remove(at).expect("found");
        if handover && !again {
            tracing::info!(
                amf_ue_ngap_id = self.amf_ue_ngap_id,
                "DL NAS TRANSPORT not delivered; held for the handover"
            );
            self.undelivered.push(plain);
        } else {
            tracing::warn!(
                amf_ue_ngap_id = self.amf_ue_ngap_id,
                handover,
                "DL NAS TRANSPORT not delivered"
            );
        }
    }

    /// Send the DL NAS TRANSPORT messages held for a handover, protected
    /// afresh.
    async fn send_undelivered(&mut self) -> Step<()> {
        for plain in std::mem::take(&mut self.undelivered) {
            let nas = self.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &plain)?;
            if let Some(last) = self.recent_dl.back_mut() {
                last.2 = true;
            }
            self.send_nas(nas).await?;
        }
        Ok(())
    }

    async fn send_nas(&mut self, nas: Vec<u8>) -> Step<()> {
        // New restrictions, or none any more.
        let restrictions = std::mem::take(&mut self.restrictions_due).then(|| {
            let r = self.restrictions().cloned().unwrap_or_default();
            ngap::mobility_restriction_list(&self.amf.config.guami, &r)
        });
        let pdu = ngap::downlink_nas_transport_with(self.amf_ue_ngap_id, self.ran_ue_ngap_id, nas, restrictions);
        self.send_ngap(&pdu).await
    }

    async fn send_ngap(&mut self, pdu: &corus_ngap::NGAP_PDU) -> Step<()> {
        let octets = corus_ngap::encode(pdu).map_err(|e| {
            tracing::error!(error = %e, "encoding NGAP failed");
            Abort::Gone
        })?;
        self.gnb.send(N2Out::ue(octets)).await.map_err(|_| Abort::Gone)
    }

    /// UE CONTEXT RELEASE COMMAND, then wait (briefly) for the complete. A
    /// reconnection meanwhile is kept for CM-IDLE to handle.
    async fn release(&mut self, cause: corus_ngap::Cause) -> Step<()> {
        let pdu = ngap::ue_context_release_command(self.amf_ue_ngap_id, self.ran_ue_ngap_id, cause);
        self.send_ngap(&pdu).await?;
        let wait = async {
            while let Some(event) = self.recv().await {
                match event {
                    UeEvent::ReleaseComplete | UeEvent::N2Lost(_) => break,
                    UeEvent::Reconnect(r) => {
                        self.stashed = Some(r);
                        break;
                    }
                    _ => {}
                }
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(5), wait).await;
        Ok(())
    }
}

/// The messages the AMF processes without integrity protection, until
/// secure exchange of NAS messages is established (TS 24.501 §4.4.4.3).
fn processed_unprotected(body: &GmmBody) -> bool {
    matches!(
        body,
        GmmBody::RegistrationRequest { .. }
            | GmmBody::IdentityResponse {
                mobile_identity: MobileIdentity::Suci(_) | MobileIdentity::NaiSuci(_)
            }
            | GmmBody::AuthenticationResponse
            | GmmBody::AuthenticationFailure { .. }
            | GmmBody::SecurityModeReject { .. }
            | GmmBody::DeregistrationRequestUeOriginating { .. }
            | GmmBody::DeregistrationAcceptUeTerminated
            | GmmBody::ServiceRequest { .. }
    )
}

/// An integrity-protected (not ciphered) message before this AMF has a
/// security context: read, not checked.
fn read_unverified(p: &Protected) -> Option<GmmMessage> {
    if p.is_ciphered() {
        return None;
    }
    GmmMessage::decode(&p.message).ok()
}

mod subtle_ct {
    pub fn ct_eq16(a: &[u8; 16], b: &[u8; 16]) -> bool {
        a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }
}
