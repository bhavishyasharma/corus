//! 5GS session management (5GSM) messages (TS 24.501 §8.3).

use crate::buf::{Reader, put_lv, put_lve};
use crate::ie_tables as t;
use crate::ies::{IeSpec, Ies};
use crate::{EPD_5GSM, Error};

/// Message types (TS 24.501 Table 9.7.2).
pub mod message_type {
    pub const PDU_SESSION_ESTABLISHMENT_REQUEST: u8 = 0xc1;
    pub const PDU_SESSION_ESTABLISHMENT_ACCEPT: u8 = 0xc2;
    pub const PDU_SESSION_ESTABLISHMENT_REJECT: u8 = 0xc3;
    pub const PDU_SESSION_AUTHENTICATION_COMMAND: u8 = 0xc5;
    pub const PDU_SESSION_AUTHENTICATION_COMPLETE: u8 = 0xc6;
    pub const PDU_SESSION_AUTHENTICATION_RESULT: u8 = 0xc7;
    pub const PDU_SESSION_MODIFICATION_REQUEST: u8 = 0xc9;
    pub const PDU_SESSION_MODIFICATION_REJECT: u8 = 0xca;
    pub const PDU_SESSION_MODIFICATION_COMMAND: u8 = 0xcb;
    pub const PDU_SESSION_MODIFICATION_COMPLETE: u8 = 0xcc;
    pub const PDU_SESSION_MODIFICATION_COMMAND_REJECT: u8 = 0xcd;
    pub const PDU_SESSION_RELEASE_REQUEST: u8 = 0xd1;
    pub const PDU_SESSION_RELEASE_REJECT: u8 = 0xd2;
    pub const PDU_SESSION_RELEASE_COMMAND: u8 = 0xd3;
    pub const PDU_SESSION_RELEASE_COMPLETE: u8 = 0xd4;
    pub const STATUS: u8 = 0xd6;
}

/// Optional IEIs used by the core (TS 24.501 §8.3).
pub mod iei {
    // PDU session establishment request
    pub const PDU_SESSION_TYPE: u8 = 0x90;
    pub const SSC_MODE: u8 = 0xa0;
    pub const EXTENDED_PCO: u8 = 0x7b;
    // PDU session establishment accept
    pub const CAUSE: u8 = 0x59;
    pub const PDU_ADDRESS: u8 = 0x29;
    pub const S_NSSAI: u8 = 0x22;
    pub const AUTHORIZED_QOS_FLOW_DESCRIPTIONS: u8 = 0x79;
    pub const DNN: u8 = 0x25;
    /// EAP message (TS 24.501 §9.11.2.2): in the accept and reject.
    pub const EAP_MESSAGE: u8 = 0x78;
    /// SM PDU DN request container (TS 24.501 §9.11.4.15): in the request.
    pub const SM_PDU_DN_REQUEST_CONTAINER: u8 = 0x39;
    // PDU session modification command
    pub const SESSION_AMBR: u8 = 0x2a;
    pub const AUTHORIZED_QOS_RULES: u8 = 0x7a;
}

/// The mandatory part of each 5GSM message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GsmBody {
    EstablishmentRequest {
        /// Integrity protection maximum data rate (TS 24.501 §9.11.4.7).
        integrity_protection_max_data_rate: [u8; 2],
    },
    EstablishmentAccept {
        /// Selected PDU session type (TS 24.501 §9.11.4.11), bits 1–3.
        pdu_session_type: u8,
        /// Selected SSC mode (TS 24.501 §9.11.4.16), bits 1–3.
        ssc_mode: u8,
        /// Authorized QoS rules (TS 24.501 §9.11.4.13), the value octets.
        qos_rules: Vec<u8>,
        /// Session-AMBR (TS 24.501 §9.11.4.14), the value octets.
        session_ambr: Vec<u8>,
    },
    EstablishmentReject {
        cause: u8,
    },
    /// An EAP message for the UE from the DN (secondary authentication).
    AuthenticationCommand {
        eap: Vec<u8>,
    },
    /// The UE's EAP message for the DN.
    AuthenticationComplete {
        eap: Vec<u8>,
    },
    ModificationRequest,
    ModificationReject {
        cause: u8,
    },
    ModificationCommand,
    ModificationComplete,
    ModificationCommandReject {
        cause: u8,
    },
    ReleaseRequest,
    ReleaseReject {
        cause: u8,
    },
    ReleaseCommand {
        cause: u8,
    },
    ReleaseComplete,
    Status {
        cause: u8,
    },
    /// A message type this crate does not decode: the octets after the
    /// message type.
    Other {
        message_type: u8,
        rest: Vec<u8>,
    },
}

/// A 5GSM message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GsmMessage {
    pub pdu_session_id: u8,
    /// Procedure transaction identity.
    pub pti: u8,
    pub body: GsmBody,
    pub ies: Ies,
}

impl GsmMessage {
    /// A message with no optional IEs.
    pub fn new(pdu_session_id: u8, pti: u8, body: GsmBody) -> Self {
        let ies = Ies::new(table(body.message_type()));
        GsmMessage {
            pdu_session_id,
            pti,
            body,
            ies,
        }
    }

    pub fn message_type(&self) -> u8 {
        self.body.message_type()
    }

    pub fn decode(octets: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(octets);
        if r.u8()? != EPD_5GSM {
            return Err(Error::Invalid("not a 5GSM message"));
        }
        let pdu_session_id = r.u8()?;
        let pti = r.u8()?;
        let message_type = r.u8()?;
        use crate::gsm::message_type as m;
        let body = match message_type {
            m::PDU_SESSION_ESTABLISHMENT_REQUEST => GsmBody::EstablishmentRequest {
                integrity_protection_max_data_rate: r.array()?,
            },
            m::PDU_SESSION_ESTABLISHMENT_ACCEPT => {
                let o = r.u8()?;
                GsmBody::EstablishmentAccept {
                    pdu_session_type: o & 0x0f,
                    ssc_mode: o >> 4,
                    qos_rules: r.lve()?.to_vec(),
                    session_ambr: r.lv()?.to_vec(),
                }
            }
            m::PDU_SESSION_ESTABLISHMENT_REJECT => GsmBody::EstablishmentReject { cause: r.u8()? },
            m::PDU_SESSION_AUTHENTICATION_COMMAND => GsmBody::AuthenticationCommand { eap: r.lve()?.to_vec() },
            m::PDU_SESSION_AUTHENTICATION_COMPLETE => GsmBody::AuthenticationComplete { eap: r.lve()?.to_vec() },
            m::PDU_SESSION_MODIFICATION_REQUEST => GsmBody::ModificationRequest,
            m::PDU_SESSION_MODIFICATION_REJECT => GsmBody::ModificationReject { cause: r.u8()? },
            m::PDU_SESSION_MODIFICATION_COMMAND => GsmBody::ModificationCommand,
            m::PDU_SESSION_MODIFICATION_COMPLETE => GsmBody::ModificationComplete,
            m::PDU_SESSION_MODIFICATION_COMMAND_REJECT => GsmBody::ModificationCommandReject { cause: r.u8()? },
            m::PDU_SESSION_RELEASE_REQUEST => GsmBody::ReleaseRequest,
            m::PDU_SESSION_RELEASE_REJECT => GsmBody::ReleaseReject { cause: r.u8()? },
            m::PDU_SESSION_RELEASE_COMMAND => GsmBody::ReleaseCommand { cause: r.u8()? },
            m::PDU_SESSION_RELEASE_COMPLETE => GsmBody::ReleaseComplete,
            m::STATUS => GsmBody::Status { cause: r.u8()? },
            other => {
                return Ok(GsmMessage {
                    pdu_session_id,
                    pti,
                    body: GsmBody::Other {
                        message_type: other,
                        rest: r.rest().to_vec(),
                    },
                    ies: Ies::new(&[]),
                });
            }
        };
        let ies = Ies::decode(&mut r, table(message_type))?;
        Ok(GsmMessage {
            pdu_session_id,
            pti,
            body,
            ies,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = vec![EPD_5GSM, self.pdu_session_id, self.pti, self.message_type()];
        match &self.body {
            GsmBody::EstablishmentRequest {
                integrity_protection_max_data_rate,
            } => out.extend_from_slice(integrity_protection_max_data_rate),
            GsmBody::EstablishmentAccept {
                pdu_session_type,
                ssc_mode,
                qos_rules,
                session_ambr,
            } => {
                out.push((ssc_mode & 0x0f) << 4 | (pdu_session_type & 0x0f));
                put_lve(&mut out, qos_rules)?;
                put_lv(&mut out, session_ambr)?;
            }
            GsmBody::EstablishmentReject { cause }
            | GsmBody::ModificationReject { cause }
            | GsmBody::ModificationCommandReject { cause }
            | GsmBody::ReleaseReject { cause }
            | GsmBody::ReleaseCommand { cause }
            | GsmBody::Status { cause } => out.push(*cause),
            GsmBody::AuthenticationCommand { eap } | GsmBody::AuthenticationComplete { eap } => {
                put_lve(&mut out, eap)?;
            }
            GsmBody::Other { rest, .. } => out.extend_from_slice(rest),
            GsmBody::ModificationRequest
            | GsmBody::ModificationCommand
            | GsmBody::ModificationComplete
            | GsmBody::ReleaseRequest
            | GsmBody::ReleaseComplete => {}
        }
        self.ies.encode(&mut out)?;
        Ok(out)
    }
}

impl GsmBody {
    pub fn message_type(&self) -> u8 {
        use crate::gsm::message_type as m;
        match self {
            GsmBody::EstablishmentRequest { .. } => m::PDU_SESSION_ESTABLISHMENT_REQUEST,
            GsmBody::EstablishmentAccept { .. } => m::PDU_SESSION_ESTABLISHMENT_ACCEPT,
            GsmBody::EstablishmentReject { .. } => m::PDU_SESSION_ESTABLISHMENT_REJECT,
            GsmBody::AuthenticationCommand { .. } => m::PDU_SESSION_AUTHENTICATION_COMMAND,
            GsmBody::AuthenticationComplete { .. } => m::PDU_SESSION_AUTHENTICATION_COMPLETE,
            GsmBody::ModificationRequest => m::PDU_SESSION_MODIFICATION_REQUEST,
            GsmBody::ModificationReject { .. } => m::PDU_SESSION_MODIFICATION_REJECT,
            GsmBody::ModificationCommand => m::PDU_SESSION_MODIFICATION_COMMAND,
            GsmBody::ModificationComplete => m::PDU_SESSION_MODIFICATION_COMPLETE,
            GsmBody::ModificationCommandReject { .. } => m::PDU_SESSION_MODIFICATION_COMMAND_REJECT,
            GsmBody::ReleaseRequest => m::PDU_SESSION_RELEASE_REQUEST,
            GsmBody::ReleaseReject { .. } => m::PDU_SESSION_RELEASE_REJECT,
            GsmBody::ReleaseCommand { .. } => m::PDU_SESSION_RELEASE_COMMAND,
            GsmBody::ReleaseComplete => m::PDU_SESSION_RELEASE_COMPLETE,
            GsmBody::Status { .. } => m::STATUS,
            GsmBody::Other { message_type, .. } => *message_type,
        }
    }
}

fn table(message_type: u8) -> &'static [IeSpec] {
    use crate::gsm::message_type as m;
    match message_type {
        m::PDU_SESSION_ESTABLISHMENT_REQUEST => t::PDU_SESSION_ESTABLISHMENT_REQUEST,
        m::PDU_SESSION_ESTABLISHMENT_ACCEPT => t::PDU_SESSION_ESTABLISHMENT_ACCEPT,
        m::PDU_SESSION_ESTABLISHMENT_REJECT => t::PDU_SESSION_ESTABLISHMENT_REJECT,
        m::PDU_SESSION_AUTHENTICATION_COMMAND => t::PDU_SESSION_AUTHENTICATION_COMMAND,
        m::PDU_SESSION_AUTHENTICATION_COMPLETE => t::PDU_SESSION_AUTHENTICATION_COMPLETE,
        m::PDU_SESSION_AUTHENTICATION_RESULT => t::PDU_SESSION_AUTHENTICATION_RESULT,
        m::PDU_SESSION_MODIFICATION_REQUEST => t::PDU_SESSION_MODIFICATION_REQUEST,
        m::PDU_SESSION_MODIFICATION_REJECT => t::PDU_SESSION_MODIFICATION_REJECT,
        m::PDU_SESSION_MODIFICATION_COMMAND => t::PDU_SESSION_MODIFICATION_COMMAND,
        m::PDU_SESSION_MODIFICATION_COMPLETE => t::PDU_SESSION_MODIFICATION_COMPLETE,
        m::PDU_SESSION_MODIFICATION_COMMAND_REJECT => t::PDU_SESSION_MODIFICATION_COMMAND_REJECT,
        m::PDU_SESSION_RELEASE_REQUEST => t::PDU_SESSION_RELEASE_REQUEST,
        m::PDU_SESSION_RELEASE_REJECT => t::PDU_SESSION_RELEASE_REJECT,
        m::PDU_SESSION_RELEASE_COMMAND => t::PDU_SESSION_RELEASE_COMMAND,
        m::PDU_SESSION_RELEASE_COMPLETE => t::PDU_SESSION_RELEASE_COMPLETE,
        m::STATUS => t::GSM_STATUS,
        _ => &[],
    }
}
