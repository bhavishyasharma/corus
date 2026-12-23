//! Plain 5GS mobility management (5GMM) messages (TS 24.501 §8.2).
//!
//! Each message has its mandatory IEs as typed fields of [`GmmBody`] and its
//! optional IEs in [`GmmMessage::ies`]. Messages the core does not handle
//! yet are kept as [`GmmBody::Other`].

use crate::buf::{Reader, put_lv, put_lve};
use crate::ie_tables as t;
use crate::ies::{IeSpec, Ies};
use crate::types::{MobileIdentity, NasSecurityAlgorithms, Ngksi, SNssai, UeSecurityCapability};
use crate::{EPD_5GMM, Error};

/// Message types (TS 24.501 Table 9.7.1).
pub mod message_type {
    pub const REGISTRATION_REQUEST: u8 = 0x41;
    pub const REGISTRATION_ACCEPT: u8 = 0x42;
    pub const REGISTRATION_COMPLETE: u8 = 0x43;
    pub const REGISTRATION_REJECT: u8 = 0x44;
    pub const DEREGISTRATION_REQUEST_UE_ORIGINATING: u8 = 0x45;
    pub const DEREGISTRATION_ACCEPT_UE_ORIGINATING: u8 = 0x46;
    pub const DEREGISTRATION_REQUEST_UE_TERMINATED: u8 = 0x47;
    pub const DEREGISTRATION_ACCEPT_UE_TERMINATED: u8 = 0x48;
    pub const SERVICE_REQUEST: u8 = 0x4c;
    pub const SERVICE_REJECT: u8 = 0x4d;
    pub const SERVICE_ACCEPT: u8 = 0x4e;
    pub const CONFIGURATION_UPDATE_COMMAND: u8 = 0x54;
    pub const CONFIGURATION_UPDATE_COMPLETE: u8 = 0x55;
    pub const AUTHENTICATION_REQUEST: u8 = 0x56;
    pub const AUTHENTICATION_RESPONSE: u8 = 0x57;
    pub const AUTHENTICATION_REJECT: u8 = 0x58;
    pub const AUTHENTICATION_FAILURE: u8 = 0x59;
    pub const AUTHENTICATION_RESULT: u8 = 0x5a;
    pub const IDENTITY_REQUEST: u8 = 0x5b;
    pub const IDENTITY_RESPONSE: u8 = 0x5c;
    pub const SECURITY_MODE_COMMAND: u8 = 0x5d;
    pub const SECURITY_MODE_COMPLETE: u8 = 0x5e;
    pub const SECURITY_MODE_REJECT: u8 = 0x5f;
    pub const NETWORK_SLICE_SPECIFIC_AUTHENTICATION_COMMAND: u8 = 0x50;
    pub const NETWORK_SLICE_SPECIFIC_AUTHENTICATION_COMPLETE: u8 = 0x51;
    pub const NETWORK_SLICE_SPECIFIC_AUTHENTICATION_RESULT: u8 = 0x52;
    pub const STATUS: u8 = 0x64;
    pub const UL_NAS_TRANSPORT: u8 = 0x67;
    pub const DL_NAS_TRANSPORT: u8 = 0x68;
}

/// Optional IEIs used by the core (TS 24.501 §8.2).
pub mod iei {
    // Registration request
    pub const UE_SECURITY_CAPABILITY: u8 = 0x2e;
    pub const REQUESTED_NSSAI: u8 = 0x2f;
    pub const NAS_MESSAGE_CONTAINER: u8 = 0x71;
    // Service request and accept
    pub const UPLINK_DATA_STATUS: u8 = 0x40;
    pub const PDU_SESSION_STATUS: u8 = 0x50;
    pub const PDU_SESSION_REACTIVATION_RESULT: u8 = 0x26;
    // Registration accept
    pub const GUTI: u8 = 0x77;
    pub const TAI_LIST: u8 = 0x54;
    pub const ALLOWED_NSSAI: u8 = 0x15;
    pub const REJECTED_NSSAI: u8 = 0x11;
    /// Pending NSSAI (TS 24.501 §9.11.3.37A): the S-NSSAIs awaiting network
    /// slice-specific authentication and authorization.
    pub const PENDING_NSSAI: u8 = 0x39;
    /// Rejected NSSAI in DEREGISTRATION REQUEST (UE terminated).
    pub const DEREGISTRATION_REJECTED_NSSAI: u8 = 0x6d;
    pub const UPDATE_TYPE_5GS: u8 = 0x53;
    pub const T3512: u8 = 0x5e;
    pub const NETWORK_FEATURE_SUPPORT: u8 = 0x21;
    pub const CONFIGURED_NSSAI: u8 = 0x31;
    pub const T3502: u8 = 0x16;
    /// T3346 value (TS 24.501 §9.11.2.4, GPRS timer 2): the back-off timer
    /// in REGISTRATION REJECT and SERVICE REJECT for #22.
    pub const T3346: u8 = 0x5f;
    /// Requested DRX parameters in REGISTRATION REQUEST, negotiated in
    /// REGISTRATION ACCEPT.
    pub const DRX_PARAMETERS: u8 = 0x51;
    pub const MICO_INDICATION: u8 = 0xb0;
    /// LADN indication (TS 24.501 §9.11.3.29), in REGISTRATION REQUEST.
    pub const LADN_INDICATION: u8 = 0x74;
    /// LADN information (TS 24.501 §9.11.3.30), in REGISTRATION ACCEPT and
    /// CONFIGURATION UPDATE COMMAND.
    pub const LADN_INFORMATION: u8 = 0x79;
    /// Service area list (TS 24.501 §9.11.3.49), in REGISTRATION ACCEPT and
    /// CONFIGURATION UPDATE COMMAND.
    pub const SERVICE_AREA_LIST: u8 = 0x27;
    /// SOR transparent container (TS 24.501 §9.11.3.51), in REGISTRATION
    /// ACCEPT and REGISTRATION COMPLETE.
    pub const SOR_TRANSPARENT_CONTAINER: u8 = 0x73;
    // Configuration update command
    pub const CONFIGURATION_UPDATE_INDICATION: u8 = 0xd0;
    // Authentication
    pub const RAND: u8 = 0x21;
    pub const AUTN: u8 = 0x20;
    pub const RES: u8 = 0x2d;
    pub const AUTS: u8 = 0x30;
    // Security mode
    pub const IMEISV_REQUEST: u8 = 0xe0;
    pub const ADDITIONAL_SECURITY_INFORMATION: u8 = 0x36;
    pub const ABBA: u8 = 0x38;
    /// EAP message (TS 24.501 §9.11.2.2): in AUTHENTICATION REQUEST,
    /// RESPONSE, RESULT and REJECT, and SECURITY MODE COMMAND.
    pub const EAP_MESSAGE: u8 = 0x78;
    pub const IMEISV: u8 = 0x77;
    // UL/DL NAS transport
    pub const PDU_SESSION_ID: u8 = 0x12;
    pub const OLD_PDU_SESSION_ID: u8 = 0x59;
    pub const REQUEST_TYPE: u8 = 0x80;
    pub const S_NSSAI: u8 = 0x22;
    pub const DNN: u8 = 0x25;
    pub const CAUSE: u8 = 0x58;
    /// Routing information for an LPP message (§9.11.2.1).
    pub const ADDITIONAL_INFORMATION: u8 = 0x24;
}

/// Payload container types (TS 24.501 §9.11.3.40).
pub mod payload_container_type {
    pub const N1_SM: u8 = 0x01;
    pub const SMS: u8 = 0x02;
    pub const LPP: u8 = 0x03;
    pub const SOR: u8 = 0x04;
    pub const UE_POLICY: u8 = 0x05;
    pub const UE_PARAMETERS_UPDATE: u8 = 0x06;
}

/// The 5GS registration type (TS 24.501 §9.11.3.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistrationType {
    /// Follow-on request pending.
    pub follow_on_request: bool,
    /// 1 initial, 2 mobility updating, 3 periodic updating, 4 emergency,
    /// 5 SNPN onboarding, 6 disaster roaming mobility, 7 disaster roaming initial.
    pub kind: u8,
}

impl RegistrationType {
    pub const INITIAL: u8 = 1;
    pub const MOBILITY_UPDATING: u8 = 2;
    pub const PERIODIC_UPDATING: u8 = 3;
    pub const EMERGENCY: u8 = 4;

    fn from_nibble(n: u8) -> Self {
        RegistrationType {
            follow_on_request: n & 0x08 != 0,
            kind: n & 0x07,
        }
    }

    fn nibble(self) -> u8 {
        (u8::from(self.follow_on_request) << 3) | (self.kind & 0x07)
    }
}

/// The mandatory part of each 5GMM message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GmmBody {
    RegistrationRequest {
        registration_type: RegistrationType,
        ngksi: Ngksi,
        mobile_identity: MobileIdentity,
    },
    RegistrationAccept {
        /// 5GS registration result (TS 24.501 §9.11.3.6), its value octets.
        result: Vec<u8>,
    },
    RegistrationComplete,
    RegistrationReject {
        cause: u8,
    },
    DeregistrationRequestUeOriginating {
        /// De-registration type (TS 24.501 §9.11.3.20), a half octet.
        deregistration_type: u8,
        ngksi: Ngksi,
        mobile_identity: MobileIdentity,
    },
    DeregistrationAcceptUeOriginating,
    DeregistrationRequestUeTerminated {
        deregistration_type: u8,
    },
    DeregistrationAcceptUeTerminated,
    ServiceRequest {
        ngksi: Ngksi,
        /// Service type (TS 24.501 §9.11.3.50), a half octet.
        service_type: u8,
        s_tmsi: MobileIdentity,
    },
    ServiceReject {
        cause: u8,
    },
    ServiceAccept,
    ConfigurationUpdateCommand,
    ConfigurationUpdateComplete,
    AuthenticationRequest {
        ngksi: Ngksi,
        abba: Vec<u8>,
    },
    AuthenticationResponse,
    AuthenticationReject,
    AuthenticationFailure {
        cause: u8,
    },
    AuthenticationResult {
        ngksi: Ngksi,
        eap_message: Vec<u8>,
    },
    IdentityRequest {
        /// 5GS identity type (TS 24.501 §9.11.3.3), a half octet.
        identity_type: u8,
    },
    IdentityResponse {
        mobile_identity: MobileIdentity,
    },
    SecurityModeCommand {
        algorithms: NasSecurityAlgorithms,
        ngksi: Ngksi,
        replayed_ue_security_capability: UeSecurityCapability,
    },
    SecurityModeComplete,
    SecurityModeReject {
        cause: u8,
    },
    /// NETWORK SLICE-SPECIFIC AUTHENTICATION COMMAND, COMPLETE and RESULT
    /// (TS 24.501 §8.2.31 to §8.2.33): an EAP message for an S-NSSAI.
    NssaaCommand {
        s_nssai: SNssai,
        eap_message: Vec<u8>,
    },
    NssaaComplete {
        s_nssai: SNssai,
        eap_message: Vec<u8>,
    },
    NssaaResult {
        s_nssai: SNssai,
        eap_message: Vec<u8>,
    },
    Status {
        cause: u8,
    },
    UlNasTransport {
        payload_container_type: u8,
        payload_container: Vec<u8>,
    },
    DlNasTransport {
        payload_container_type: u8,
        payload_container: Vec<u8>,
    },
    /// A message type this crate does not decode: the octets after the
    /// message type.
    Other {
        message_type: u8,
        rest: Vec<u8>,
    },
}

/// A plain 5GMM message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GmmMessage {
    pub body: GmmBody,
    pub ies: Ies,
}

impl GmmMessage {
    /// A message with no optional IEs.
    pub fn new(body: GmmBody) -> Self {
        let ies = Ies::new(table(body.message_type()));
        GmmMessage { body, ies }
    }

    pub fn message_type(&self) -> u8 {
        self.body.message_type()
    }

    /// Decode a plain 5GMM message (security header type 0), from its
    /// extended protocol discriminator on.
    pub fn decode(octets: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(octets);
        if r.u8()? != EPD_5GMM {
            return Err(Error::Invalid("not a 5GMM message"));
        }
        if r.u8()? & 0x0f != 0 {
            return Err(Error::Invalid("security protected; decode with security::Protected"));
        }
        let message_type = r.u8()?;
        use crate::gmm::message_type as m;
        let body = match message_type {
            m::REGISTRATION_REQUEST => {
                let o = r.u8()?;
                GmmBody::RegistrationRequest {
                    registration_type: RegistrationType::from_nibble(o & 0x0f),
                    ngksi: Ngksi::from_nibble(o >> 4),
                    mobile_identity: MobileIdentity::decode(r.lve()?)?,
                }
            }
            m::REGISTRATION_ACCEPT => GmmBody::RegistrationAccept {
                result: r.lv()?.to_vec(),
            },
            m::REGISTRATION_COMPLETE => GmmBody::RegistrationComplete,
            m::REGISTRATION_REJECT => GmmBody::RegistrationReject { cause: r.u8()? },
            m::DEREGISTRATION_REQUEST_UE_ORIGINATING => {
                let o = r.u8()?;
                GmmBody::DeregistrationRequestUeOriginating {
                    deregistration_type: o & 0x0f,
                    ngksi: Ngksi::from_nibble(o >> 4),
                    mobile_identity: MobileIdentity::decode(r.lve()?)?,
                }
            }
            m::DEREGISTRATION_ACCEPT_UE_ORIGINATING => GmmBody::DeregistrationAcceptUeOriginating,
            m::DEREGISTRATION_REQUEST_UE_TERMINATED => GmmBody::DeregistrationRequestUeTerminated {
                deregistration_type: r.u8()? & 0x0f,
            },
            m::DEREGISTRATION_ACCEPT_UE_TERMINATED => GmmBody::DeregistrationAcceptUeTerminated,
            m::SERVICE_REQUEST => {
                let o = r.u8()?;
                GmmBody::ServiceRequest {
                    ngksi: Ngksi::from_nibble(o & 0x0f),
                    service_type: o >> 4,
                    s_tmsi: MobileIdentity::decode(r.lve()?)?,
                }
            }
            m::SERVICE_REJECT => GmmBody::ServiceReject { cause: r.u8()? },
            m::SERVICE_ACCEPT => GmmBody::ServiceAccept,
            m::CONFIGURATION_UPDATE_COMMAND => GmmBody::ConfigurationUpdateCommand,
            m::CONFIGURATION_UPDATE_COMPLETE => GmmBody::ConfigurationUpdateComplete,
            m::AUTHENTICATION_REQUEST => GmmBody::AuthenticationRequest {
                ngksi: Ngksi::from_nibble(r.u8()? & 0x0f),
                abba: r.lv()?.to_vec(),
            },
            m::AUTHENTICATION_RESPONSE => GmmBody::AuthenticationResponse,
            m::AUTHENTICATION_REJECT => GmmBody::AuthenticationReject,
            m::AUTHENTICATION_FAILURE => GmmBody::AuthenticationFailure { cause: r.u8()? },
            m::AUTHENTICATION_RESULT => GmmBody::AuthenticationResult {
                ngksi: Ngksi::from_nibble(r.u8()? & 0x0f),
                eap_message: r.lve()?.to_vec(),
            },
            m::IDENTITY_REQUEST => GmmBody::IdentityRequest {
                identity_type: r.u8()? & 0x0f,
            },
            m::IDENTITY_RESPONSE => GmmBody::IdentityResponse {
                mobile_identity: MobileIdentity::decode(r.lve()?)?,
            },
            m::SECURITY_MODE_COMMAND => GmmBody::SecurityModeCommand {
                algorithms: NasSecurityAlgorithms::from_octet(r.u8()?),
                ngksi: Ngksi::from_nibble(r.u8()? & 0x0f),
                replayed_ue_security_capability: UeSecurityCapability::decode(r.lv()?)?,
            },
            m::SECURITY_MODE_COMPLETE => GmmBody::SecurityModeComplete,
            m::SECURITY_MODE_REJECT => GmmBody::SecurityModeReject { cause: r.u8()? },
            m::STATUS => GmmBody::Status { cause: r.u8()? },
            m::NETWORK_SLICE_SPECIFIC_AUTHENTICATION_COMMAND
            | m::NETWORK_SLICE_SPECIFIC_AUTHENTICATION_COMPLETE
            | m::NETWORK_SLICE_SPECIFIC_AUTHENTICATION_RESULT => {
                let s_nssai = SNssai::decode(r.lv()?)?;
                let eap_message = r.lve()?.to_vec();
                match message_type {
                    m::NETWORK_SLICE_SPECIFIC_AUTHENTICATION_COMMAND => GmmBody::NssaaCommand { s_nssai, eap_message },
                    m::NETWORK_SLICE_SPECIFIC_AUTHENTICATION_COMPLETE => {
                        GmmBody::NssaaComplete { s_nssai, eap_message }
                    }
                    _ => GmmBody::NssaaResult { s_nssai, eap_message },
                }
            }
            m::UL_NAS_TRANSPORT => GmmBody::UlNasTransport {
                payload_container_type: r.u8()? & 0x0f,
                payload_container: r.lve()?.to_vec(),
            },
            m::DL_NAS_TRANSPORT => GmmBody::DlNasTransport {
                payload_container_type: r.u8()? & 0x0f,
                payload_container: r.lve()?.to_vec(),
            },
            other => {
                return Ok(GmmMessage {
                    body: GmmBody::Other {
                        message_type: other,
                        rest: r.rest().to_vec(),
                    },
                    ies: Ies::new(&[]),
                });
            }
        };
        let ies = Ies::decode(&mut r, table(message_type))?;
        Ok(GmmMessage { body, ies })
    }

    /// Encode as a plain 5GMM message.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = vec![EPD_5GMM, 0x00, self.message_type()];
        match &self.body {
            GmmBody::RegistrationRequest {
                registration_type,
                ngksi,
                mobile_identity,
            } => {
                out.push(ngksi.nibble() << 4 | registration_type.nibble());
                put_lve(&mut out, &mobile_identity.encode()?)?;
            }
            GmmBody::RegistrationAccept { result } => put_lv(&mut out, result)?,
            GmmBody::RegistrationReject { cause }
            | GmmBody::ServiceReject { cause }
            | GmmBody::AuthenticationFailure { cause }
            | GmmBody::SecurityModeReject { cause }
            | GmmBody::Status { cause } => out.push(*cause),
            GmmBody::DeregistrationRequestUeOriginating {
                deregistration_type,
                ngksi,
                mobile_identity,
            } => {
                out.push(ngksi.nibble() << 4 | (deregistration_type & 0x0f));
                put_lve(&mut out, &mobile_identity.encode()?)?;
            }
            GmmBody::DeregistrationRequestUeTerminated { deregistration_type } => out.push(deregistration_type & 0x0f),
            GmmBody::ServiceRequest {
                ngksi,
                service_type,
                s_tmsi,
            } => {
                out.push((service_type & 0x0f) << 4 | ngksi.nibble());
                put_lve(&mut out, &s_tmsi.encode()?)?;
            }
            GmmBody::AuthenticationRequest { ngksi, abba } => {
                out.push(ngksi.nibble());
                put_lv(&mut out, abba)?;
            }
            GmmBody::AuthenticationResult { ngksi, eap_message } => {
                out.push(ngksi.nibble());
                put_lve(&mut out, eap_message)?;
            }
            GmmBody::IdentityRequest { identity_type } => out.push(identity_type & 0x0f),
            GmmBody::IdentityResponse { mobile_identity } => put_lve(&mut out, &mobile_identity.encode()?)?,
            GmmBody::SecurityModeCommand {
                algorithms,
                ngksi,
                replayed_ue_security_capability,
            } => {
                out.push(algorithms.octet());
                out.push(ngksi.nibble());
                put_lv(&mut out, &replayed_ue_security_capability.encode())?;
            }
            GmmBody::UlNasTransport {
                payload_container_type,
                payload_container,
            }
            | GmmBody::DlNasTransport {
                payload_container_type,
                payload_container,
            } => {
                out.push(payload_container_type & 0x0f);
                put_lve(&mut out, payload_container)?;
            }
            GmmBody::NssaaCommand { s_nssai, eap_message }
            | GmmBody::NssaaComplete { s_nssai, eap_message }
            | GmmBody::NssaaResult { s_nssai, eap_message } => {
                put_lv(&mut out, &s_nssai.encode())?;
                put_lve(&mut out, eap_message)?;
            }
            GmmBody::Other { rest, .. } => out.extend_from_slice(rest),
            GmmBody::RegistrationComplete
            | GmmBody::DeregistrationAcceptUeOriginating
            | GmmBody::DeregistrationAcceptUeTerminated
            | GmmBody::ServiceAccept
            | GmmBody::ConfigurationUpdateCommand
            | GmmBody::ConfigurationUpdateComplete
            | GmmBody::AuthenticationResponse
            | GmmBody::AuthenticationReject
            | GmmBody::SecurityModeComplete => {}
        }
        self.ies.encode(&mut out)?;
        Ok(out)
    }
}

impl GmmBody {
    pub fn message_type(&self) -> u8 {
        use crate::gmm::message_type as m;
        match self {
            GmmBody::RegistrationRequest { .. } => m::REGISTRATION_REQUEST,
            GmmBody::RegistrationAccept { .. } => m::REGISTRATION_ACCEPT,
            GmmBody::RegistrationComplete => m::REGISTRATION_COMPLETE,
            GmmBody::RegistrationReject { .. } => m::REGISTRATION_REJECT,
            GmmBody::DeregistrationRequestUeOriginating { .. } => m::DEREGISTRATION_REQUEST_UE_ORIGINATING,
            GmmBody::DeregistrationAcceptUeOriginating => m::DEREGISTRATION_ACCEPT_UE_ORIGINATING,
            GmmBody::DeregistrationRequestUeTerminated { .. } => m::DEREGISTRATION_REQUEST_UE_TERMINATED,
            GmmBody::DeregistrationAcceptUeTerminated => m::DEREGISTRATION_ACCEPT_UE_TERMINATED,
            GmmBody::ServiceRequest { .. } => m::SERVICE_REQUEST,
            GmmBody::ServiceReject { .. } => m::SERVICE_REJECT,
            GmmBody::ServiceAccept => m::SERVICE_ACCEPT,
            GmmBody::ConfigurationUpdateCommand => m::CONFIGURATION_UPDATE_COMMAND,
            GmmBody::ConfigurationUpdateComplete => m::CONFIGURATION_UPDATE_COMPLETE,
            GmmBody::AuthenticationRequest { .. } => m::AUTHENTICATION_REQUEST,
            GmmBody::AuthenticationResponse => m::AUTHENTICATION_RESPONSE,
            GmmBody::AuthenticationReject => m::AUTHENTICATION_REJECT,
            GmmBody::AuthenticationFailure { .. } => m::AUTHENTICATION_FAILURE,
            GmmBody::AuthenticationResult { .. } => m::AUTHENTICATION_RESULT,
            GmmBody::IdentityRequest { .. } => m::IDENTITY_REQUEST,
            GmmBody::IdentityResponse { .. } => m::IDENTITY_RESPONSE,
            GmmBody::SecurityModeCommand { .. } => m::SECURITY_MODE_COMMAND,
            GmmBody::SecurityModeComplete => m::SECURITY_MODE_COMPLETE,
            GmmBody::SecurityModeReject { .. } => m::SECURITY_MODE_REJECT,
            GmmBody::NssaaCommand { .. } => m::NETWORK_SLICE_SPECIFIC_AUTHENTICATION_COMMAND,
            GmmBody::NssaaComplete { .. } => m::NETWORK_SLICE_SPECIFIC_AUTHENTICATION_COMPLETE,
            GmmBody::NssaaResult { .. } => m::NETWORK_SLICE_SPECIFIC_AUTHENTICATION_RESULT,
            GmmBody::Status { .. } => m::STATUS,
            GmmBody::UlNasTransport { .. } => m::UL_NAS_TRANSPORT,
            GmmBody::DlNasTransport { .. } => m::DL_NAS_TRANSPORT,
            GmmBody::Other { message_type, .. } => *message_type,
        }
    }
}

/// The optional IE table of a message type.
fn table(message_type: u8) -> &'static [IeSpec] {
    use crate::gmm::message_type as m;
    match message_type {
        m::REGISTRATION_REQUEST => t::REGISTRATION_REQUEST,
        m::REGISTRATION_ACCEPT => t::REGISTRATION_ACCEPT,
        m::REGISTRATION_COMPLETE => t::REGISTRATION_COMPLETE,
        m::REGISTRATION_REJECT => t::REGISTRATION_REJECT,
        m::DEREGISTRATION_REQUEST_UE_ORIGINATING => t::DEREGISTRATION_REQUEST_UE_ORIGINATING,
        m::DEREGISTRATION_ACCEPT_UE_ORIGINATING => t::DEREGISTRATION_ACCEPT_UE_ORIGINATING,
        m::DEREGISTRATION_REQUEST_UE_TERMINATED => t::DEREGISTRATION_REQUEST_UE_TERMINATED,
        m::DEREGISTRATION_ACCEPT_UE_TERMINATED => t::DEREGISTRATION_ACCEPT_UE_TERMINATED,
        m::SERVICE_REQUEST => t::SERVICE_REQUEST,
        m::SERVICE_REJECT => t::SERVICE_REJECT,
        m::SERVICE_ACCEPT => t::SERVICE_ACCEPT,
        m::CONFIGURATION_UPDATE_COMMAND => t::CONFIGURATION_UPDATE_COMMAND,
        m::CONFIGURATION_UPDATE_COMPLETE => t::CONFIGURATION_UPDATE_COMPLETE,
        m::AUTHENTICATION_REQUEST => t::AUTHENTICATION_REQUEST,
        m::AUTHENTICATION_RESPONSE => t::AUTHENTICATION_RESPONSE,
        m::AUTHENTICATION_REJECT => t::AUTHENTICATION_REJECT,
        m::AUTHENTICATION_FAILURE => t::AUTHENTICATION_FAILURE,
        m::AUTHENTICATION_RESULT => t::AUTHENTICATION_RESULT,
        m::IDENTITY_REQUEST => t::IDENTITY_REQUEST,
        m::IDENTITY_RESPONSE => t::IDENTITY_RESPONSE,
        m::SECURITY_MODE_COMMAND => t::SECURITY_MODE_COMMAND,
        m::SECURITY_MODE_COMPLETE => t::SECURITY_MODE_COMPLETE,
        m::SECURITY_MODE_REJECT => t::SECURITY_MODE_REJECT,
        m::STATUS => t::GMM_STATUS,
        m::NETWORK_SLICE_SPECIFIC_AUTHENTICATION_COMMAND => t::NETWORK_SLICE_SPECIFIC_AUTHENTICATION_COMMAND,
        m::NETWORK_SLICE_SPECIFIC_AUTHENTICATION_COMPLETE => t::NETWORK_SLICE_SPECIFIC_AUTHENTICATION_COMPLETE,
        m::NETWORK_SLICE_SPECIFIC_AUTHENTICATION_RESULT => t::NETWORK_SLICE_SPECIFIC_AUTHENTICATION_RESULT,
        m::UL_NAS_TRANSPORT => t::UL_NAS_TRANSPORT,
        m::DL_NAS_TRANSPORT => t::DL_NAS_TRANSPORT,
        _ => &[],
    }
}
