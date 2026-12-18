//! SIP (RFC 3261) for the IMS network functions (ADR 0021).
//!
//! The message layer:
//! - [`Message`] parses from a datagram or a stream, and serialises.
//! - [`Headers`] keep every header field in order and as received, so that
//!   a proxy forwards what it does not understand.
//! - [`Uri`] covers `sip:`, `sips:` and `tel:`, and keeps other schemes as
//!   written.
//! - [`typed`] reads Via, From and To, Contact, Route, CSeq and the other
//!   headers the core works with.
//!
//! Parsing is strict where RFC 3261 and the torture tests of RFC 4475 call
//! a message invalid. [`Request::check`] adds the checks an element makes
//! before it accepts a request (§8.2).
//!
//! Above it, [`transaction`] holds the state machines of §17 without I/O,
//! [`transport`] sends and receives over UDP and TCP (§18), and
//! [`endpoint`] runs the transactions over the transports in Tokio tasks.
//! [`resolve`] finds the peers for a URI through DNS (RFC 3263).
//!
//! For IMS (TS 24.229): [`ims`] reads the P-headers, [`auth`] does Digest
//! and Digest AKA, and [`secagree`] the security agreement headers.
//! [`sdp`] reads and builds the session descriptions in their bodies.

pub mod auth;
pub mod dialog;
pub mod endpoint;
pub mod header;
pub mod ims;
pub mod message;
pub mod resolve;
mod scan;
pub mod sdp;
pub mod secagree;
pub mod transaction;
pub mod transport;
pub mod typed;
pub mod uri;

pub use auth::{Auth, Challenge, Credentials};
pub use dialog::Dialog;
pub use endpoint::{ClientEvent, ClientHandle, Config, Endpoint, ExtraUdp, Inbound, ResponseRoute, ServerHandle};
pub use header::{Header, Headers};
pub use message::{Message, Method, Request, Response};
pub use scan::{Param, Params};
pub use transport::{Peer, Transport};
pub use typed::{CSeq, Contacts, NameAddr, Via};
pub use uri::{Host, SipUri, TelUri, Uri};

/// The default port for SIP over UDP, TCP and SCTP (RFC 3261 §19.1.1).
pub const PORT: u16 = 5060;
/// The default port for SIP over TLS.
pub const TLS_PORT: u16 = 5061;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("malformed SIP: {0}")]
    Malformed(&'static str),
    #[error("SIP version {0} is not supported")]
    Version(String),
    #[error("Content-Length is larger than the message")]
    ContentLength,
    #[error("SIP message too large")]
    TooLarge,
    #[error("SIP header {0} missing")]
    MissingHeader(&'static str),
    #[error("SIP header {0} appears more than once")]
    DuplicateHeader(&'static str),
    #[error("SIP {0} mismatch")]
    Mismatch(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;
