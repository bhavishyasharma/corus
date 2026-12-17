//! Ud (TS 29.335): the interface between the HSS, a UDC application front
//! end, and the UDR that holds its data (ADR 0020).
//!
//! Ud is LDAP (RFC 4511) for data access, with RFC 5805 transactions for
//! changes that belong together, and SOAP for subscriptions and
//! notifications (TS 29.335 Annex A).
//!
//! - [`codec`] frames and encodes LDAP messages over a byte stream. The
//!   message types are those of [`ldap`] (`rasn-ldap`).
//! - [`txn`] holds the RFC 5805 extended operations and control.
//! - [`schema`] is the directory layout: corus's own, as every UDC
//!   schema is (TS 23.335), built on the TS 32.182 information model.
//! - [`client`] is the front end's side: bind, search, add, modify,
//!   delete, and transactions.

pub mod client;
pub mod codec;
pub mod schema;
pub mod txn;

pub use rasn_ldap as ldap;

pub use client::{Client, Entry};

/// The LDAP port (RFC 4511 §5.2, IANA).
pub const PORT: u16 = 389;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Ud I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("Ud message does not decode: {0}")]
    Decode(String),
    #[error("Ud message does not encode: {0}")]
    Encode(String),
    #[error("Ud message of {0} octets is too large")]
    TooLarge(usize),
    /// The server answered with a result other than success.
    #[error("Ud {operation}: {code:?} {message}")]
    Result {
        operation: &'static str,
        code: ldap::ResultCode,
        message: String,
    },
    #[error("Ud: unexpected {0}")]
    Unexpected(&'static str),
    #[error("Ud connection closed")]
    Closed,
}

pub type Result<T> = std::result::Result<T, Error>;
