//! The service-based interface (SBI) layer shared by every corus NF:
//! HTTP/2 server and client, JSON bodies, and `ProblemDetails` errors
//! (TS 29.500, TS 29.501).
//!
//! - [`server`]: serve an axum [`Router`](axum::Router) over HTTP/2.
//! - [`Json`]: request and response bodies, with 3GPP error responses for
//!   malformed requests.
//! - [`SbiError`]: an error response carrying `ProblemDetails`.
//! - [`client::SbiClient`]: call other NFs.
//! - [`features`]: which optional features of a service are in use.
//! - [`conditional`]: `ETag` and `If-None-Match` for cacheable resources.
//! - [`nrf`]: register with the NRF and discover other NFs.
//! - [`tls`]: mutually authenticated TLS (TS 33.501 §13.1.0), with the
//!   NF's identity from certificate files reloaded as they are renewed.
//!   Without an identity, servers and clients speak HTTP/2 over cleartext
//!   TCP with prior knowledge (h2c), as TS 29.500 allows inside a trusted
//!   network.

pub mod authz;
pub mod binding;
pub mod bitrate;
pub mod client;
pub mod conditional;
mod error;
pub mod features;
pub mod interconnect;
mod json;
pub mod multipart;
pub mod nfstatus;
pub mod nrf;
pub mod oauth;
mod patch;
pub mod scopes;
pub mod server;
pub mod sets;
pub mod suci;
pub mod tls;
pub mod token;

pub use error::{Cause, SbiError};
pub use json::{Json, parse_json};
pub use patch::{apply_merge_patch, apply_patch, without_nulls};

/// Media type of JSON bodies (TS 29.500 §5.4).
pub const APPLICATION_JSON: &str = "application/json";
/// Media type of `ProblemDetails` error bodies (RFC 9457, TS 29.500 §5.4).
pub const APPLICATION_PROBLEM_JSON: &str = "application/problem+json";
/// Media type of JSON Patch request bodies (RFC 6902).
pub const APPLICATION_JSON_PATCH: &str = "application/json-patch+json";
/// Media type of JSON Merge Patch request bodies (RFC 7396).
pub const APPLICATION_MERGE_PATCH: &str = "application/merge-patch+json";
