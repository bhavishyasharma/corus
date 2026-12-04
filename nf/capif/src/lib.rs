//! CAPIF core function (TS 23.222, TS 29.222; security TS 33.122): the
//! common API framework through which AFs (API invokers) find and use the
//! northbound APIs of API providers, such as the NEF's T8 APIs.
//!
//! - API provider management ([`provider`]): an API provider domain
//!   registers its functions (API exposing, publishing and management
//!   functions) with a registration secret the operator gave it.
//! - Publish service ([`publish`]): an API publishing function publishes
//!   the APIs its exposing functions serve.
//! - API invoker management and discovery ([`invoker`]): an AF onboards with
//!   an onboarding credential the operator gave it, and gets its API invoker
//!   ID, an onboarding secret, and the APIs it can discover.
//! - Security ([`security`]): the invoker asks for a security method with
//!   each exposing function (OAuth 2.0, TS 33.122 §6.5.2.3), then for access
//!   tokens (client credentials: its invoker ID and onboarding secret). The
//!   tokens are JWS signed with ES256; the exposing function checks them with
//!   the CCF's public key, which it is configured with.
//!
//! State is kept in memory: a restart forgets providers, APIs and invokers.
//! Not yet: TLS and certificates (CAPIF-1/1e, -2/2e), and so the TLS-PSK and
//! PKI security methods; CAPIF events, logging, auditing and access control
//! policy; provider and invoker updates.

pub mod config;
pub mod invoker;
pub mod provider;
pub mod publish;
pub mod security;

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::Context;
use axum::Router;
use corus_sbi::token::TokenSigner;
use corus_sbi::{Cause, SbiError};
use http::{HeaderMap, StatusCode, Uri, header};
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::net::TcpListener;

pub use config::Config;

/// An onboarded API invoker.
#[derive(Debug, Clone)]
pub(crate) struct Invoker {
    /// Its onboarding secret: the client secret for access tokens.
    secret: String,
}

/// A registered API provider function.
#[derive(Debug, Clone)]
pub(crate) struct Function {
    /// The API provider domain it belongs to.
    domain: String,
    /// `AEF`, `APF` or `AMF`.
    role: String,
}

/// The CCF's state.
#[derive(Debug)]
pub struct Ccf {
    pub config: Config,
    signer: TokenSigner,
    /// API provider domains, by `apiProvDomId`: `APIProviderEnrolmentDetails`.
    providers: Mutex<HashMap<String, Value>>,
    /// API provider functions, by `apiProvFuncId`.
    functions: Mutex<HashMap<String, Function>>,
    /// Published service APIs, by `apiId`: the publishing function and the
    /// `ServiceAPIDescription`.
    apis: Mutex<HashMap<String, (String, Value)>>,
    /// Onboarded API invokers, by `apiInvokerId`.
    invokers: Mutex<HashMap<String, Invoker>>,
    /// The invokers' security contexts, by `apiInvokerId`: `ServiceSecurity`.
    security: Mutex<HashMap<String, Value>>,
}

impl Ccf {
    pub fn new(config: Config) -> anyhow::Result<Self> {
        let signer = TokenSigner::from_hex(&config.signing_key)
            .map_err(|e| anyhow::anyhow!("signing-key: {e} (`corus-capif keygen` makes one)"))?;
        Ok(Ccf {
            config,
            signer,
            providers: Mutex::default(),
            functions: Mutex::default(),
            apis: Mutex::default(),
            invokers: Mutex::default(),
            security: Mutex::default(),
        })
    }

    /// The public key access tokens are checked with, in hex.
    pub fn public_key(&self) -> String {
        self.signer.public_key()
    }

    /// The number of onboarded API invokers.
    pub fn invoker_count(&self) -> usize {
        lock(&self.invokers).len()
    }

    /// The number of published service APIs.
    pub fn api_count(&self) -> usize {
        lock(&self.apis).len()
    }
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// `http://<authority>` of a request, for the Location of what it creates.
pub(crate) fn origin(headers: &HeaderMap, uri: &Uri) -> String {
    let authority = uri
        .authority()
        .map(ToString::to_string)
        .or_else(|| headers.get(header::HOST)?.to_str().ok().map(str::to_string))
        .unwrap_or_default();
    format!("{}://{authority}", corus_sbi::tls::scheme())
}

/// Check a body against its model.
pub(crate) fn check<T: DeserializeOwned>(name: &str, body: &Value) -> Result<(), SbiError> {
    serde_json::from_value::<T>(body.clone()).map(drop).map_err(|e| {
        let cause = if e.to_string().starts_with("missing field") {
            Cause::MandatoryIeMissing
        } else {
            Cause::MandatoryIeIncorrect
        };
        SbiError::new(cause, format!("{name}: {e}"))
    })
}

pub(crate) fn not_found(what: &str) -> SbiError {
    SbiError::without_cause(StatusCode::NOT_FOUND, what.to_string())
}

pub(crate) fn forbidden(detail: impl Into<String>) -> SbiError {
    SbiError::without_cause(StatusCode::FORBIDDEN, detail.into())
}

pub(crate) fn unauthorized(detail: impl Into<String>) -> SbiError {
    SbiError::without_cause(StatusCode::UNAUTHORIZED, detail.into())
}

/// A random secret: 32 octets in hex.
pub(crate) fn secret() -> String {
    let mut octets = [0u8; 32];
    getrandom::fill(&mut octets).expect("randomness");
    octets.iter().map(|b| format!("{b:02x}")).collect()
}

/// Every CAPIF API the CCF serves.
pub fn router(ccf: Arc<Ccf>) -> Router {
    provider::router(ccf.clone())
        .merge(publish::router(ccf.clone()))
        .merge(invoker::router(ccf.clone()))
        .merge(security::router(ccf))
}

/// Bind the configured address and serve until `shutdown` completes.
pub async fn run<F>(config: Config, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind(config.sbi.bind)
        .await
        .with_context(|| format!("binding {}", config.sbi.bind))?;
    serve(listener, config, shutdown).await
}

/// Serve on an already bound listener until `shutdown` completes.
pub async fn serve<F>(listener: TcpListener, config: Config, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_with(listener, config, shutdown, |_| {}).await
}

/// [`serve`], handing the CCF's state to `started` first.
pub async fn serve_with<F>(
    listener: TcpListener,
    config: Config,
    shutdown: F,
    started: impl FnOnce(Arc<Ccf>),
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let local = listener.local_addr()?;
    let ccf = Arc::new(Ccf::new(config)?);
    if ccf.config.onboarding_credentials.is_empty() {
        tracing::warn!("no onboarding-credentials: no API invoker can onboard");
    }
    started(ccf.clone());
    tracing::info!(addr = %local, public_key = %ccf.public_key(), "CAPIF core function serving");
    corus_sbi::server::serve(listener, router(ccf), shutdown)
        .await
        .context("serving")
}
