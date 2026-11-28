//! Operators authenticate with bearer tokens; the configuration keeps only
//! their SHA-256.

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use corus_sbi::SbiError;
use http::{HeaderValue, StatusCode, header};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::Console;
use crate::config::Operator;
use std::sync::Arc;

/// Who made a request, for the audit log.
#[derive(Debug, Clone)]
pub struct OperatorName(pub String);

/// A new random token and its SHA-256, both in hex.
pub fn new_token() -> anyhow::Result<(String, String)> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
    let token = hex::encode(bytes);
    let hash = hex::encode(Sha256::digest(token.as_bytes()));
    Ok((token, hash))
}

fn find<'a>(operators: &'a [Operator], token: &str) -> Option<&'a Operator> {
    let hash = Sha256::digest(token.as_bytes());
    // Compare against every operator, so timing tells nothing.
    let mut found = None;
    for op in operators {
        let Ok(expected) = hex::decode(&op.token_sha256) else {
            continue;
        };
        if bool::from(expected.ct_eq(hash.as_slice())) {
            found = Some(op);
        }
    }
    found
}

pub async fn require(State(console): State<Arc<Console>>, mut request: Request, next: Next) -> Response {
    if console.operators.is_empty() {
        request.extensions_mut().insert(OperatorName("local".into()));
        return next.run(request).await;
    }
    let token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    match token.and_then(|t| find(&console.operators, t.trim())) {
        Some(op) => {
            request.extensions_mut().insert(OperatorName(op.name.clone()));
            next.run(request).await
        }
        None => {
            let mut response =
                SbiError::without_cause(StatusCode::UNAUTHORIZED, "a valid bearer token is required").into_response();
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            response
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_match_their_hash_only() {
        let (token, hash) = new_token().unwrap();
        let ops = vec![Operator {
            name: "a".into(),
            token_sha256: hash,
        }];
        assert_eq!(find(&ops, &token).map(|o| o.name.as_str()), Some("a"));
        assert!(find(&ops, "wrong").is_none());
    }
}
