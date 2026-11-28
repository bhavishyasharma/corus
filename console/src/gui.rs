//! The web GUI's static files, with `index.html` for any other path that
//! has no file extension (client-side routes). A file with a `.gz` copy
//! beside it is sent compressed to clients that accept gzip.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use corus_sbi::SbiError;
use http::{HeaderMap, StatusCode, Uri, header};

use crate::Console;

fn content_type(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript",
        "css" => "text/css",
        "wasm" => "application/wasm",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn not_found(uri: &Uri) -> Response {
    SbiError::without_cause(StatusCode::NOT_FOUND, format!("nothing at {}", uri.path())).into_response()
}

pub async fn serve(State(console): State<Arc<Console>>, uri: Uri, headers: HeaderMap) -> Response {
    let Some(dir) = &console.gui_dir else {
        return not_found(&uri);
    };
    if uri.path().starts_with("/api/") {
        return not_found(&uri);
    }
    let relative = PathBuf::from(uri.path().trim_start_matches('/'));
    if relative
        .components()
        .any(|c| !matches!(c, Component::Normal(s) if !s.to_string_lossy().starts_with('.')))
    {
        return not_found(&uri);
    }
    let mut path = dir.join(&relative);
    if relative.as_os_str().is_empty() || (relative.extension().is_none() && !path.is_file()) {
        path = dir.join("index.html");
    }
    let gzip = headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|e| e.trim().split(';').next() == Some("gzip")));
    if gzip {
        let mut gz = path.clone().into_os_string();
        gz.push(".gz");
        if let Ok(body) = tokio::fs::read(&gz).await {
            return (
                [
                    (header::CONTENT_TYPE, content_type(&path)),
                    (header::CONTENT_ENCODING, "gzip"),
                    (header::VARY, "accept-encoding"),
                ],
                body,
            )
                .into_response();
        }
    }
    match tokio::fs::read(&path).await {
        Ok(body) => (
            [
                (header::CONTENT_TYPE, content_type(&path)),
                (header::VARY, "accept-encoding"),
            ],
            body,
        )
            .into_response(),
        Err(_) => not_found(&uri),
    }
}
