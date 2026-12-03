//! The `/.account/` segment: the pod's own pages for setup, sign-in, consent
//! and the account. LDP never sees these paths. [`routes`] claims them ahead
//! of the catch-all, and `StorageSpace::resolve` refuses them, so no write
//! can allocate a resource there.
//!
//! Every answer under the segment forbids caching and framing, refusals and
//! `405`s included.

use axum::{Router, routing::get, http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response}};

use oxigraph::model::NamedNode;

use super::AppState;
use crate::account::Setup;

pub(super) mod csrf;

/// What the pages under the segment share across requests: the owner's
/// WebID, which every session signs in as, and the setup state of this
/// start. Held once per pod in [`AppState`].
pub struct AccountState {
    #[expect(dead_code, reason = "no page signs in yet")]
    owner: NamedNode,
    #[expect(dead_code, reason = "no page reads the setup yet")]
    setup: Setup,
}

impl AccountState {
    pub fn new(owner: NamedNode, setup: Setup) -> Self {
        Self { owner, setup }
    }
}

/// The segment's routes. Three spellings, because the wildcard requires a
/// non-empty capture and matches neither bare form. Only GET and POST are
/// routed, so every other method answers `405` and no method reaches LDP.
pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/.account", get(page).post(submit))
        .route("/.account/", get(page).post(submit))
        .route("/.account/{*rest}", get(page).post(submit))
        .layer(axum::middleware::map_response(protect))
}

/// A GET under the segment. No path has a page, so every one answers `404`.
async fn page() -> Response {
    StatusCode::NOT_FOUND.into_response()
}

/// A POST under the segment. The CSRF check runs first; past it, no path
/// has a form, so every one answers `404`.
async fn submit(_: csrf::CsrfForm<serde::de::IgnoredAny>) -> Response {
    StatusCode::NOT_FOUND.into_response()
}

/// Add the headers every answer under the segment carries.
///
/// `no-store` keeps a page that shows account state or a CSRF token out of
/// every cache. `frame-ancestors 'none'` stops another origin from framing a
/// sign-in or consent form and steering the owner's clicks on it.
async fn protect(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("frame-ancestors 'none'"));
    res
}
