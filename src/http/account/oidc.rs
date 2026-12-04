//! The OIDC protocol endpoints under `/.account/`: authorization with the
//! consent page, token, client registration and end-session.
//!
//! Each handler parses the request, calls into `crate::op`, which decides,
//! and renders the answer. The token and registration endpoints read no
//! cookie and take no CSRF token: an app on another origin calls them with
//! `fetch`, and what authorizes the call is the code, the refresh token or
//! nothing at all.

use std::collections::HashMap;

use axum::{
    body::Bytes,
    extract::{Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};

use super::{csrf, escape, html, on_pod, see_other, signed_in, signed_out, AppState};
use crate::account;
use crate::op::{
    self,
    authorize::{AuthRequest, Refusal},
    client::ClientKind,
};
use crate::space::GraphName as _;

/// The pod's issuer, for `iss` on every authorization response.
fn issuer(st: &AppState) -> String {
    st.space.root().graph_iri().to_string()
}

/// The pod's own error page for a request whose app cannot be trusted with a
/// redirect.
fn refused(message: &str) -> Response {
    html(
        StatusCode::BAD_REQUEST,
        "Sign-in refused",
        &format!("<p>{}</p>", escape(message)),
    )
}

fn redirect(to: &str) -> Response {
    match HeaderValue::from_str(to) {
        Ok(location) => (StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response(),
        Err(_) => refused("The redirect URI cannot be sent as a header."),
    }
}

/// The authorization endpoint. A checked request from a signed-in owner for
/// an approved app gets a code at once; otherwise the owner signs in first,
/// and an app not yet approved gets the consent page.
pub(super) async fn authorize(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let now = st.account.now();
    let req = match op::authorize::check(
        &st.account.clients,
        st.store.as_ref(),
        &issuer(&st),
        &params,
        now,
    )
    .await
    {
        Ok(req) => req,
        Err(Refusal::Page(m)) => return refused(&m),
        Err(Refusal::Redirect(to)) => return redirect(&to),
    };
    // The request again as a query, for the sign-in page to return to and
    // the consent form to carry. Rebuilt from the parsed parameters, which
    // are all `check` read.
    let raw = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(&params)
        .finish();
    let session = match signed_in(&st, &headers).await {
        Ok(Some(s)) => s,
        Ok(None) if req.prompt_none => return error_to_app(&st, &req, "login_required"),
        Ok(None) => {
            let back = format!("/.account/authorize?{raw}");
            let login = format!(
                "/.account/login?return={}",
                url::form_urlencoded::byte_serialize(back.as_bytes()).collect::<String>()
            );
            return see_other(&on_pod(&st, &login));
        }
        Err(e) => return crate::http::internal_error(&e),
    };
    match account::is_approved(st.store.as_ref(), &req.client.id).await {
        Ok(true) => issue_code(&st, &req, &session),
        Ok(false) if req.prompt_none => error_to_app(&st, &req, "consent_required"),
        Ok(false) => consent_page(&req, &session.csrf, &raw),
        Err(e) => crate::http::internal_error(&e),
    }
}

#[derive(serde::Deserialize)]
pub(super) struct ConsentForm {
    /// The authorization request's query, as the consent page received it.
    query: String,
    /// `approve` or `decline`.
    decision: String,
}

/// The consent page's answer. The request is checked again from its query,
/// so the form carries nothing the pod trusts beyond what a fresh request
/// would.
pub(super) async fn consent(
    State(st): State<AppState>,
    headers: HeaderMap,
    csrf::CsrfForm(form): csrf::CsrfForm<ConsentForm>,
) -> Response {
    let now = st.account.now();
    let params: HashMap<String, String> = url::form_urlencoded::parse(form.query.as_bytes())
        .into_owned()
        .collect();
    let req = match op::authorize::check(
        &st.account.clients,
        st.store.as_ref(),
        &issuer(&st),
        &params,
        now,
    )
    .await
    {
        Ok(req) => req,
        Err(Refusal::Page(m)) => return refused(&m),
        Err(Refusal::Redirect(to)) => return redirect(&to),
    };
    let session = match super::owner(&st, &headers).await {
        Ok(s) => s,
        Err(res) => return res,
    };
    match form.decision.as_str() {
        "approve" => match account::approve(st.store.as_ref(), &req.client.id, now).await {
            Ok(()) => issue_code(&st, &req, &session),
            Err(e) => crate::http::internal_error(&e),
        },
        _ => error_to_app(&st, &req, "access_denied"),
    }
}

fn error_to_app(st: &AppState, req: &AuthRequest, error: &str) -> Response {
    redirect(&op::authorize::error_redirect(
        &req.redirect_uri,
        error,
        req.state.as_deref(),
        &issuer(st),
    ))
}

fn issue_code(st: &AppState, req: &AuthRequest, session: &account::SignedIn) -> Response {
    let grant = op::code::CodeGrant {
        client_id: req.client.id.clone(),
        redirect_uri: req.redirect_uri.clone(),
        challenge: req.challenge.clone(),
        nonce: req.nonce.clone(),
        scope: req.scope.clone(),
        auth_time: session.signed_in_at,
    };
    let code = st.account.codes.issue(grant, st.account.now());
    redirect(&op::authorize::code_redirect(req, &code, &issuer(st)))
}

/// The consent page for `req`. It states the client ID, where the login
/// goes, and whether the pod or the app vouches for the client ID; the name
/// the app gives itself appears only marked as its own claim.
fn consent_page(req: &AuthRequest, csrf: &str, query: &str) -> Response {
    let destination = url::Url::parse(&req.redirect_uri)
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_else(|_| req.redirect_uri.clone());
    let kind = match req.client.kind {
        ClientKind::Document => "The app publishes this client ID as a Client ID Document.",
        ClientKind::Registered => {
            "This pod issued this client ID when the app registered itself. Anyone can register."
        }
    };
    let name = req
        .client
        .name
        .as_ref()
        .map(|n| {
            format!(
                "<p>The app calls itself “{}”. The pod has not verified this.</p>\n",
                escape(n)
            )
        })
        .unwrap_or_default();
    let body = format!(
        r#"<h1>Allow an app to sign in as you?</h1>
<p>Client ID: <code>{client_id}</code></p>
<p>{kind}</p>
{name}<p>After you allow it, the login goes to <strong>{destination}</strong>.</p>
<p>Scopes: {scope}</p>
<form method="post" action="authorize">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="query" value="{query}">
<button name="decision" value="approve">Allow</button>
<button name="decision" value="decline">Decline</button>
</form>"#,
        client_id = escape(&req.client.id),
        destination = escape(&destination),
        scope = escape(&req.scope),
        csrf = escape(csrf),
        query = escape(query),
    );
    html(StatusCode::OK, "Allow an app", &body)
}

/// The token endpoint. Errors answer `400` with the OAuth error JSON, except
/// a store failure, which answers `500`.
pub(super) async fn token(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(keys) = &st.op_keys else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let form: HashMap<String, String> = url::form_urlencoded::parse(&body).into_owned().collect();
    let dpop = headers.get("dpop").and_then(|v| v.to_str().ok());
    let url = on_pod(&st, "/.account/token");
    let endpoint = op::token::TokenEndpoint {
        store: st.store.as_ref(),
        keys,
        space: &st.space,
        owner: &st.account.owner,
        clients: &st.account.clients,
        codes: &st.account.codes,
        replay: st.replay.as_ref(),
        url: &url,
    };
    match endpoint.answer(&form, dpop, st.account.now()).await {
        Ok(json) => axum::Json(json).into_response(),
        Err(e) if e.error == "server_error" => crate::http::internal_error(&e.description),
        Err(e) => oauth_error(e.error, &e.description),
    }
}

fn oauth_error(error: &str, description: &str) -> Response {
    let body = serde_json::json!({ "error": error, "error_description": description });
    (StatusCode::BAD_REQUEST, axum::Json(body)).into_response()
}

/// The registration endpoint (RFC 7591). Answers `201` with the client ID and
/// the metadata the pod registered.
pub(super) async fn register(State(st): State<AppState>, body: Bytes) -> Response {
    let metadata = match op::register::check(&body) {
        Ok(m) => m,
        Err(e) => return oauth_error(e.error, &e.description),
    };
    let now = st.account.now();
    let client_id = match account::register(st.store.as_ref(), &metadata, now).await {
        Ok(id) => id,
        Err(e) => return crate::http::internal_error(&e),
    };
    let mut answer = metadata;
    answer["client_id"] = client_id.into();
    answer["client_id_issued_at"] = now
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .into();
    (StatusCode::CREATED, axum::Json(answer)).into_response()
}

/// The CORS preflight for the token and registration endpoints.
pub(super) async fn preflight() -> Response {
    (
        StatusCode::NO_CONTENT,
        [
            (header::ACCESS_CONTROL_ALLOW_METHODS, "POST"),
            (header::ACCESS_CONTROL_ALLOW_HEADERS, "Content-Type, DPoP"),
            (header::ACCESS_CONTROL_MAX_AGE, "600"),
        ],
    )
        .into_response()
}

/// RP-initiated logout by GET, parameters in the query.
pub(super) async fn end_session_get(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    end_session(&st, &headers, &params).await
}

/// RP-initiated logout by POST, parameters in the form body.
pub(super) async fn end_session_post(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let params: HashMap<String, String> = url::form_urlencoded::parse(&body).into_owned().collect();
    end_session(&st, &headers, &params).await
}

async fn end_session(
    st: &AppState,
    headers: &HeaderMap,
    params: &HashMap<String, String>,
) -> Response {
    let Some(keys) = &st.op_keys else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match op::logout::decide(keys, &st.space, &st.account.owner, params) {
        op::logout::Decision::Refuse(m) => refused(&m),
        op::logout::Decision::LogOut { client_id } => {
            log_out(st, headers, Some(&client_id), params).await
        }
        op::logout::Decision::Confirm { client_id } => {
            confirm_page(st, headers, client_id.as_deref(), params).await
        }
    }
}

/// The confirmation's answer: log out as the request asked.
pub(super) async fn end_session_confirm(
    State(st): State<AppState>,
    headers: HeaderMap,
    csrf::CsrfForm(params): csrf::CsrfForm<HashMap<String, String>>,
) -> Response {
    let client_id = params.get("client_id").filter(|c| !c.is_empty()).cloned();
    log_out(&st, &headers, client_id.as_deref(), &params).await
}

/// End the request's session and the refresh tokens of `client_id`, when it
/// names an app the pod knows, then send the browser to the app's declared
/// post-logout URI or to the pod's signed-out page.
async fn log_out(
    st: &AppState,
    headers: &HeaderMap,
    client_id: Option<&str>,
    params: &HashMap<String, String>,
) -> Response {
    let now = st.account.now();
    match signed_in(st, headers).await {
        Ok(Some(s)) => {
            if let Err(e) = account::end_session(st.store.as_ref(), &s.session_id_hash).await {
                return crate::http::internal_error(&e);
            }
        }
        Ok(None) => {}
        Err(e) => return crate::http::internal_error(&e),
    }
    let client = match client_id {
        Some(id) => st
            .account
            .clients
            .resolve(st.store.as_ref(), id, now)
            .await
            .ok(),
        None => None,
    };
    if let Some(client) = &client {
        if let Err(e) = account::delete_refresh_tokens(st.store.as_ref(), &client.id).await {
            return crate::http::internal_error(&e);
        }
    }
    let mut res = match op::logout::redirect_after(client.as_ref(), params) {
        Some(to) => redirect(&to),
        None => html(
            StatusCode::OK,
            "Signed out",
            "<p>You are signed out of this pod.</p>",
        ),
    };
    let cleared = signed_out(st);
    for cookie in cleared.headers().get_all(header::SET_COOKIE) {
        res.headers_mut().append(header::SET_COOKIE, cookie.clone());
    }
    res
}

/// The page that asks the owner before a logout no valid hint backs.
async fn confirm_page(
    st: &AppState,
    headers: &HeaderMap,
    client_id: Option<&str>,
    params: &HashMap<String, String>,
) -> Response {
    let (token, cookie) = match signed_in(st, headers).await {
        Ok(Some(s)) => (s.csrf, None),
        Ok(None) => {
            let (token, cookie) = csrf::issue();
            (token, Some(cookie))
        }
        Err(e) => return crate::http::internal_error(&e),
    };
    let field = |k: &str| escape(params.get(k).map(String::as_str).unwrap_or_default());
    let app = client_id
        .map(|c| {
            format!(
                "<p>The request names the app <code>{}</code>.</p>\n",
                escape(c)
            )
        })
        .unwrap_or_default();
    let body = format!(
        r#"<h1>Sign out?</h1>
{app}<form method="post" action="end-session/confirm">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="client_id" value="{client_id}">
<input type="hidden" name="post_logout_redirect_uri" value="{uri}">
<input type="hidden" name="state" value="{state}">
<button>Sign out</button>
</form>"#,
        csrf = escape(&token),
        client_id = escape(client_id.unwrap_or_default()),
        uri = field("post_logout_redirect_uri"),
        state = field("state"),
    );
    let mut res = html(StatusCode::OK, "Sign out", &body);
    if let Some(cookie) = cookie {
        res.headers_mut().append(header::SET_COOKIE, cookie);
    }
    res
}
