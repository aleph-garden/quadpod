//! CSRF protection for the POSTs under `/.account/`.
//!
//! Every POST handler there takes its form through [`CsrfForm`], which
//! refuses the request with `403` before the handler runs unless the form's
//! `csrf` field matches the token the request is expected to echo. A handler
//! that reads its form any other way skips the check, so none does.
//!
//! A signed-in request echoes its session's CSRF token, which the session
//! record holds and the pages write into their forms.
//!
//! Before sign-in the expected token is a double-submit token: the page that
//! renders a form sets a random value in a short-lived cookie scoped to the
//! segment ([`issue`]) and writes the same value into the form. A page on
//! another origin can make the browser send the cookie, but cannot read it,
//! so it cannot fill in the field.

use axum::{
    body::{Body, Bytes},
    extract::{Form, FromRequest, Request},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use serde::de::DeserializeOwned;
use subtle::ConstantTimeEq;

use crate::account::AccountError;
use crate::http::AppState;

/// The name of the double-submit cookie and of the form field that echoes it.
const NAME: &str = "csrf";

/// How long a double-submit cookie lasts, in seconds: an hour, enough to
/// fill in one form.
const MAX_AGE_SECS: u32 = 3600;

/// A fresh double-submit token and the `Set-Cookie` value that carries it.
/// The page that renders a form sends the cookie and writes the token into
/// the form's `csrf` field.
///
/// The cookie is `HttpOnly`, so no script reads it, `Secure`, and
/// `SameSite=Strict`, so a cross-site POST arrives without it.
pub(in crate::http) fn issue() -> (String, HeaderValue) {
    let token = crate::account::random_token();
    let cookie = format!(
        "{NAME}={token}; Path=/.account/; Max-Age={MAX_AGE_SECS}; HttpOnly; Secure; SameSite=Strict"
    );
    let cookie = HeaderValue::from_str(&cookie).expect("a base64url token is a valid header value");
    (token, cookie)
}

/// Where the token a POST has to echo comes from. One variant per source.
enum Expected {
    /// The CSRF token of the request's session.
    Session(String),
    /// The value of the request's double-submit cookie.
    DoubleSubmit(String),
}

impl Expected {
    /// The token this request has to echo, or `None` when it carries no
    /// source for one, which no POST can then pass. A signed-in request
    /// echoes its session's token and nothing else, so a double-submit
    /// cookie planted by a sibling origin passes no signed-in POST.
    async fn of(st: &AppState, headers: &HeaderMap) -> Result<Option<Self>, AccountError> {
        if let Some(session) = super::signed_in(st, headers).await? {
            return Ok(Some(Expected::Session(session.csrf)));
        }
        Ok(cookie(headers, NAME).map(Expected::DoubleSubmit))
    }

    /// True iff `presented` is the expected token. The comparison takes the
    /// same time for every presented value of the token's length, so timing
    /// reveals no prefix of it. An empty token matches nothing.
    fn accepts(&self, presented: &str) -> bool {
        let (Expected::Session(expected) | Expected::DoubleSubmit(expected)) = self;
        !expected.is_empty() && bool::from(expected.as_bytes().ct_eq(presented.as_bytes()))
    }
}

/// The first value of the cookie `name` across the request's `Cookie`
/// headers. A browser lists the cookie with the longest path first (RFC 6265
/// §5.4), which for this pod is the one scoped to `/.account/`.
pub(super) fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_owned())
}

/// The fields of a form POST whose CSRF token checked out, deserialized as
/// `T`. Fields `T` does not name, the `csrf` field among them, are ignored.
///
/// Refuses with `403` when the request has no expected token or the form's
/// `csrf` field does not match it, and otherwise with whatever [`Form`]
/// refuses (a wrong content type, a body over the limit, fields `T` cannot
/// hold). The token is checked first, so no refusal tells a forged request
/// anything about the form.
pub(super) struct CsrfForm<T>(pub(super) T);

impl<T: DeserializeOwned> FromRequest<AppState> for CsrfForm<T> {
    type Rejection = Response;

    async fn from_request(req: Request, state: &AppState) -> Result<Self, Self::Rejection> {
        let expected = Expected::of(state, req.headers())
            .await
            .map_err(|e| crate::http::internal_error(&e))?;
        let (parts, body) = req.into_parts();
        let bytes = Bytes::from_request(Request::from_parts(parts.clone(), body), state)
            .await
            .map_err(IntoResponse::into_response)?;
        let presented = url::form_urlencoded::parse(&bytes)
            .find(|(k, _)| k == NAME)
            .map(|(_, v)| v.into_owned());
        let valid = match (&expected, &presented) {
            (Some(e), Some(p)) => e.accepts(p),
            _ => false,
        };
        if !valid {
            return Err(StatusCode::FORBIDDEN.into_response());
        }
        let Form(fields) =
            Form::<T>::from_request(Request::from_parts(parts, Body::from(bytes)), state)
                .await
                .map_err(IntoResponse::into_response)?;
        Ok(CsrfForm(fields))
    }
}
