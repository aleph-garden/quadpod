//! Passkeys on the setup page.
//!
//! A ceremony takes two POSTs, both through [`csrf::CsrfForm`]. The first
//! starts it: the pod keeps the ceremony's state in memory under a fresh
//! ID, sets that ID in the [`CEREMONY_COOKIE`] and answers with the options
//! the browser hands to `navigator.credentials`. The second is the page's
//! form, submitted with the browser's answer as JSON in its `credential`
//! field, and finishes the ceremony against the state the cookie names.
//! [`SCRIPT`], served from this segment, connects the two, so the pages need
//! no inline script.
//!
//! The first finish that names a state takes it out of the map, whatever
//! its outcome, and a state expires [`CHALLENGE_LIFETIME`] after its start,
//! so every challenge verifies at most one answer.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use axum::{extract::State, http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response}};
use webauthn_rs::prelude::{PasskeyRegistration, RegisterPublicKeyCredential, Url, Uuid};
use webauthn_rs::{Webauthn, WebauthnBuilder};

use super::{csrf, AppState};
use crate::account::{self, SetupError};

/// How long a ceremony's state stays valid after its start.
const CHALLENGE_LIFETIME: Duration = Duration::from_secs(5 * 60);

/// The name of the cookie that carries the ID of the browser's ceremony in
/// progress.
const CEREMONY_COOKIE: &str = "qp_ceremony";

/// The WebAuthn user handle of the account. The pod holds one account, so
/// the handle is a constant; the relying party ID tells two pods apart.
const USER_HANDLE: Uuid = Uuid::from_u128(0x7175_6164_706f_6400_6f77_6e65_7200_0001);

/// The script the pages load from `/.account/passkey.js`.
const SCRIPT: &str = include_str!("passkey.js");

/// The relying party for `base`, the pod's base URI: its host is the RP ID
/// and its origin the one origin a ceremony accepts. `None`, with a
/// warning, when the host is an IP address, which WebAuthn accepts as no
/// RP ID, so passkeys are off for that pod.
pub(super) fn relying_party(base: &str) -> Option<Webauthn> {
    let built = Url::parse(base).ok().and_then(|url| {
        let host = url.domain()?.to_owned();
        let origin = Url::parse(&url.origin().ascii_serialization()).ok()?;
        WebauthnBuilder::new(&host, &origin).ok()?.rp_name(&host).build().ok()
    });
    if built.is_none() {
        tracing::warn!("passkeys are off: the host of {base} is no domain name");
    }
    built
}

/// The state of one ceremony in progress.
enum Ceremony {
    Registration(PasskeyRegistration),
}

/// The ceremonies in progress, by ID, with the instant each expires.
///
/// Its ceiling: every start adds an entry until it expires, so a client
/// that starts ceremonies in a loop holds memory for the ones it started in
/// the last [`CHALLENGE_LIFETIME`]. A per-IP cap like the sign-in
/// throttle's is the upgrade.
#[derive(Default)]
pub(super) struct Ceremonies {
    states: Mutex<HashMap<String, (Ceremony, SystemTime)>>,
}

impl Ceremonies {
    /// Keep `ceremony`, started at `now`, and return the ID it is kept
    /// under. Drops every expired state first.
    fn start(&self, ceremony: Ceremony, now: SystemTime) -> String {
        let id = account::random_token();
        let mut states = self.states.lock().expect("nothing panics holding this lock");
        states.retain(|_, (_, expires)| *expires > now);
        states.insert(id.clone(), (ceremony, now + CHALLENGE_LIFETIME));
        id
    }

    /// Take the state kept under `id` out of the map. `None` when there is
    /// none or it has expired at `now`.
    fn take(&self, id: Option<&str>, now: SystemTime) -> Option<Ceremony> {
        let mut states = self.states.lock().expect("nothing panics holding this lock");
        let (ceremony, expires) = states.remove(id?)?;
        (expires > now).then_some(ceremony)
    }
}

/// Answer a ceremony start: `options` as JSON, and the cookie that names
/// the state kept under `id`.
fn options(options: &impl serde::Serialize, id: &str) -> Response {
    let cookie = format!(
        "{CEREMONY_COOKIE}={id}; Path=/.account/; Max-Age={}; HttpOnly; Secure; SameSite=Strict",
        CHALLENGE_LIFETIME.as_secs(),
    );
    let cookie = HeaderValue::from_str(&cookie).expect("a base64url token is a valid header value");
    let mut res = axum::Json(options).into_response();
    res.headers_mut().append(header::SET_COOKIE, cookie);
    res
}

/// The ceremony state the request's cookie names, taken out of the map.
fn take(st: &AppState, headers: &HeaderMap) -> Option<Ceremony> {
    let id = csrf::cookie(headers, CEREMONY_COOKIE);
    st.account.ceremonies.take(id.as_deref(), st.account.now())
}

/// `/.account/passkey.js`.
pub(super) async fn script() -> Response {
    ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], SCRIPT).into_response()
}

#[derive(serde::Deserialize)]
pub(super) struct SetupOptionsForm {
    token: String,
}

/// Start a passkey registration on the setup page, when the form carries
/// this start's valid setup token.
pub(super) async fn setup_options(
    State(st): State<AppState>,
    csrf::CsrfForm(form): csrf::CsrfForm<SetupOptionsForm>,
) -> Response {
    let Some(webauthn) = &st.account.webauthn else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let now = st.account.now();
    if let Err(refusal) = st.account.setup.check(Some(&form.token), now).await {
        return super::setup_refusal(refusal);
    }
    let owner = st.account.owner.as_str();
    match webauthn.start_passkey_registration(USER_HANDLE, owner, owner, None) {
        Ok((challenge, state)) => {
            let id = st.account.ceremonies.start(Ceremony::Registration(state), now);
            options(&challenge, &id)
        }
        Err(e) => crate::http::internal_error(&e),
    }
}

#[derive(serde::Deserialize)]
pub(super) struct SetupPasskeyForm {
    token: String,
    label: String,
    credential: String,
}

/// Finish the setup page's passkey registration: a passkey the ceremony
/// verifies creates the account under `label`, consumes the token, signs
/// the owner in and sends the browser to the account page. A failed
/// registration leaves the token valid.
pub(super) async fn setup_passkey(
    State(st): State<AppState>,
    headers: HeaderMap,
    csrf::CsrfForm(form): csrf::CsrfForm<SetupPasskeyForm>,
) -> Response {
    let Some(webauthn) = &st.account.webauthn else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let label = form.label.trim();
    if label.is_empty() {
        return super::setup_form(&st, StatusCode::UNPROCESSABLE_ENTITY, &form.token, Some("Name the passkey."));
    }
    let verified = match take(&st, &headers) {
        Some(Ceremony::Registration(state)) => serde_json::from_str::<RegisterPublicKeyCredential>(&form.credential)
            .ok()
            .and_then(|credential| webauthn.finish_passkey_registration(&credential, &state).ok()),
        _ => None,
    };
    let Some(passkey) = verified else {
        let message = "The passkey registration failed. Try again.";
        return super::setup_form(&st, StatusCode::UNPROCESSABLE_ENTITY, &form.token, Some(message));
    };
    let now = st.account.now();
    match st.account.setup.complete_with_passkey(st.store.as_ref(), &form.token, label, &passkey, now).await {
        Ok(()) => super::sign_in(&st, &headers, now, &super::on_pod(&st, "/.account/")).await,
        Err(SetupError::Refused(refusal)) => super::setup_refusal(refusal),
        Err(e) => crate::http::internal_error(&e),
    }
}
