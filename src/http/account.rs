//! The `/.account/` segment: the pod's own pages for setup, sign-in, consent
//! and the account. LDP never sees these paths. [`routes`] claims them ahead
//! of the catch-all, and `StorageSpace::resolve` refuses them, so no write
//! can allocate a resource there.
//!
//! Every answer under the segment forbids caching and framing, refusals and
//! `405`s included.

use std::{sync::Arc, time::SystemTime};

use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};

use oxigraph::model::NamedNode;

use super::AppState;
use crate::account::{self, AccountError, Setup, SetupError, SetupRefusal, SignedIn};
use crate::space::GraphName as _;

pub(super) mod csrf;
mod oidc;
mod passkey;
mod throttle;

/// Where the pages read the current time. Tests replace it to move time
/// without waiting.
pub(super) type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// What the pages under the segment share across requests: the owner's
/// WebID, which every session signs in as, the setup state of this start,
/// the throttle on failed sign-ins, the WebAuthn relying party with the
/// passkey ceremonies in progress, the client resolver and the authorization
/// codes in flight, and the clock. Held once per pod in [`AppState`].
pub struct AccountState {
    owner: NamedNode,
    setup: Setup,
    throttle: throttle::Throttle,
    /// `None` when the base URI's host cannot be a relying party ID, which
    /// turns passkeys off.
    webauthn: Option<webauthn_rs::Webauthn>,
    ceremonies: passkey::Ceremonies,
    clients: crate::op::client::Clients,
    codes: crate::op::code::Codes,
    clock: Clock,
}

impl AccountState {
    /// The state for a pod whose owner is `owner`, whose setup is `setup`
    /// and whose base URI is `base`. The relying party ID is the host of
    /// `base` and the one origin a passkey ceremony accepts is its origin.
    /// Client ID Documents are fetched under the default fetch policy until
    /// [`AccountState::with_fetcher`] names another fetcher.
    pub fn new(owner: NamedNode, setup: Setup, base: &str) -> Self {
        let policy = crate::auth::safe_fetch::FetchPolicy::default();
        let fetcher = crate::op::client::GuardedFetcher::new(
            crate::auth::safe_fetch::GuardedClient::new(&policy),
            policy,
        );
        Self {
            owner,
            setup,
            throttle: throttle::Throttle::default(),
            webauthn: passkey::relying_party(base),
            ceremonies: passkey::Ceremonies::default(),
            clients: crate::op::client::Clients::new(Arc::new(fetcher)),
            codes: crate::op::code::Codes::default(),
            clock: Arc::new(SystemTime::now),
        }
    }

    /// This state fetching Client ID Documents through `fetcher`.
    pub fn with_fetcher(mut self, fetcher: Arc<dyn crate::op::client::DocumentFetcher>) -> Self {
        self.clients = crate::op::client::Clients::new(fetcher);
        self
    }

    /// This state with `clock` in place of the system clock.
    #[cfg(test)]
    pub(crate) fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    fn now(&self) -> SystemTime {
        (self.clock)()
    }
}

/// The name of the cookie that carries the session ID.
const SESSION_COOKIE: &str = "qp_session";

/// The paths of the OIDC protocol endpoints.
const PROTOCOL_PATHS: [&str; 5] = [
    "/.account/authorize",
    "/.account/token",
    "/.account/register",
    "/.account/end-session",
    "/.account/end-session/confirm",
];

/// The segment's routes. Three spellings, because the wildcard requires a
/// non-empty capture and matches neither bare form. Only GET and POST are
/// routed, so every other method answers `405` and no method reaches LDP.
/// A named page takes precedence over the wildcard. The protocol endpoints
/// are routed only while the pod runs as an identity provider (`op_on`);
/// otherwise each of their paths answers `404` to every method.
pub(super) fn routes(op_on: bool) -> Router<AppState> {
    let protocol = if op_on {
        Router::new()
            .route(
                "/.account/authorize",
                get(oidc::authorize).post(oidc::consent),
            )
            .route(
                "/.account/token",
                post(oidc::token).options(oidc::preflight),
            )
            .route(
                "/.account/register",
                post(oidc::register).options(oidc::preflight),
            )
            .route(
                "/.account/end-session",
                get(oidc::end_session_get).post(oidc::end_session_post),
            )
            .route(
                "/.account/end-session/confirm",
                post(oidc::end_session_confirm),
            )
    } else {
        PROTOCOL_PATHS
            .into_iter()
            .fold(Router::new(), |r, p| r.route(p, axum::routing::any(page)))
    };
    Router::new()
        .merge(protocol)
        .route("/.account", get(page).post(submit))
        .route("/.account/", get(home).post(submit))
        .route("/.account/setup", get(setup_page).post(setup_submit))
        .route(
            "/.account/setup/passkey/options",
            post(passkey::setup_options),
        )
        .route("/.account/setup/passkey", post(passkey::setup_passkey))
        .route("/.account/login", get(login_page).post(login_submit))
        .route(
            "/.account/login/passkey/options",
            post(passkey::login_options),
        )
        .route("/.account/login/passkey", post(passkey::login_passkey))
        .route("/.account/passkey.js", get(passkey::script))
        .route("/.account/logout", post(logout))
        .route("/.account/password", post(change_password))
        .route("/.account/passkey/options", post(passkey::add_options))
        .route("/.account/passkey", post(passkey::add_passkey))
        .route("/.account/passkey/remove", post(remove_passkey))
        .route("/.account/sessions/end", post(end_session))
        .route("/.account/apps/revoke", post(revoke_app))
        .route("/.account/{*rest}", get(page).post(submit))
        .layer(axum::middleware::map_response(protect))
}

/// The signed-in identity of a request: the session its session cookie
/// names, when that session exists and has not expired. Every page and
/// endpoint that asks "which WebID is signed in" asks here.
pub(crate) async fn signed_in(
    st: &AppState,
    headers: &HeaderMap,
) -> Result<Option<SignedIn>, AccountError> {
    let Some(id) = csrf::cookie(headers, SESSION_COOKIE) else {
        return Ok(None);
    };
    account::session(st.store.as_ref(), &id, &st.account.owner, st.account.now()).await
}

/// A GET under the segment with no page behind it.
async fn page() -> Response {
    StatusCode::NOT_FOUND.into_response()
}

/// A POST under the segment. The CSRF check runs first; past it, no path
/// has a form, so every one answers `404`.
async fn submit(_: csrf::CsrfForm<serde::de::IgnoredAny>) -> Response {
    StatusCode::NOT_FOUND.into_response()
}

/// The account page. A browser without a session goes to the sign-in page,
/// which returns it here.
async fn home(State(st): State<AppState>, headers: HeaderMap) -> Response {
    match owner(&st, &headers).await {
        Ok(s) => account_page(&st, &s, StatusCode::OK, None).await,
        Err(res) => res,
    }
}

/// The signed-in session of a request, or the answer that sends a browser
/// without one to the sign-in page and back to the account page.
async fn owner(st: &AppState, headers: &HeaderMap) -> Result<SignedIn, Response> {
    match signed_in(st, headers).await {
        Ok(Some(s)) => Ok(s),
        Ok(None) => Err(sign_in_first(st)),
        Err(e) => Err(super::internal_error(&e)),
    }
}

/// The signed-in session of a request that changes a credential, when it
/// signed in within [`account::FRESH`]. Otherwise the answer that sends the
/// browser to sign in again and back to the account page; the request then
/// changes nothing.
async fn fresh_owner(st: &AppState, headers: &HeaderMap) -> Result<SignedIn, Response> {
    let s = owner(st, headers).await?;
    if s.is_fresh(st.account.now()) {
        Ok(s)
    } else {
        Err(sign_in_first(st))
    }
}

/// Send the browser to the sign-in page, which returns it to the account
/// page.
fn sign_in_first(st: &AppState) -> Response {
    see_other(&on_pod(st, "/.account/login?return=/.account/"))
}

/// The account page for the session `s`, with `message` above it. Its four
/// sections are the password, the passkeys, the sessions and the approved
/// apps.
async fn account_page(
    st: &AppState,
    s: &SignedIn,
    status: StatusCode,
    message: Option<&str>,
) -> Response {
    let store = st.store.as_ref();
    let records = async {
        Ok::<_, AccountError>((
            account::has_password(store).await?,
            account::passkeys(store).await?,
            account::sessions(store, st.account.now()).await?,
            account::approvals(store).await?,
        ))
    };
    let (has_password, passkeys, sessions, approvals) = match records.await {
        Ok(records) => records,
        Err(e) => return super::internal_error(&e),
    };
    let csrf = escape(&s.csrf);
    let message = message
        .map(|m| format!("<p>{}</p>\n", escape(m)))
        .unwrap_or_default();
    let (password, verb) = if has_password {
        ("The account has a password.", "Change password")
    } else {
        ("The account has no password.", "Set password")
    };
    let passkeys: String = passkeys
        .iter()
        .map(|k| {
            format!(
                r#"<li>{label}, added {created}
<form method="post" action="passkey/remove">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="id" value="{id}">
<button>Remove</button>
</form></li>
"#,
                label = escape(&k.label),
                created = escape(&k.created),
                id = k.id,
            )
        })
        .collect();
    let sessions: String = sessions
        .iter()
        .map(|r| {
            let current = if r.session_id_hash == s.session_id_hash {
                " (this session)"
            } else {
                ""
            };
            format!(
                r#"<li>{user_agent}, signed in {signed_in}, last used {last_use}{current}
<form method="post" action="sessions/end">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="session" value="{hash}">
<button>End</button>
</form></li>
"#,
                user_agent = escape(&r.user_agent),
                signed_in = escape(&r.signed_in),
                last_use = escape(&r.last_use),
                hash = escape(&r.session_id_hash),
            )
        })
        .collect();
    let apps: String = if approvals.is_empty() {
        "<p>No app is approved.</p>".to_owned()
    } else {
        let items: String = approvals
            .iter()
            .map(|a| {
                format!(
                    r#"<li>{client_id}, approved {approved}
<form method="post" action="apps/revoke">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="client_id" value="{client_id}">
<button>Revoke</button>
</form></li>
"#,
                    client_id = escape(&a.client_id),
                    approved = escape(&a.approved),
                )
            })
            .collect();
        format!("<ul>\n{items}</ul>")
    };
    let add_passkey = if st.account.webauthn.is_some() {
        format!(
            r#"
<form method="post" action="passkey" data-passkey="create" data-options="passkey/options">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="credential" value="">
<label>Passkey name <input name="label" required></label>
<button>Add a passkey</button>
</form>
<p data-passkey-status></p>
<script src="passkey.js"></script>"#
        )
    } else {
        String::new()
    };
    let body = format!(
        r#"<h1>Account</h1>
{message}<p>Signed in as {webid}.</p>
<form method="post" action="logout">
<input type="hidden" name="csrf" value="{csrf}">
<button>Sign out</button>
</form>
<h2>Password</h2>
<p>{password}</p>
<form method="post" action="password">
<input type="hidden" name="csrf" value="{csrf}">
<label>New password <input type="password" name="password" minlength="15" maxlength="128" autocomplete="new-password" required></label>
<button>{verb}</button>
</form>
<h2>Passkeys</h2>
<ul>
{passkeys}</ul>{add_passkey}
<h2>Sessions</h2>
<ul>
{sessions}</ul>
<h2>Apps</h2>
{apps}"#,
        webid = escape(s.webid.as_str()),
    );
    html(status, "Account", &body)
}

#[derive(serde::Deserialize)]
struct PasswordForm {
    password: String,
}

/// Set the account's password, replacing the one it holds, from a fresh
/// session. A password that breaks the password rule changes nothing and
/// answers the account page with the rule it broke.
async fn change_password(
    State(st): State<AppState>,
    headers: HeaderMap,
    csrf::CsrfForm(form): csrf::CsrfForm<PasswordForm>,
) -> Response {
    let s = match fresh_owner(&st, &headers).await {
        Ok(s) => s,
        Err(res) => return res,
    };
    match account::set_password(st.store.as_ref(), &form.password).await {
        Ok(()) => see_other(&on_pod(&st, "/.account/")),
        Err(AccountError::Password(e)) => {
            account_page(
                &st,
                &s,
                StatusCode::UNPROCESSABLE_ENTITY,
                Some(&e.to_string()),
            )
            .await
        }
        Err(e) => super::internal_error(&e),
    }
}

#[derive(serde::Deserialize)]
struct RemovePasskeyForm {
    id: String,
}

/// Remove the passkey `id` from a fresh session. The account's last
/// credential stays, and the account page says why.
async fn remove_passkey(
    State(st): State<AppState>,
    headers: HeaderMap,
    csrf::CsrfForm(form): csrf::CsrfForm<RemovePasskeyForm>,
) -> Response {
    let s = match fresh_owner(&st, &headers).await {
        Ok(s) => s,
        Err(res) => return res,
    };
    let removed = match uuid::Uuid::parse_str(&form.id) {
        Ok(id) => account::remove_passkey(st.store.as_ref(), id).await,
        Err(_) => Err(AccountError::NoSuchCredential),
    };
    match removed {
        Ok(()) => see_other(&on_pod(&st, "/.account/")),
        Err(AccountError::LastCredential) => {
            let message = "The account's last credential cannot be removed. Add another one first.";
            account_page(&st, &s, StatusCode::CONFLICT, Some(message)).await
        }
        Err(AccountError::NoSuchCredential) => {
            account_page(
                &st,
                &s,
                StatusCode::NOT_FOUND,
                Some("The account holds no such passkey."),
            )
            .await
        }
        Err(e) => super::internal_error(&e),
    }
}

#[derive(serde::Deserialize)]
struct SetupQuery {
    token: Option<String>,
}

#[derive(serde::Deserialize)]
struct SetupForm {
    token: String,
    password: String,
}

/// The setup page: with this start's valid token, a form that creates the
/// account's first credential.
async fn setup_page(State(st): State<AppState>, Query(q): Query<SetupQuery>) -> Response {
    match st
        .account
        .setup
        .check(q.token.as_deref(), st.account.now())
        .await
    {
        Ok(()) => setup_form(
            &st,
            StatusCode::OK,
            q.token.as_deref().unwrap_or_default(),
            None,
        ),
        Err(refusal) => setup_refusal(refusal),
    }
}

/// A setup submission: creates the account with the password, consumes
/// the token, signs the owner in and sends the browser to the account page.
async fn setup_submit(
    State(st): State<AppState>,
    headers: HeaderMap,
    csrf::CsrfForm(form): csrf::CsrfForm<SetupForm>,
) -> Response {
    let now = st.account.now();
    match st
        .account
        .setup
        .complete_with_password(st.store.as_ref(), &form.token, &form.password, now)
        .await
    {
        Ok(()) => sign_in(&st, &headers, now, &on_pod(&st, "/.account/")).await,
        Err(SetupError::Refused(refusal)) => setup_refusal(refusal),
        Err(SetupError::Password(e)) => setup_form(
            &st,
            StatusCode::UNPROCESSABLE_ENTITY,
            &form.token,
            Some(&e.to_string()),
        ),
        Err(SetupError::Account(e)) => super::internal_error(&e),
    }
}

/// The setup form for `token`, with `message` above it: a password, or a
/// passkey when passkeys are on, creates the first credential.
fn setup_form(st: &AppState, status: StatusCode, token: &str, message: Option<&str>) -> Response {
    let (csrf, cookie) = csrf::issue();
    let message = message
        .map(|m| format!("<p>{}</p>\n", escape(m)))
        .unwrap_or_default();
    let passkey = if st.account.webauthn.is_some() {
        format!(
            r#"
<form method="post" action="setup/passkey" data-passkey="create" data-options="setup/passkey/options">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="token" value="{token}">
<input type="hidden" name="credential" value="">
<label>Passkey name <input name="label" required></label>
<button>Create account with a passkey</button>
</form>
<p data-passkey-status></p>
<script src="passkey.js"></script>"#,
            csrf = escape(&csrf),
            token = escape(token),
        )
    } else {
        String::new()
    };
    let body = format!(
        r#"<h1>Set up your account</h1>
{message}<form method="post" action="setup">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="token" value="{token}">
<label>Password <input type="password" name="password" minlength="15" maxlength="128" autocomplete="new-password" required></label>
<button>Create account</button>
</form>{passkey}"#,
        csrf = escape(&csrf),
        token = escape(token),
    );
    let mut res = html(status, "Set up your account", &body);
    res.headers_mut().append(header::SET_COOKIE, cookie);
    res
}

fn setup_refusal(refusal: SetupRefusal) -> Response {
    let status = match refusal {
        SetupRefusal::Missing => StatusCode::BAD_REQUEST,
        SetupRefusal::Closed | SetupRefusal::Invalid | SetupRefusal::Expired => {
            StatusCode::FORBIDDEN
        }
    };
    html(
        status,
        "Setup",
        &format!("<p>{}</p>", escape(&refusal.to_string())),
    )
}

/// The one message every failed sign-in answers with, whatever was wrong.
const SIGN_IN_FAILED: &str = "Sign-in failed.";

#[derive(serde::Deserialize)]
struct LoginQuery {
    #[serde(rename = "return")]
    target: Option<String>,
}

#[derive(serde::Deserialize)]
struct LoginForm {
    password: String,
    #[serde(rename = "return")]
    target: Option<String>,
}

/// The page to return to after sign-in, as a path with an optional query:
/// `requested` when it names a path under `/.account/` that a browser
/// resolves to itself, the account page otherwise. The path admits only
/// unreserved characters and no `.` or `..` segment, so neither a
/// percent-encoded dot nor a backslash can lead a browser out of the
/// segment; the query admits visible ASCII except `#` and `\`.
fn return_path(requested: Option<&str>) -> &str {
    let valid = |r: &str| {
        let (path, query) = r.split_once('?').unwrap_or((r, ""));
        let Some(rest) = path.strip_prefix("/.account/") else {
            return false;
        };
        rest.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~/".contains(&b))
            && rest
                .split('/')
                .all(|segment| segment != "." && segment != "..")
            && query
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'#' && b != b'\\')
    };
    requested.filter(|r| valid(r)).unwrap_or("/.account/")
}

/// The absolute URL of `path`, a path under `/.account/`, on the pod's own
/// origin.
fn on_pod(st: &AppState, path: &str) -> String {
    format!("{}{}", st.space.root().graph_iri(), &path[1..])
}

/// The sign-in page. A browser whose session signed in within
/// [`account::FRESH`] goes on to the page it asked to return to. An older
/// session gets the form, so an owner sent to sign in again before a
/// credential change can.
async fn login_page(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LoginQuery>,
) -> Response {
    let target = return_path(q.target.as_deref());
    match signed_in(&st, &headers).await {
        Ok(Some(s)) if s.is_fresh(st.account.now()) => see_other(&on_pod(&st, target)),
        Ok(_) => login_form(&st, &headers, StatusCode::OK, target, None).await,
        Err(e) => super::internal_error(&e),
    }
}

/// A password sign-in. Success creates a new session, ends the one the
/// browser presented, if any, and sends it to its [`return_path`]. Every
/// failure answers [`SIGN_IN_FAILED`] and creates no session.
async fn login_submit(
    State(st): State<AppState>,
    Peer(peer): Peer,
    headers: HeaderMap,
    csrf::CsrfForm(form): csrf::CsrfForm<LoginForm>,
) -> Response {
    let now = st.account.now();
    let target = return_path(form.target.as_deref());
    if let Err(wait) = st.account.throttle.admit(peer, now) {
        return throttled(&st, &headers, target, wait).await;
    }
    // A password the rule refuses cannot be the account's, so it fails
    // without reaching the hasher.
    let matches = account::check_password(&form.password).is_ok()
        && match account::verify_password(st.store.as_ref(), &form.password).await {
            Ok(m) => m,
            Err(e) => return super::internal_error(&e),
        };
    if !matches {
        return login_form(
            &st,
            &headers,
            StatusCode::FORBIDDEN,
            target,
            Some(SIGN_IN_FAILED),
        )
        .await;
    }
    st.account.throttle.succeeded(peer);
    replace_session(&st, &headers, now, &on_pod(&st, target)).await
}

/// End the session the browser presented, if any, then [`sign_in`].
async fn replace_session(
    st: &AppState,
    headers: &HeaderMap,
    now: SystemTime,
    target: &str,
) -> Response {
    match signed_in(st, headers).await {
        Ok(Some(old)) => {
            if let Err(e) = account::end_session(st.store.as_ref(), &old.session_id_hash).await {
                return super::internal_error(&e);
            }
        }
        Ok(None) => {}
        Err(e) => return super::internal_error(&e),
    }
    sign_in(st, headers, now, target).await
}

/// The refusal of a sign-in attempt inside its IP's throttle window, which
/// ends after `wait`.
async fn throttled(
    st: &AppState,
    headers: &HeaderMap,
    target: &str,
    wait: std::time::Duration,
) -> Response {
    // Whole seconds, rounded up, so a retry at the stated time is admitted.
    let secs = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
    let message = format!("Too many failed sign-ins. Try again in {secs} seconds.");
    let mut res = login_form(
        st,
        headers,
        StatusCode::TOO_MANY_REQUESTS,
        target,
        Some(&message),
    )
    .await;
    res.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(secs));
    res
}

/// The client IP of a request, from the socket the pod accepted it on.
/// `None` when the server runs without connection info, which only tests
/// do.
struct Peer(Option<std::net::IpAddr>);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for Peer {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _: &S,
    ) -> Result<Self, Self::Rejection> {
        let info = parts
            .extensions
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>();
        Ok(Peer(info.map(|axum::extract::ConnectInfo(addr)| addr.ip())))
    }
}

/// The sign-in form returning to `target`, with `message` above it: the
/// password, and a passkey when passkeys are on. A request that carries a
/// session gets the session's CSRF token in the form, which is the one
/// token its POST passes with; any other gets a fresh double-submit token.
async fn login_form(
    st: &AppState,
    headers: &HeaderMap,
    status: StatusCode,
    target: &str,
    message: Option<&str>,
) -> Response {
    let (csrf, cookie) = match signed_in(st, headers).await {
        Ok(Some(s)) => (s.csrf, None),
        Ok(None) => {
            let (token, cookie) = csrf::issue();
            (token, Some(cookie))
        }
        Err(e) => return super::internal_error(&e),
    };
    let message = message
        .map(|m| format!("<p>{}</p>\n", escape(m)))
        .unwrap_or_default();
    let passkey = if st.account.webauthn.is_some() {
        format!(
            r#"
<form method="post" action="login/passkey" data-passkey="get" data-options="login/passkey/options">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="return" value="{target}">
<input type="hidden" name="credential" value="">
<button>Sign in with a passkey</button>
</form>
<p data-passkey-status></p>
<script src="passkey.js"></script>"#,
            csrf = escape(&csrf),
            target = escape(target),
        )
    } else {
        String::new()
    };
    let body = format!(
        r#"<h1>Sign in</h1>
{message}<form method="post" action="login">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="return" value="{target}">
<label>Password <input type="password" name="password" autocomplete="current-password" required></label>
<button>Sign in</button>
</form>{passkey}"#,
        csrf = escape(&csrf),
        target = escape(target),
    );
    let mut res = html(status, "Sign in", &body);
    if let Some(cookie) = cookie {
        res.headers_mut().append(header::SET_COOKIE, cookie);
    }
    res
}

/// Sign out: delete the request's session record, clear the cookie and
/// send the browser to the sign-in page.
async fn logout(
    State(st): State<AppState>,
    headers: HeaderMap,
    _: csrf::CsrfForm<serde::de::IgnoredAny>,
) -> Response {
    match signed_in(&st, &headers).await {
        Ok(Some(s)) => {
            if let Err(e) = account::end_session(st.store.as_ref(), &s.session_id_hash).await {
                return super::internal_error(&e);
            }
        }
        Ok(None) => {}
        Err(e) => return super::internal_error(&e),
    }
    signed_out(&st)
}

/// The answer after the request's own session ended: clear the cookie and
/// send the browser to the sign-in page.
fn signed_out(st: &AppState) -> Response {
    let mut res = see_other(&on_pod(st, "/.account/login"));
    res.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&format!(
            "{SESSION_COOKIE}=; Path=/.account/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"
        ))
        .expect("a static cookie is a valid header value"),
    );
    res
}

#[derive(serde::Deserialize)]
struct EndSessionForm {
    session: String,
}

/// End the session whose ID hash is `session`, as the session list names
/// it. Ending the request's own session signs it out; ending another sends
/// the browser back to the account page.
async fn end_session(
    State(st): State<AppState>,
    headers: HeaderMap,
    csrf::CsrfForm(form): csrf::CsrfForm<EndSessionForm>,
) -> Response {
    let s = match owner(&st, &headers).await {
        Ok(s) => s,
        Err(res) => return res,
    };
    match account::end_session(st.store.as_ref(), &form.session).await {
        Ok(()) if form.session == s.session_id_hash => signed_out(&st),
        Ok(()) => see_other(&on_pod(&st, "/.account/")),
        Err(AccountError::Malformed(_)) => {
            account_page(
                &st,
                &s,
                StatusCode::BAD_REQUEST,
                Some("The pod holds no such session."),
            )
            .await
        }
        Err(e) => super::internal_error(&e),
    }
}

#[derive(serde::Deserialize)]
struct RevokeAppForm {
    client_id: String,
}

/// Revoke the approval of the app `client_id`, so its next authorization
/// asks for consent again, and send the browser back to the account page.
/// Any session may revoke, however long ago it signed in.
async fn revoke_app(
    State(st): State<AppState>,
    headers: HeaderMap,
    csrf::CsrfForm(form): csrf::CsrfForm<RevokeAppForm>,
) -> Response {
    if let Err(res) = owner(&st, &headers).await {
        return res;
    }
    match account::revoke(st.store.as_ref(), &form.client_id, st.account.now()).await {
        Ok(()) => see_other(&on_pod(&st, "/.account/")),
        Err(e) => super::internal_error(&e),
    }
}

/// Create a session signed in at `now`, set its cookie and send the browser
/// to `target`. The session ID is new, whatever cookie the request carried.
async fn sign_in(st: &AppState, headers: &HeaderMap, now: SystemTime, target: &str) -> Response {
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let new = match account::create_session(st.store.as_ref(), user_agent, now).await {
        Ok(new) => new,
        Err(e) => return super::internal_error(&e),
    };
    // `Lax`, so a top-level GET from an app on another origin carries the
    // cookie into the authorization flow. A cross-site POST does not.
    let cookie = format!(
        "{SESSION_COOKIE}={}; Path=/.account/; Max-Age={}; HttpOnly; Secure; SameSite=Lax",
        new.id,
        account::SESSION_ABSOLUTE.as_secs(),
    );
    let mut res = see_other(target);
    res.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).expect("a base64url token is a valid header value"),
    );
    res
}

fn see_other(location: &str) -> Response {
    let location =
        HeaderValue::from_str(location).expect("a URL under the base URI is a valid header value");
    (StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response()
}

/// A minimal HTML page. `body` is HTML; every value it interpolates is
/// already escaped with [`escape`].
fn html(status: StatusCode, title: &str, body: &str) -> Response {
    let doc = format!(
        r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>{}</title></head>
<body>
{body}
</body>
</html>
"#,
        escape(title),
    );
    (
        status,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        doc,
    )
        .into_response()
}

/// `s` with the five characters that are markup in HTML text and attribute
/// values replaced by their character references.
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Add the headers every answer under the segment carries.
///
/// `no-store` keeps a page that shows account state or a CSRF token out of
/// every cache. `frame-ancestors 'none'` stops another origin from framing a
/// sign-in or consent form and steering the owner's clicks on it.
async fn protect(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("frame-ancestors 'none'"),
    );
    res
}
