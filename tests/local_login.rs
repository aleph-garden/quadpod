//! The owner's account from first start to recovery, on a RocksDB store:
//! setup from the logged URL, sign-out and sign-in, a passkey, an app
//! approval and its revocation, `owner reset` with the pod stopped, and
//! the next start.
//!
//! Its own test binary, and therefore its own process, for the reason
//! `tests/observability.rs` gives: `tracing`'s callsite-interest cache is
//! global, so the capturing subscriber is installed before anything logs.

use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use oxigraph::model::NamedNode;
use quadpod::{
    account,
    auth::{AuthConfig, InMemoryJtiReplayStore, Jwks, StaticJwksResolver, StaticWebIdIssuers},
    http::{router, AccountState, AppState},
    space::StorageSpace,
    store::{OxigraphStore, SparqlStore},
};
use tower::ServiceExt;
use webauthn_authenticator_rs::prelude::{CreationChallengeResponse, Url};
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_authenticator_rs::WebauthnAuthenticator as _;

const BASE: &str = "https://pod.toph.so/";
const OWNER: &str = "https://alice.example/card#me";
const PASSWORD: &str = "correct horse battery staple";
const APP: &str = "https://app.example/id";

/// A `tracing` sink this test can read back.
#[derive(Clone, Default)]
struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for CapturedLogs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("nothing panics holding this lock")
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedLogs {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

impl CapturedLogs {
    /// The path and query of every setup URL logged so far, in order.
    fn setup_paths(&self) -> Vec<String> {
        let bytes = self
            .0
            .lock()
            .expect("nothing panics holding this lock")
            .clone();
        let log = String::from_utf8(bytes).expect("the formatter writes utf-8");
        let prefix = format!("{BASE}.account/setup?token=");
        log.match_indices(&prefix)
            .map(|(at, _)| {
                let rest = &log[at + BASE.len() - 1..];
                rest[..rest.find(char::is_whitespace).unwrap_or(rest.len())].to_owned()
            })
            .collect()
    }
}

/// The pod's app over the RocksDB store in `dir`, started at the current
/// time with the wiring `main` uses. Dropping the app and the returned
/// store releases the directory.
async fn start(dir: &std::path::Path) -> (axum::Router, Arc<dyn SparqlStore>) {
    let store: Arc<dyn SparqlStore> = Arc::new(OxigraphStore::open(dir).unwrap());
    let space = StorageSpace::new(BASE).unwrap();
    let owner = NamedNode::new(OWNER).unwrap();
    let setup = account::Setup::at_start(store.as_ref(), BASE, SystemTime::now())
        .await
        .unwrap();
    quadpod::container::provision_root(store.as_ref(), &space.root())
        .await
        .unwrap();
    quadpod::wac::provision::provision_root_acl(store.as_ref(), &space, &owner, false)
        .await
        .unwrap();
    let app = router(AppState {
        store: store.clone(),
        events: Arc::new(quadpod::notify::Bus::new()),
        blobs: Arc::new(quadpod::blob::ObjectStoreBlobs::in_memory()),
        space,
        resolver: Arc::new(StaticJwksResolver::new(
            "https://idp.example/",
            Jwks { keys: vec![] },
        )),
        webid_verifier: Arc::new(StaticWebIdIssuers::new()),
        auth_config: Arc::new(AuthConfig::default()),
        replay: Arc::new(InMemoryJtiReplayStore::new()),
        max_body_bytes: 64 * 1024 * 1024,
        op_keys: None,
        account: Arc::new(AccountState::new(owner, setup, BASE)),
    });
    (app, store)
}

/// One answer from the pod.
struct Page {
    status: StatusCode,
    location: Option<String>,
    body: String,
}

impl Page {
    /// The value of the form field `name` in the page's HTML.
    fn field(&self, name: &str) -> String {
        let marker = format!(r#"name="{name}" value=""#);
        let at = self
            .body
            .find(&marker)
            .unwrap_or_else(|| panic!("no field {name} in:\n{}", self.body));
        let rest = &self.body[at + marker.len()..];
        rest[..rest.find('"').unwrap()].to_owned()
    }
}

/// A browser on the pod's origin: it keeps the cookies the pod sets and
/// sends them back.
struct Browser {
    app: axum::Router,
    jar: Vec<(String, String)>,
}

impl Browser {
    fn cookie(&self, name: &str) -> Option<&str> {
        self.jar
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    async fn get(&mut self, uri: &str) -> Page {
        self.send("GET", uri, None).await
    }

    /// A form POST of `fields`, URL-encoded.
    async fn post(&mut self, uri: &str, fields: &[(&str, &str)]) -> Page {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        self.send("POST", uri, Some(body)).await
    }

    async fn send(&mut self, method: &str, uri: &str, form: Option<String>) -> Page {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::USER_AGENT, "TestBrowser/1");
        if !self.jar.is_empty() {
            let cookies: Vec<String> = self.jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
            req = req.header(header::COOKIE, cookies.join("; "));
        }
        if form.is_some() {
            req = req.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        }
        let res = self
            .app
            .clone()
            .oneshot(req.body(Body::from(form.unwrap_or_default())).unwrap())
            .await
            .unwrap();
        for c in res.headers().get_all(header::SET_COOKIE) {
            let c = c.to_str().unwrap();
            let (pair, attributes) = c.split_once(';').unwrap_or((c, ""));
            let (k, v) = pair.split_once('=').unwrap();
            self.jar.retain(|(name, _)| name != k);
            if !attributes.contains("Max-Age=0") {
                self.jar.push((k.to_owned(), v.to_owned()));
            }
        }
        let status = res.status();
        let location = res
            .headers()
            .get(header::LOCATION)
            .map(|v| v.to_str().unwrap().to_owned());
        let body = http_body_util::BodyExt::collect(res.into_body())
            .await
            .unwrap()
            .to_bytes();
        Page {
            status,
            location,
            body: String::from_utf8(body.to_vec()).unwrap(),
        }
    }
}

/// Assert that `page` sends the browser to the account page.
fn to_account_page(page: &Page) {
    assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
    assert_eq!(
        page.location.as_deref(),
        Some("https://pod.toph.so/.account/")
    );
}

#[tokio::test]
async fn the_account_lives_from_setup_through_reset_to_the_next_setup() {
    let logs = CapturedLogs::default();
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .finish(),
    )
    .unwrap();
    let dir = std::env::temp_dir().join(format!("quadpod-local-login-{}", uuid::Uuid::new_v4()));
    let owner = NamedNode::new(OWNER).unwrap();

    // The first start finds no account and logs one setup URL.
    let (app, store) = start(&dir).await;
    let setup = logs.setup_paths();
    assert_eq!(setup.len(), 1, "{setup:?}");
    let mut b = Browser {
        app,
        jar: Vec::new(),
    };

    // Setup with a password creates the account and signs in.
    let page = b.get(&setup[0]).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let (token, csrf) = (page.field("token"), page.field("csrf"));
    to_account_page(
        &b.post(
            "/.account/setup",
            &[("token", &token), ("password", PASSWORD), ("csrf", &csrf)],
        )
        .await,
    );
    assert_eq!(b.get("/.account/").await.status, StatusCode::OK);

    // Signing out ends the session.
    let csrf = b.get("/.account/").await.field("csrf");
    assert_eq!(
        b.post("/.account/logout", &[("csrf", &csrf)]).await.status,
        StatusCode::SEE_OTHER
    );
    assert!(b.cookie("qp_session").is_none());
    assert_eq!(
        b.get("/.account/").await.status,
        StatusCode::SEE_OTHER,
        "still signed in"
    );

    // The password signs in again.
    let csrf = b.get("/.account/login").await.field("csrf");
    to_account_page(
        &b.post(
            "/.account/login",
            &[("password", PASSWORD), ("csrf", &csrf)],
        )
        .await,
    );
    let session = b.cookie("qp_session").expect("a session cookie").to_owned();

    // The fresh session adds a passkey.
    let csrf = b.get("/.account/").await.field("csrf");
    let options = b
        .post(
            "/.account/passkey/options",
            &[("csrf", &csrf), ("label", "phone")],
        )
        .await;
    assert_eq!(options.status, StatusCode::OK, "{}", options.body);
    let options: CreationChallengeResponse = serde_json::from_str(&options.body).unwrap();
    let credential = SoftPasskey::new(true)
        .do_registration(Url::parse(BASE).unwrap(), options)
        .unwrap();
    let credential = serde_json::to_string(&credential).unwrap();
    to_account_page(
        &b.post(
            "/.account/passkey",
            &[
                ("csrf", &csrf),
                ("label", "phone"),
                ("credential", &credential),
            ],
        )
        .await,
    );
    let labels: Vec<String> = account::passkeys(store.as_ref())
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.label)
        .collect();
    assert_eq!(labels, ["phone"]);

    // An approved app shows on the account page, and the page revokes it.
    account::approve(store.as_ref(), APP, SystemTime::now())
        .await
        .unwrap();
    let page = b.get("/.account/").await;
    assert!(page.body.contains(APP), "{}", page.body);
    to_account_page(
        &b.post(
            "/.account/apps/revoke",
            &[("csrf", &page.field("csrf")), ("client_id", APP)],
        )
        .await,
    );
    assert!(!account::is_approved(store.as_ref(), APP).await.unwrap());

    // With the pod stopped, the reset deletes both credentials and the
    // session.
    drop((b, store));
    let report = account::reset_store(&format!("rocksdb:{}", dir.display()))
        .await
        .unwrap();
    assert_eq!(
        report,
        account::ResetReport {
            passwords: 1,
            passkeys: 1,
            sessions: 1
        }
    );

    // The next start logs a new setup URL, and the old cookie names no
    // session.
    let (app, store) = start(&dir).await;
    let setup = logs.setup_paths();
    assert_eq!(setup.len(), 2, "{setup:?}");
    assert_ne!(setup[0], setup[1], "the restart reuses the token");
    assert!(
        account::session(store.as_ref(), &session, &owner, SystemTime::now())
            .await
            .unwrap()
            .is_none()
    );
    let mut old = Browser {
        app,
        jar: vec![("qp_session".to_owned(), session)],
    };
    let page = old.get("/.account/").await;
    assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
    assert!(page
        .location
        .unwrap()
        .starts_with("https://pod.toph.so/.account/login"));
    assert_eq!(old.get(&setup[1]).await.status, StatusCode::OK);

    drop((old, store));
    std::fs::remove_dir_all(&dir).ok();
}
