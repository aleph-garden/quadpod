//! A Solid app logs the owner in through the pod's own identity provider,
//! on the in-memory and on a RocksDB store: it registers, sends the owner
//! through sign-in and consent, exchanges the code with a DPoP proof, reads
//! the pod with the access token, refreshes, and logs out.

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use oxigraph::model::NamedNode;
use quadpod::{
    account,
    auth::{AuthConfig, InMemoryJtiReplayStore, Jwks, StaticJwksResolver, StaticWebIdIssuers},
    http::{router, AccountState, AppState},
    op::{client::DocumentFetcher, KeySet},
    space::StorageSpace,
    store::{OxigraphStore, SparqlStore},
};
use tower::ServiceExt;

const BASE: &str = "https://pod.toph.so/";
const OWNER: &str = "https://pod.toph.so/profile/card#me";
const PASSWORD: &str = "correct horse battery staple";
const CALLBACK: &str = "https://app.example/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mJ0kz2Ytiz4ZY8iQpfR0bsGBdYB8ZU";
/// The base64url SHA-256 of [`VERIFIER`], computed with `sha256sum`.
const CHALLENGE: &str = "Twec__hYJqfrkgZHXsUc1skVWOYq36nfLSjcD7viUD0";

/// The app's DPoP key, an EC P-256 key signing ES256.
struct DpopKey {
    private: josekit::jwk::Jwk,
    public: josekit::jwk::Jwk,
}

impl DpopKey {
    fn new() -> Self {
        let private =
            josekit::jwk::Jwk::generate_ec_key(josekit::jwk::alg::ec::EcCurve::P256).unwrap();
        let public = private.to_public_key().unwrap();
        Self { private, public }
    }

    /// A DPoP proof for `htm` on `htu`, issued at `iat` with a fresh `jti`.
    fn mint_dpop(&self, htu: &str, htm: &str, iat: i64, jti: &str) -> String {
        let mut header = josekit::jws::JwsHeader::new();
        header.set_token_type("dpop+jwt");
        header.set_jwk(self.public.clone());
        let mut payload = josekit::jwt::JwtPayload::new();
        for (k, v) in [
            ("htu", serde_json::json!(htu)),
            ("htm", serde_json::json!(htm)),
            ("iat", serde_json::json!(iat)),
            ("jti", serde_json::json!(jti)),
        ] {
            payload.set_claim(k, Some(v)).unwrap();
        }
        let signer = josekit::jws::ES256.signer_from_jwk(&self.private).unwrap();
        josekit::jwt::encode_with_signer(&payload, &header, &signer).unwrap()
    }
}

/// A fetcher that knows no Client ID Document: this test's app registers.
struct NoDocuments;

#[async_trait::async_trait]
impl DocumentFetcher for NoDocuments {
    async fn fetch(&self, _: &str) -> Result<String, String> {
        Err("no documents in this test".into())
    }
}

/// The pod over `store`, as its own OP with the key file at `key_path`, the
/// owner's WebID naming the pod as issuer, and an account holding
/// [`PASSWORD`].
async fn start(store: Arc<dyn SparqlStore>, key_path: &std::path::Path) -> axum::Router {
    let space = StorageSpace::new(BASE).unwrap();
    let owner = NamedNode::new(OWNER).unwrap();
    quadpod::container::provision_root(store.as_ref(), &space.root())
        .await
        .unwrap();
    quadpod::wac::provision::provision_root_acl(store.as_ref(), &space, &owner, false)
        .await
        .unwrap();
    account::set_password(store.as_ref(), PASSWORD)
        .await
        .unwrap();
    let keys = Arc::new(KeySet::load_or_generate(key_path).unwrap());
    let published: Vec<josekit::jwk::Jwk> = keys.public_jwks()["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| josekit::jwk::Jwk::from_map(k.as_object().unwrap().clone()).unwrap())
        .collect();
    let mut issuers = StaticWebIdIssuers::new();
    issuers.allow(OWNER, BASE);
    router(AppState {
        store,
        events: Arc::new(quadpod::notify::Bus::new()),
        blobs: Arc::new(quadpod::blob::ObjectStoreBlobs::in_memory()),
        space,
        resolver: Arc::new(StaticJwksResolver::new(BASE, Jwks { keys: published })),
        webid_verifier: Arc::new(issuers),
        auth_config: Arc::new(AuthConfig::default()),
        replay: Arc::new(InMemoryJtiReplayStore::new()),
        max_body_bytes: 64 * 1024 * 1024,
        op_keys: Some(keys),
        account: Arc::new(
            AccountState::new(owner, account::Setup::closed(), BASE)
                .with_fetcher(Arc::new(NoDocuments)),
        ),
    })
}

struct Answer {
    status: StatusCode,
    location: String,
    body: String,
}

impl Answer {
    /// The value of the form field `name`, with `&amp;` decoded.
    fn field(&self, name: &str) -> String {
        let marker = format!(r#"name="{name}" value=""#);
        let at = self
            .body
            .find(&marker)
            .unwrap_or_else(|| panic!("no field {name} in:\n{}", self.body));
        let rest = &self.body[at + marker.len()..];
        rest[..rest.find('"').unwrap()].replace("&amp;", "&")
    }

    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or_else(|_| panic!("no JSON: {}", self.body))
    }
}

/// A browser that keeps the pod's cookies, and the app's DPoP key.
struct Agent {
    app: axum::Router,
    jar: Vec<(String, String)>,
    key: DpopKey,
}

impl Agent {
    async fn send(&mut self, req: axum::http::request::Builder, body: String) -> Answer {
        let mut req = req;
        if !self.jar.is_empty() {
            let cookies: Vec<String> = self.jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
            req = req.header(header::COOKIE, cookies.join("; "));
        }
        let res = self
            .app
            .clone()
            .oneshot(req.body(Body::from(body)).unwrap())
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
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        let body = http_body_util::BodyExt::collect(res.into_body())
            .await
            .unwrap()
            .to_bytes();
        Answer {
            status,
            location,
            body: String::from_utf8(body.to_vec()).unwrap(),
        }
    }

    async fn get(&mut self, uri: &str) -> Answer {
        let uri = uri
            .strip_prefix("https://pod.toph.so")
            .unwrap_or(uri)
            .to_owned();
        self.send(Request::builder().uri(uri), String::new()).await
    }

    async fn form(&mut self, uri: &str, fields: &[(&str, &str)], dpop: bool) -> Answer {
        let mut req = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if dpop {
            let proof = self.key.mint_dpop(
                &format!("https://pod.toph.so{uri}"),
                "POST",
                now(),
                &uuid::Uuid::new_v4().to_string(),
            );
            req = req.header("dpop", proof);
        }
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        self.send(req, body).await
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn query_of(url: &str) -> HashMap<String, String> {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

async fn the_app_logs_the_owner_in_and_out(store: Arc<dyn SparqlStore>) {
    let key_path = std::env::temp_dir().join(format!("oidc-login-{}.json", uuid::Uuid::new_v4()));
    let mut a = Agent {
        app: start(store, &key_path).await,
        jar: Vec::new(),
        key: DpopKey::new(),
    };

    // The app registers.
    let registration = serde_json::json!({
        "redirect_uris": [CALLBACK],
        "post_logout_redirect_uris": ["https://app.example/bye"],
        "client_name": "Test App",
    });
    let reg = a
        .send(
            Request::builder()
                .method("POST")
                .uri("/.account/register")
                .header(header::CONTENT_TYPE, "application/json"),
            registration.to_string(),
        )
        .await;
    assert_eq!(reg.status, StatusCode::CREATED, "{}", reg.body);
    let client_id = reg.json()["client_id"].as_str().unwrap().to_owned();

    // It sends the owner to the authorization endpoint; the owner signs in
    // and approves.
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("client_id", client_id.as_str()),
            ("redirect_uri", CALLBACK),
            ("response_type", "code"),
            ("scope", "openid webid offline_access"),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"),
            ("state", "s-1"),
            ("nonce", "n-1"),
        ])
        .finish();
    let to_login = a.get(&format!("/.account/authorize?{query}")).await;
    assert_eq!(to_login.status, StatusCode::SEE_OTHER, "{}", to_login.body);
    let login = a.get(&to_login.location).await;
    let signed_in = a
        .form(
            "/.account/login",
            &[
                ("password", PASSWORD),
                ("csrf", &login.field("csrf")),
                ("return", &login.field("return")),
            ],
            false,
        )
        .await;
    let consent = a.get(&signed_in.location).await;
    assert_eq!(consent.status, StatusCode::OK, "{}", consent.body);
    let approved = a
        .form(
            "/.account/authorize",
            &[
                ("csrf", &consent.field("csrf")),
                ("query", &consent.field("query")),
                ("decision", "approve"),
            ],
            false,
        )
        .await;
    assert!(
        approved.location.starts_with(CALLBACK),
        "{}",
        approved.location
    );
    let back = query_of(&approved.location);
    assert_eq!(back["state"], "s-1");

    // The app exchanges the code with a DPoP proof.
    let tokens = a
        .form(
            "/.account/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &back["code"]),
                ("client_id", &client_id),
                ("redirect_uri", CALLBACK),
                ("code_verifier", VERIFIER),
            ],
            true,
        )
        .await;
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.body);
    let tokens = tokens.json();

    // The access token reads the pod as the owner.
    let at = tokens["access_token"].as_str().unwrap();
    let proof = a
        .key
        .mint_dpop(BASE, "GET", now(), &uuid::Uuid::new_v4().to_string());
    let read = a
        .send(
            Request::builder()
                .uri("/")
                .header(header::AUTHORIZATION, format!("DPoP {at}"))
                .header("dpop", proof),
            String::new(),
        )
        .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);

    // A refresh rotates the refresh token.
    let refresh = tokens["refresh_token"].as_str().unwrap();
    let refreshed = a
        .form(
            "/.account/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh),
                ("client_id", &client_id),
            ],
            true,
        )
        .await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.body);
    let refreshed = refreshed.json();
    let rotated = refreshed["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(rotated, refresh);

    // The app logs the owner out with its ID Token as the hint.
    let logout = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("id_token_hint", refreshed["id_token"].as_str().unwrap()),
            ("post_logout_redirect_uri", "https://app.example/bye"),
            ("state", "s-2"),
        ])
        .finish();
    let out = a.get(&format!("/.account/end-session?{logout}")).await;
    assert_eq!(out.location, "https://app.example/bye?state=s-2");
    assert!(
        a.jar.iter().all(|(k, _)| k != "qp_session"),
        "the session cookie is cleared"
    );
    let after = a
        .form(
            "/.account/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &rotated),
                ("client_id", &client_id),
            ],
            true,
        )
        .await;
    assert_eq!(
        after.status,
        StatusCode::BAD_REQUEST,
        "the app's refresh token ended with the logout"
    );

    std::fs::remove_file(&key_path).ok();
}

#[tokio::test]
async fn an_app_logs_the_owner_in_and_out_on_the_memory_store() {
    the_app_logs_the_owner_in_and_out(Arc::new(OxigraphStore::in_memory().unwrap())).await;
}

#[tokio::test]
async fn an_app_logs_the_owner_in_and_out_on_rocksdb() {
    let dir = std::env::temp_dir().join(format!("quadpod-oidc-login-{}", uuid::Uuid::new_v4()));
    the_app_logs_the_owner_in_and_out(Arc::new(OxigraphStore::open(&dir).unwrap())).await;
    std::fs::remove_dir_all(&dir).ok();
}
