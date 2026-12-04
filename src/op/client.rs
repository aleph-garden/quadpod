//! Which app is asking: a client ID resolved into what the app declared about
//! itself.
//!
//! A client ID that is an `https` URL names a Client ID Document (Solid-OIDC
//! §5.1), which the pod fetches through the SSRF guard and checks before
//! trusting a field of it. Every other client ID must be one the pod issued at
//! registration (`crate::account::register`). Every endpoint that needs the
//! client, authorization, token and end-session alike, resolves it here.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;

use crate::auth::safe_fetch::{guarded_get, FetchPolicy, GuardedClient};
use crate::store::SparqlStore;

/// The JSON-LD context every Client ID Document must name.
pub const OIDC_CONTEXT: &str = "https://www.w3.org/ns/solid/oidc-context.jsonld";

/// How long the pod trusts a fetched Client ID Document before fetching it
/// again.
pub const DOCUMENT_TTL: Duration = Duration::from_secs(10 * 60);

/// The most Client ID Documents the cache holds. Keyed by a URL any caller
/// chooses, so the bound is what keeps an anonymous caller from growing it.
pub const MAX_CACHED_DOCUMENTS: usize = crate::auth::cache::MAX_CACHE_ENTRIES;

/// Where a client ID comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientKind {
    /// A Client ID Document the app publishes at its client ID.
    Document,
    /// A client ID the pod issued at registration.
    Registered,
}

/// An app, as its Client ID Document or its registration declares it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    pub id: String,
    pub kind: ClientKind,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    /// The name the app gives itself. The pod verified nothing about it.
    pub name: Option<String>,
    /// The logo the app names for itself. The pod verified nothing about it.
    pub logo: Option<String>,
    /// The scopes the app declared, when it declared any.
    pub scopes: Option<Vec<String>>,
    /// The response types the app declared, when it declared any.
    pub response_types: Option<Vec<String>>,
    /// The grant types the app declared, when it declared any.
    pub grant_types: Option<Vec<String>>,
}

impl Client {
    /// Whether `redirect_uri` matches one of the declared redirect URIs,
    /// character for character.
    pub fn allows_redirect(&self, redirect_uri: &str) -> bool {
        self.redirect_uris.iter().any(|r| r == redirect_uri)
    }

    /// Whether `uri` matches one of the declared post-logout redirect URIs,
    /// character for character.
    pub fn allows_post_logout_redirect(&self, uri: &str) -> bool {
        self.post_logout_redirect_uris.iter().any(|r| r == uri)
    }

    /// The client described by the registration metadata `m` or the Client
    /// ID Document `m`, under `id`.
    fn from_metadata(id: &str, kind: ClientKind, m: &serde_json::Value) -> Self {
        let text = |k: &str| m.get(k).and_then(|v| v.as_str()).map(str::to_owned);
        let list = |k: &str| {
            m.get(k).and_then(|v| v.as_array()).map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
        };
        Self {
            id: id.to_owned(),
            kind,
            redirect_uris: list("redirect_uris").unwrap_or_default(),
            post_logout_redirect_uris: list("post_logout_redirect_uris").unwrap_or_default(),
            name: text("client_name"),
            logo: text("logo_uri"),
            scopes: text("scope").map(|s| s.split_ascii_whitespace().map(str::to_owned).collect()),
            response_types: list("response_types"),
            grant_types: list("grant_types"),
        }
    }
}

/// Why a client ID resolves to no client. Every variant is answered on the
/// pod's own error page, since no redirect URI can be trusted yet.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("the client ID is neither an https URL nor one this pod issued")]
    Unknown,
    #[error("the Client ID Document could not be fetched: {0}")]
    Fetch(String),
    #[error("the Client ID Document is invalid: {0}")]
    Invalid(String),
    #[error(transparent)]
    Account(#[from] crate::account::AccountError),
}

/// Fetches a Client ID Document's body.
#[async_trait]
pub trait DocumentFetcher: Send + Sync {
    async fn fetch(&self, url: &str) -> Result<String, String>;
}

/// The production fetcher: [`guarded_get`] under the pod's fetch policy, so
/// a client ID that resolves to a private, loopback or link-local address
/// gets no request, and a body above 1 MiB is refused.
pub struct GuardedFetcher {
    client: GuardedClient,
    policy: FetchPolicy,
}

impl GuardedFetcher {
    pub fn new(client: GuardedClient, policy: FetchPolicy) -> Self {
        Self { client, policy }
    }
}

#[async_trait]
impl DocumentFetcher for GuardedFetcher {
    async fn fetch(&self, url: &str) -> Result<String, String> {
        guarded_get(&self.client, url, "application/ld+json", &self.policy)
            .await
            .map(|(body, _)| body)
            .map_err(|e| e.to_string())
    }
}

/// Resolves client IDs, with a bounded cache of fetched documents.
pub struct Clients {
    fetcher: Arc<dyn DocumentFetcher>,
    ttl: Duration,
    cache: Mutex<HashMap<String, (Instant, Client)>>,
}

impl Clients {
    pub fn new(fetcher: Arc<dyn DocumentFetcher>) -> Self {
        Self::with_ttl(fetcher, DOCUMENT_TTL)
    }

    /// Like [`Clients::new`], with the cache holding a document for `ttl`.
    pub(crate) fn with_ttl(fetcher: Arc<dyn DocumentFetcher>, ttl: Duration) -> Self {
        Self {
            fetcher,
            ttl,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// The client `client_id` names at `now`.
    pub async fn resolve(
        &self,
        store: &dyn SparqlStore,
        client_id: &str,
        now: SystemTime,
    ) -> Result<Client, ClientError> {
        if client_id.starts_with("https://") {
            return self.document(client_id).await;
        }
        match crate::account::registration(store, client_id, now).await? {
            Some(m) => Ok(Client::from_metadata(client_id, ClientKind::Registered, &m)),
            None => Err(ClientError::Unknown),
        }
    }

    async fn document(&self, url: &str) -> Result<Client, ClientError> {
        if url::Url::parse(url).is_err() {
            return Err(ClientError::Unknown);
        }
        if let Some((at, client)) = self.cache.lock().expect("cache lock").get(url) {
            if at.elapsed() < self.ttl {
                return Ok(client.clone());
            }
        }
        let body = self.fetcher.fetch(url).await.map_err(ClientError::Fetch)?;
        let client = parse_document(url, &body)?;
        let mut cache = self.cache.lock().expect("cache lock");
        crate::auth::cache::insert_bounded(
            &mut cache,
            url.to_owned(),
            (Instant::now(), client.clone()),
            self.ttl,
            |(at, _)| *at,
        );
        Ok(client)
    }

    #[cfg(test)]
    fn cached(&self) -> usize {
        self.cache.lock().unwrap().len()
    }
}

/// The client a Client ID Document fetched from `url` declares, when its
/// `@context` names [`OIDC_CONTEXT`], its `client_id` equals `url`, and it
/// lists at least one redirect URI. The keys are read as plain JSON: the
/// Solid-OIDC context maps each one to itself, so expansion would yield the
/// same values and would cost a fetch of a remote context.
fn parse_document(url: &str, body: &str) -> Result<Client, ClientError> {
    let doc: serde_json::Value =
        serde_json::from_str(body).map_err(|e| ClientError::Invalid(format!("not JSON: {e}")))?;
    let names_context = match doc.get("@context") {
        Some(serde_json::Value::String(c)) => c == OIDC_CONTEXT,
        Some(serde_json::Value::Array(cs)) => cs.iter().any(|c| c.as_str() == Some(OIDC_CONTEXT)),
        _ => false,
    };
    if !names_context {
        return Err(ClientError::Invalid(format!(
            "its @context does not include {OIDC_CONTEXT}"
        )));
    }
    if doc.get("client_id").and_then(|v| v.as_str()) != Some(url) {
        return Err(ClientError::Invalid(
            "its client_id is not the URL it was fetched from".into(),
        ));
    }
    let client = Client::from_metadata(url, ClientKind::Document, &doc);
    if client.redirect_uris.is_empty() {
        return Err(ClientError::Invalid("it lists no redirect_uris".into()));
    }
    Ok(client)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::store::OxigraphStore;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Serves Client ID Documents from a map and counts fetches. A URL
    /// outside the map fails the way a non-200 answer does.
    #[derive(Default)]
    pub(crate) struct StaticFetcher {
        pub(crate) documents: Mutex<HashMap<String, String>>,
        pub(crate) fetches: AtomicUsize,
    }

    impl StaticFetcher {
        pub(crate) fn serving(url: &str, body: serde_json::Value) -> Arc<Self> {
            let f = Arc::new(Self::default());
            f.put(url, body);
            f
        }

        pub(crate) fn put(&self, url: &str, body: serde_json::Value) {
            self.documents
                .lock()
                .unwrap()
                .insert(url.to_owned(), body.to_string());
        }
    }

    #[async_trait]
    impl DocumentFetcher for StaticFetcher {
        async fn fetch(&self, url: &str) -> Result<String, String> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            self.documents
                .lock()
                .unwrap()
                .get(url)
                .cloned()
                .ok_or_else(|| "non-success status: 404 Not Found".into())
        }
    }

    pub(crate) const APP: &str = "https://app.example/id";

    pub(crate) fn document(id: &str) -> serde_json::Value {
        serde_json::json!({
            "@context": [OIDC_CONTEXT],
            "client_id": id,
            "client_name": "App",
            "redirect_uris": ["https://app.example/callback"],
            "post_logout_redirect_uris": ["https://app.example/bye"],
            "scope": "openid webid offline_access",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
        })
    }

    /// The client [`document`] declares for [`APP`].
    pub(crate) fn document_client() -> Client {
        parse_document(APP, &document(APP).to_string()).unwrap()
    }

    fn now() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    #[tokio::test]
    async fn a_valid_document_resolves_with_what_it_declares() {
        let store = OxigraphStore::in_memory().unwrap();
        let clients = Clients::new(StaticFetcher::serving(APP, document(APP)));
        let c = clients.resolve(&store, APP, now()).await.unwrap();
        assert_eq!(c.kind, ClientKind::Document);
        assert!(c.allows_redirect("https://app.example/callback"));
        assert!(
            !c.allows_redirect("https://app.example/callback/"),
            "a trailing slash is another URI"
        );
        assert!(c.allows_post_logout_redirect("https://app.example/bye"));
        assert_eq!(c.name.as_deref(), Some("App"));
    }

    #[tokio::test]
    async fn a_document_naming_another_client_id_is_refused() {
        let store = OxigraphStore::in_memory().unwrap();
        let clients = Clients::new(StaticFetcher::serving(
            APP,
            document("https://other.example/id"),
        ));
        assert!(matches!(
            clients.resolve(&store, APP, now()).await,
            Err(ClientError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn a_document_without_the_solid_oidc_context_is_refused() {
        let store = OxigraphStore::in_memory().unwrap();
        let mut doc = document(APP);
        doc.as_object_mut().unwrap().remove("@context");
        let clients = Clients::new(StaticFetcher::serving(APP, doc));
        assert!(matches!(
            clients.resolve(&store, APP, now()).await,
            Err(ClientError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn a_document_without_redirect_uris_is_refused() {
        let store = OxigraphStore::in_memory().unwrap();
        let mut doc = document(APP);
        doc.as_object_mut().unwrap().remove("redirect_uris");
        let clients = Clients::new(StaticFetcher::serving(APP, doc));
        assert!(matches!(
            clients.resolve(&store, APP, now()).await,
            Err(ClientError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn an_unreachable_document_is_refused() {
        let store = OxigraphStore::in_memory().unwrap();
        let clients = Clients::new(Arc::new(StaticFetcher::default()));
        assert!(matches!(
            clients.resolve(&store, APP, now()).await,
            Err(ClientError::Fetch(_))
        ));
    }

    /// The production fetcher refuses the address before any connection:
    /// the guard rejects a private IP literal without resolving or dialling.
    #[tokio::test]
    async fn a_client_id_in_the_private_network_gets_no_request() {
        let store = OxigraphStore::in_memory().unwrap();
        let policy = FetchPolicy::default();
        let clients = Clients::new(Arc::new(GuardedFetcher::new(
            GuardedClient::new(&policy),
            policy,
        )));
        let err = clients
            .resolve(&store, "https://10.0.0.5/id", now())
            .await
            .unwrap_err();
        assert!(matches!(err, ClientError::Fetch(_)), "{err}");
    }

    #[tokio::test]
    async fn an_unknown_client_id_is_refused() {
        let store = OxigraphStore::in_memory().unwrap();
        let clients = Clients::new(Arc::new(StaticFetcher::default()));
        for id in [
            "my-app",
            "http://app.example/id",
            &format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        ] {
            assert!(
                matches!(
                    clients.resolve(&store, id, now()).await,
                    Err(ClientError::Unknown)
                ),
                "{id}"
            );
        }
    }

    #[tokio::test]
    async fn a_registered_client_resolves_from_its_registration() {
        let store = OxigraphStore::in_memory().unwrap();
        let metadata = serde_json::json!({ "redirect_uris": ["http://127.0.0.1:8123/cb"], "client_name": "Native" });
        let id = crate::account::register(&store, &metadata, now())
            .await
            .unwrap();
        let clients = Clients::new(Arc::new(StaticFetcher::default()));
        let c = clients.resolve(&store, &id, now()).await.unwrap();
        assert_eq!(c.kind, ClientKind::Registered);
        assert!(c.allows_redirect("http://127.0.0.1:8123/cb"));
    }

    #[tokio::test]
    async fn a_cached_document_is_fetched_again_once_its_ttl_passed() {
        let store = OxigraphStore::in_memory().unwrap();
        let fetcher = StaticFetcher::serving(APP, document(APP));
        let fresh = Clients::new(fetcher.clone());
        fresh.resolve(&store, APP, now()).await.unwrap();
        fresh.resolve(&store, APP, now()).await.unwrap();
        assert_eq!(
            fetcher.fetches.load(Ordering::SeqCst),
            1,
            "a fresh entry is served from the cache"
        );

        let stale = Clients::with_ttl(fetcher.clone(), Duration::ZERO);
        stale.resolve(&store, APP, now()).await.unwrap();
        let mut changed = document(APP);
        changed["redirect_uris"] = serde_json::json!(["https://app.example/new"]);
        fetcher.put(APP, changed);
        let c = stale.resolve(&store, APP, now()).await.unwrap();
        assert!(
            c.allows_redirect("https://app.example/new"),
            "an expired entry is fetched again"
        );
    }

    #[tokio::test]
    async fn five_thousand_client_ids_leave_at_most_1024_documents() {
        let store = OxigraphStore::in_memory().unwrap();
        let fetcher = Arc::new(StaticFetcher::default());
        for i in 0..5000 {
            let id = format!("https://app{i}.example/id");
            fetcher.put(&id, document(&id));
        }
        let clients = Clients::new(fetcher);
        for i in 0..5000 {
            clients
                .resolve(&store, &format!("https://app{i}.example/id"), now())
                .await
                .unwrap();
        }
        assert!(
            clients.cached() <= MAX_CACHED_DOCUMENTS,
            "{}",
            clients.cached()
        );
    }
}
