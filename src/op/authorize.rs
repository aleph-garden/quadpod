//! The authorization request: what the authorization endpoint checks before
//! it shows the owner anything, and the redirects that carry its answer back
//! to the app.
//!
//! The client and its redirect URI are checked first. Until both hold, no
//! redirect URI can be trusted, so every refusal is answered on the pod's own
//! error page. Past that point, a refusal goes back to the app as an `error`
//! on its redirect URI, with `state` and `iss` (RFC 9207).

use std::collections::HashMap;
use std::time::SystemTime;

use crate::store::SparqlStore;

use super::client::{Client, Clients};

/// The scopes the pod knows, in the order a granted scope lists them. Every
/// other requested scope is ignored.
pub const KNOWN_SCOPES: [&str; 3] = ["openid", "webid", "offline_access"];

/// A checked authorization request.
#[derive(Debug, Clone)]
pub struct AuthRequest {
    pub client: Client,
    pub redirect_uri: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    /// The granted scopes, space-separated, in [`KNOWN_SCOPES`] order.
    pub scope: String,
    /// The PKCE `code_challenge`, for `S256`.
    pub challenge: String,
    /// `prompt=none`: the pod may show no page.
    pub prompt_none: bool,
}

/// Why the pod refuses an authorization request, and where it says so.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// On the pod's own error page, with this message. Nothing redirects.
    Page(String),
    /// To the app, at this URL.
    Redirect(String),
}

/// Check the authorization request `params` at `now`. `issuer` is the pod's
/// issuer, for the `iss` of an error redirect.
pub async fn check(
    clients: &Clients,
    store: &dyn SparqlStore,
    issuer: &str,
    params: &HashMap<String, String>,
    now: SystemTime,
) -> Result<AuthRequest, Refusal> {
    let param = |k: &str| params.get(k).map(String::as_str).filter(|v| !v.is_empty());
    let client_id = param("client_id")
        .ok_or_else(|| Refusal::Page("The request names no client_id.".into()))?;
    let client = clients
        .resolve(store, client_id, now)
        .await
        .map_err(|e| Refusal::Page(format!("The app could not be identified: {e}.")))?;
    let redirect_uri = param("redirect_uri")
        .ok_or_else(|| Refusal::Page("The request names no redirect_uri.".into()))?;
    if !client.allows_redirect(redirect_uri) {
        return Err(Refusal::Page(
            "The redirect_uri is not one the app declared.".into(),
        ));
    }
    let state = param("state").map(str::to_owned);
    let refuse = |error: &str| {
        Refusal::Redirect(error_redirect(
            redirect_uri,
            error,
            state.as_deref(),
            issuer,
        ))
    };

    if param("response_type") != Some("code") {
        return Err(refuse("unsupported_response_type"));
    }
    if client
        .response_types
        .as_ref()
        .is_some_and(|t| !t.iter().any(|t| t == "code"))
    {
        return Err(refuse("unauthorized_client"));
    }
    let requested: Vec<&str> = param("scope")
        .unwrap_or_default()
        .split_ascii_whitespace()
        .collect();
    if !requested.contains(&"openid") || !requested.contains(&"webid") {
        return Err(refuse("invalid_scope"));
    }
    let granted: Vec<&str> = KNOWN_SCOPES
        .into_iter()
        .filter(|s| requested.contains(s))
        .collect();
    if let Some(declared) = &client.scopes {
        if !granted.iter().all(|s| declared.iter().any(|d| d == s)) {
            return Err(refuse("invalid_scope"));
        }
    }
    let challenge = param("code_challenge").ok_or_else(|| refuse("invalid_request"))?;
    if param("code_challenge_method") != Some("S256") || !is_s256_challenge(challenge) {
        return Err(refuse("invalid_request"));
    }

    Ok(AuthRequest {
        redirect_uri: redirect_uri.to_owned(),
        state: state.clone(),
        nonce: param("nonce").map(str::to_owned),
        scope: granted.join(" "),
        challenge: challenge.to_owned(),
        prompt_none: param("prompt") == Some("none"),
        client,
    })
}

/// Whether `c` has the shape of an `S256` challenge: the unpadded base64url
/// encoding of a SHA-256 hash, 43 characters.
fn is_s256_challenge(c: &str) -> bool {
    c.len() == 43
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The redirect that hands `code` to the app of `req`.
pub fn code_redirect(req: &AuthRequest, code: &str, issuer: &str) -> String {
    let mut params = vec![("code", code)];
    if let Some(state) = &req.state {
        params.push(("state", state));
    }
    params.push(("iss", issuer));
    with_query(&req.redirect_uri, &params)
}

/// The redirect that reports `error` to the app at `redirect_uri`.
pub fn error_redirect(
    redirect_uri: &str,
    error: &str,
    state: Option<&str>,
    issuer: &str,
) -> String {
    let mut params = vec![("error", error)];
    if let Some(state) = state {
        params.push(("state", state));
    }
    params.push(("iss", issuer));
    with_query(redirect_uri, &params)
}

/// `uri` with `params` appended to its query, form-encoded.
pub fn with_query(uri: &str, params: &[(&str, &str)]) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params)
        .finish();
    let separator = if uri.contains('?') { '&' } else { '?' };
    format!("{uri}{separator}{query}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::op::client::tests::{document, StaticFetcher, APP};
    use crate::store::OxigraphStore;

    const ISSUER: &str = "https://pod.toph.so/";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    fn params(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        let mut p: HashMap<String, String> = [
            ("client_id", APP),
            ("redirect_uri", "https://app.example/callback"),
            ("response_type", "code"),
            ("scope", "openid webid"),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"),
            ("state", "xyz"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        for (k, v) in pairs {
            if v.is_empty() {
                p.remove(*k);
            } else {
                p.insert((*k).to_owned(), (*v).to_owned());
            }
        }
        p
    }

    async fn run(pairs: &[(&str, &str)]) -> Result<AuthRequest, Refusal> {
        let store = OxigraphStore::in_memory().unwrap();
        let clients = Clients::new(StaticFetcher::serving(APP, document(APP)));
        check(&clients, &store, ISSUER, &params(pairs), SystemTime::now()).await
    }

    fn error_of(r: Result<AuthRequest, Refusal>) -> String {
        match r {
            Err(Refusal::Redirect(to)) => {
                let url = url::Url::parse(&to).unwrap();
                let q: HashMap<_, _> = url.query_pairs().into_owned().collect();
                assert_eq!(q.get("state").map(String::as_str), Some("xyz"), "{to}");
                assert_eq!(q.get("iss").map(String::as_str), Some(ISSUER), "{to}");
                assert!(to.starts_with("https://app.example/callback?"), "{to}");
                q["error"].clone()
            }
            other => panic!("expected an error redirect, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_valid_request_passes_with_the_known_scopes_granted() {
        let req = run(&[
            ("scope", "profile webid openid offline_access"),
            ("nonce", "n-0S6"),
        ])
        .await
        .unwrap();
        assert_eq!(req.scope, "openid webid offline_access");
        assert_eq!(req.nonce.as_deref(), Some("n-0S6"));
        assert!(!req.prompt_none);
    }

    #[tokio::test]
    async fn an_unlisted_redirect_uri_is_refused_on_the_pods_page_before_anything_else() {
        let r = run(&[
            ("redirect_uri", "https://app.example/callback/"),
            ("scope", ""),
        ])
        .await;
        assert!(matches!(r, Err(Refusal::Page(_))), "{r:?}");
    }

    #[tokio::test]
    async fn an_unknown_client_is_refused_on_the_pods_page() {
        assert!(matches!(
            run(&[("client_id", "my-app")]).await,
            Err(Refusal::Page(_))
        ));
        assert!(matches!(
            run(&[("client_id", "")]).await,
            Err(Refusal::Page(_))
        ));
    }

    #[tokio::test]
    async fn the_implicit_flow_is_refused() {
        assert_eq!(
            error_of(run(&[("response_type", "id_token token")]).await),
            "unsupported_response_type"
        );
    }

    #[tokio::test]
    async fn a_request_without_the_webid_scope_is_refused() {
        assert_eq!(error_of(run(&[("scope", "openid")]).await), "invalid_scope");
    }

    #[tokio::test]
    async fn pkce_is_required_with_s256() {
        assert_eq!(
            error_of(run(&[("code_challenge", "")]).await),
            "invalid_request"
        );
        assert_eq!(
            error_of(run(&[("code_challenge_method", "plain")]).await),
            "invalid_request"
        );
        assert_eq!(
            error_of(run(&[("code_challenge_method", "")]).await),
            "invalid_request"
        );
    }

    #[test]
    fn a_code_redirect_keeps_an_existing_query_and_encodes_state() {
        let req = AuthRequest {
            client: crate::op::client::tests::document_client(),
            redirect_uri: "https://app.example/cb?x=1".into(),
            state: Some("a b&c".into()),
            nonce: None,
            scope: "openid webid".into(),
            challenge: CHALLENGE.into(),
            prompt_none: false,
        };
        assert_eq!(
            code_redirect(&req, "the-code", ISSUER),
            "https://app.example/cb?x=1&code=the-code&state=a+b%26c&iss=https%3A%2F%2Fpod.toph.so%2F"
        );
    }
}
