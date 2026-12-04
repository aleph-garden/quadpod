//! The token endpoint's logic: an authorization code or a refresh token in,
//! DPoP-bound tokens out.
//!
//! Every token is bound to the key of the DPoP proof the request carries, and
//! every claim comes from the code or the refresh token record, never from the
//! request, so a token request cannot widen what the owner approved.

use std::collections::HashMap;
use std::time::SystemTime;

use oxigraph::model::NamedNode;
use serde_json::json;
use sha2::Digest as _;

use crate::auth::JtiReplayStore;
use crate::space::StorageSpace;
use crate::store::SparqlStore;

use super::client::Clients;
use super::code::{CodeGrant, Codes, Redemption};
use super::mint::{mint_access_token, mint_id_token, IdToken, ACCESS_TOKEN_TTL_SECS};
use super::KeySet;

/// What the token endpoint works with.
pub struct TokenEndpoint<'a> {
    pub store: &'a dyn SparqlStore,
    pub keys: &'a KeySet,
    pub space: &'a StorageSpace,
    pub owner: &'a NamedNode,
    pub clients: &'a Clients,
    pub codes: &'a Codes,
    pub replay: &'a dyn JtiReplayStore,
    /// The endpoint's own URL, the `htu` every proof must name.
    pub url: &'a str,
}

/// A refused token request: the OAuth `error` code and a description.
#[derive(Debug, PartialEq, Eq)]
pub struct TokenError {
    pub error: &'static str,
    pub description: String,
}

fn refuse(error: &'static str, description: impl Into<String>) -> TokenError {
    TokenError {
        error,
        description: description.into(),
    }
}

impl TokenEndpoint<'_> {
    /// Answer the token request `form`, carrying the DPoP proof `dpop`, at
    /// `now`: the JSON body of a successful response.
    pub async fn answer(
        &self,
        form: &HashMap<String, String>,
        dpop: Option<&str>,
        now: SystemTime,
    ) -> Result<serde_json::Value, TokenError> {
        let param = |k: &str| param(form, k);
        let grant_type = param("grant_type")
            .ok_or_else(|| refuse("invalid_request", "grant_type is missing"))?;
        if grant_type != "authorization_code" && grant_type != "refresh_token" {
            return Err(refuse(
                "unsupported_grant_type",
                "only authorization_code and refresh_token are supported",
            ));
        }
        let proof =
            dpop.ok_or_else(|| refuse("invalid_dpop_proof", "the request carries no DPoP proof"))?;
        let jkt = crate::auth::verify_dpop_proof(proof, self.url, "POST", unix(now), self.replay)
            .await
            .map_err(|e| refuse("invalid_dpop_proof", e.to_string()))?;
        let client_id =
            param("client_id").ok_or_else(|| refuse("invalid_request", "client_id is missing"))?;
        let client = self
            .clients
            .resolve(self.store, client_id, now)
            .await
            .map_err(|e| refuse("invalid_client", e.to_string()))?;
        if client
            .grant_types
            .as_ref()
            .is_some_and(|g| !g.iter().any(|g| g == grant_type))
        {
            return Err(refuse(
                "unauthorized_client",
                format!("the app did not declare the grant type {grant_type}"),
            ));
        }
        if grant_type == "authorization_code" {
            self.exchange_code(form, client_id, &jkt, now).await
        } else {
            self.refresh(form, client_id, &jkt, now).await
        }
    }

    async fn exchange_code(
        &self,
        form: &HashMap<String, String>,
        client_id: &str,
        jkt: &str,
        now: SystemTime,
    ) -> Result<serde_json::Value, TokenError> {
        let param = |k: &str| param(form, k);
        let code = param("code").ok_or_else(|| refuse("invalid_request", "code is missing"))?;
        let redirect_uri = param("redirect_uri")
            .ok_or_else(|| refuse("invalid_request", "redirect_uri is missing"))?;
        let verifier = param("code_verifier")
            .ok_or_else(|| refuse("invalid_request", "code_verifier is missing"))?;
        let grant = match self.codes.redeem(code, now) {
            Redemption::Fresh(grant) => grant,
            Redemption::Replayed { chain } => {
                if let Some(chain) = chain {
                    crate::account::delete_chain(self.store, &chain)
                        .await
                        .map_err(internal)?;
                }
                return Err(refuse("invalid_grant", "the code was already redeemed"));
            }
            Redemption::Unknown => {
                return Err(refuse("invalid_grant", "the code is unknown or expired"))
            }
        };
        if grant.client_id != client_id
            || grant.redirect_uri != redirect_uri
            || !pkce_matches(verifier, &grant.challenge)
        {
            return Err(refuse(
                "invalid_grant",
                "the code was issued for another client, redirect URI or verifier",
            ));
        }
        let refresh = if grant.scope.split(' ').any(|s| s == "offline_access") {
            let refresh_grant = crate::account::RefreshGrant::start(
                client_id,
                jkt,
                &grant.scope,
                grant.auth_time,
                now,
            );
            let token = crate::account::issue_refresh(self.store, &refresh_grant)
                .await
                .map_err(internal)?;
            self.codes.started_chain(code, &refresh_grant.chain);
            Some(token)
        } else {
            None
        };
        Ok(self.response(&grant, jkt, refresh, now))
    }

    async fn refresh(
        &self,
        form: &HashMap<String, String>,
        client_id: &str,
        jkt: &str,
        now: SystemTime,
    ) -> Result<serde_json::Value, TokenError> {
        let param = |k: &str| param(form, k);
        let token = param("refresh_token")
            .ok_or_else(|| refuse("invalid_request", "refresh_token is missing"))?;
        let redeemed = crate::account::redeem_refresh(self.store, token, now, |g| {
            g.jkt == jkt && g.client_id == client_id
        })
        .await
        .map_err(internal)?;
        let Some((grant, successor)) = redeemed else {
            return Err(refuse(
                "invalid_grant",
                "the refresh token is not valid for this client and key",
            ));
        };
        let code_grant = CodeGrant {
            client_id: grant.client_id,
            redirect_uri: String::new(),
            challenge: String::new(),
            nonce: None,
            scope: grant.scope,
            auth_time: grant.auth_time,
        };
        Ok(self.response(&code_grant, jkt, Some(successor), now))
    }

    /// The successful response for `grant`, bound to `jkt`.
    fn response(
        &self,
        grant: &CodeGrant,
        jkt: &str,
        refresh: Option<String>,
        now: SystemTime,
    ) -> serde_json::Value {
        let now = unix(now);
        let access_token = mint_access_token(
            self.keys,
            self.space,
            self.owner,
            jkt,
            Some(&grant.client_id),
            now,
        );
        let id_token = mint_id_token(
            self.keys,
            self.space,
            &IdToken {
                webid: self.owner,
                jkt,
                client_id: &grant.client_id,
                nonce: grant.nonce.as_deref(),
                auth_time_unix: unix(grant.auth_time),
            },
            now,
        );
        let mut body = json!({
            "access_token": access_token,
            "token_type": "DPoP",
            "expires_in": ACCESS_TOKEN_TTL_SECS,
            "id_token": id_token,
            "scope": grant.scope,
        });
        if let Some(refresh) = refresh {
            body["refresh_token"] = json!(refresh);
        }
        body
    }
}

/// The non-empty value of the form field `k`.
fn param<'a>(form: &'a HashMap<String, String>, k: &str) -> Option<&'a str> {
    form.get(k).map(String::as_str).filter(|v| !v.is_empty())
}

/// Whether `verifier` hashes to `challenge` under `S256` (RFC 7636 §4.6).
fn pkce_matches(verifier: &str, challenge: &str) -> bool {
    use base64::Engine as _;
    let hashed = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest(verifier.as_bytes()));
    subtle::ConstantTimeEq::ct_eq(hashed.as_bytes(), challenge.as_bytes()).into()
}

fn unix(t: SystemTime) -> i64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// A store failure, which the caller cannot fix. The description carries the
/// error for the log; the response names only the code.
fn internal(e: crate::account::AccountError) -> TokenError {
    refuse("server_error", e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::testsupport::TestClient;
    use crate::auth::InMemoryJtiReplayStore;
    use crate::op::client::tests::{document, StaticFetcher, APP};
    use crate::op::keys::remove_test_key_file;
    use crate::store::OxigraphStore;
    use std::time::Duration;

    const URL: &str = "https://pod.toph.so/.account/token";
    const OWNER: &str = "https://pod.toph.so/profile#me";
    const VERIFIER: &str = "dBjftJeZ4CVP-mJ0kz2Ytiz4ZY8iQpfR0bsGBdYB8ZU";
    /// The base64url SHA-256 of [`VERIFIER`], computed outside Rust with
    /// `sha256sum` and `base64`, so a mistake in `pkce_matches` cannot cancel
    /// itself out.
    const CHALLENGE: &str = "Twec__hYJqfrkgZHXsUc1skVWOYq36nfLSjcD7viUD0";

    struct Pod {
        store: OxigraphStore,
        keys: KeySet,
        key_path: std::path::PathBuf,
        space: StorageSpace,
        owner: NamedNode,
        clients: Clients,
        codes: Codes,
        replay: InMemoryJtiReplayStore,
    }

    impl Pod {
        async fn new() -> Self {
            let key_path =
                std::env::temp_dir().join(format!("op-token-{}.json", uuid::Uuid::new_v4()));
            let fetcher = StaticFetcher::serving(APP, document(APP));
            fetcher.put("https://b.example/id", {
                let mut d = document("https://b.example/id");
                d["redirect_uris"] = json!(["https://app.example/callback"]);
                d
            });
            let store = OxigraphStore::in_memory().unwrap();
            crate::account::approve(&store, APP, now()).await.unwrap();
            Self {
                store,
                keys: KeySet::load_or_generate(&key_path).unwrap(),
                key_path,
                space: StorageSpace::new("https://pod.toph.so/").unwrap(),
                owner: NamedNode::new(OWNER).unwrap(),
                clients: Clients::new(fetcher),
                codes: Codes::default(),
                replay: InMemoryJtiReplayStore::new(),
            }
        }

        fn endpoint(&self) -> TokenEndpoint<'_> {
            TokenEndpoint {
                store: &self.store,
                keys: &self.keys,
                space: &self.space,
                owner: &self.owner,
                clients: &self.clients,
                codes: &self.codes,
                replay: &self.replay,
                url: URL,
            }
        }

        fn code(&self, scope: &str) -> String {
            self.codes.issue(
                CodeGrant {
                    client_id: APP.into(),
                    redirect_uri: "https://app.example/callback".into(),
                    challenge: CHALLENGE.into(),
                    nonce: Some("n-0S6".into()),
                    scope: scope.into(),
                    auth_time: now(),
                },
                now(),
            )
        }

        async fn post(
            &self,
            key: &TestClient,
            pairs: &[(&str, &str)],
        ) -> Result<serde_json::Value, TokenError> {
            let form: HashMap<String, String> = pairs
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect();
            let proof = key.mint_dpop(URL, "POST", unix(now()), &uuid::Uuid::new_v4().to_string());
            self.endpoint().answer(&form, Some(&proof), now()).await
        }

        async fn exchange(
            &self,
            key: &TestClient,
            code: &str,
        ) -> Result<serde_json::Value, TokenError> {
            self.post(
                key,
                &[
                    ("grant_type", "authorization_code"),
                    ("code", code),
                    ("client_id", APP),
                    ("redirect_uri", "https://app.example/callback"),
                    ("code_verifier", VERIFIER),
                ],
            )
            .await
        }

        async fn refresh(
            &self,
            key: &TestClient,
            token: &str,
        ) -> Result<serde_json::Value, TokenError> {
            self.post(
                key,
                &[
                    ("grant_type", "refresh_token"),
                    ("refresh_token", token),
                    ("client_id", APP),
                ],
            )
            .await
        }
    }

    impl Drop for Pod {
        fn drop(&mut self) {
            remove_test_key_file(&self.key_path);
        }
    }

    fn now() -> SystemTime {
        SystemTime::now()
    }

    fn claims(token: &str) -> serde_json::Value {
        use base64::Engine as _;
        let segment = token.split('.').nth(1).unwrap();
        serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(segment)
                .unwrap(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn a_code_exchange_issues_tokens_bound_to_the_proof_key() {
        let pod = Pod::new().await;
        let key = TestClient::new();
        let body = pod.exchange(&key, &pod.code("openid webid")).await.unwrap();
        assert_eq!(body["token_type"], "DPoP");
        assert!(
            body.get("refresh_token").is_none(),
            "no offline_access, no refresh token"
        );
        let at = claims(body["access_token"].as_str().unwrap());
        assert_eq!(at["cnf"]["jkt"], key.jkt());
        assert_eq!(at["aud"], json!(["solid", APP]));
        assert_eq!(at["azp"], APP);
        let id = claims(body["id_token"].as_str().unwrap());
        assert_eq!(id["nonce"], "n-0S6");
        assert_eq!(id["webid"], OWNER);
        assert_eq!(id["cnf"]["jkt"], key.jkt());
    }

    #[tokio::test]
    async fn the_grant_type_is_checked_before_anything_else() {
        let pod = Pod::new().await;
        let form: HashMap<String, String> =
            [("grant_type".to_owned(), "password".to_owned())].into();
        let err = pod.endpoint().answer(&form, None, now()).await.unwrap_err();
        assert_eq!(err.error, "unsupported_grant_type");
    }

    #[tokio::test]
    async fn a_request_without_a_proof_redeems_nothing() {
        let pod = Pod::new().await;
        let code = pod.code("openid webid");
        let form: HashMap<String, String> = [
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("client_id", APP),
            ("redirect_uri", "https://app.example/callback"),
            ("code_verifier", VERIFIER),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        assert_eq!(
            pod.endpoint()
                .answer(&form, None, now())
                .await
                .unwrap_err()
                .error,
            "invalid_dpop_proof"
        );
        assert!(
            pod.exchange(&TestClient::new(), &code).await.is_ok(),
            "the code stayed redeemable"
        );
    }

    #[tokio::test]
    async fn a_replayed_proof_is_refused() {
        let pod = Pod::new().await;
        let key = TestClient::new();
        let proof = key.mint_dpop(URL, "POST", unix(now()), "the-jti");
        let form = |code: &str| -> HashMap<String, String> {
            [
                ("grant_type", "authorization_code"),
                ("code", code),
                ("client_id", APP),
                ("redirect_uri", "https://app.example/callback"),
                ("code_verifier", VERIFIER),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect()
        };
        assert!(pod
            .endpoint()
            .answer(&form(&pod.code("openid webid")), Some(&proof), now())
            .await
            .is_ok());
        let again = pod
            .endpoint()
            .answer(&form(&pod.code("openid webid")), Some(&proof), now())
            .await;
        assert_eq!(again.unwrap_err().error, "invalid_dpop_proof");
    }

    #[tokio::test]
    async fn a_wrong_verifier_or_another_client_gets_invalid_grant() {
        let pod = Pod::new().await;
        let key = TestClient::new();
        let wrong = pod
            .post(
                &key,
                &[
                    ("grant_type", "authorization_code"),
                    ("code", &pod.code("openid webid")),
                    ("client_id", APP),
                    ("redirect_uri", "https://app.example/callback"),
                    (
                        "code_verifier",
                        "not-the-verifier-not-the-verifier-not-the-v",
                    ),
                ],
            )
            .await;
        assert_eq!(wrong.unwrap_err().error, "invalid_grant");
        let other = pod
            .post(
                &key,
                &[
                    ("grant_type", "authorization_code"),
                    ("code", &pod.code("openid webid")),
                    ("client_id", "https://b.example/id"),
                    ("redirect_uri", "https://app.example/callback"),
                    ("code_verifier", VERIFIER),
                ],
            )
            .await;
        assert_eq!(other.unwrap_err().error, "invalid_grant");
    }

    #[tokio::test]
    async fn a_code_redeemed_twice_ends_the_chain_it_started() {
        let pod = Pod::new().await;
        let key = TestClient::new();
        let code = pod.code("openid webid offline_access");
        let first = pod.exchange(&key, &code).await.unwrap();
        let refresh = first["refresh_token"].as_str().unwrap().to_owned();
        assert_eq!(
            pod.exchange(&key, &code).await.unwrap_err().error,
            "invalid_grant"
        );
        assert_eq!(
            pod.refresh(&key, &refresh).await.unwrap_err().error,
            "invalid_grant"
        );
    }

    #[tokio::test]
    async fn a_late_code_is_refused() {
        let pod = Pod::new().await;
        let code = pod.codes.issue(
            CodeGrant {
                client_id: APP.into(),
                redirect_uri: "https://app.example/callback".into(),
                challenge: CHALLENGE.into(),
                nonce: None,
                scope: "openid webid".into(),
                auth_time: now(),
            },
            now() - Duration::from_secs(61),
        );
        assert_eq!(
            pod.exchange(&TestClient::new(), &code)
                .await
                .unwrap_err()
                .error,
            "invalid_grant"
        );
    }

    #[tokio::test]
    async fn a_refresh_rotates_and_needs_the_same_key() {
        let pod = Pod::new().await;
        let key = TestClient::new();
        let r1 = pod
            .exchange(&key, &pod.code("openid webid offline_access"))
            .await
            .unwrap()["refresh_token"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            pod.refresh(&TestClient::new(), &r1)
                .await
                .unwrap_err()
                .error,
            "invalid_grant",
            "another key"
        );
        let body = pod
            .refresh(&key, &r1)
            .await
            .expect("the right key still refreshes");
        let r2 = body["refresh_token"].as_str().unwrap().to_owned();
        assert_ne!(r1, r2);
        assert!(body["id_token"].is_string() && body["access_token"].is_string());
        assert_eq!(
            pod.refresh(&key, &r1).await.unwrap_err().error,
            "invalid_grant",
            "r1 was rotated away"
        );
        assert_eq!(
            pod.refresh(&key, &r2).await.unwrap_err().error,
            "invalid_grant",
            "reuse ended the chain"
        );
    }

    #[tokio::test]
    async fn a_refresh_after_revocation_is_refused() {
        let pod = Pod::new().await;
        let key = TestClient::new();
        let r1 = pod
            .exchange(&key, &pod.code("openid webid offline_access"))
            .await
            .unwrap()["refresh_token"]
            .as_str()
            .unwrap()
            .to_owned();
        crate::account::revoke(&pod.store, APP, now())
            .await
            .unwrap();
        assert_eq!(
            pod.refresh(&key, &r1).await.unwrap_err().error,
            "invalid_grant"
        );
    }
}
