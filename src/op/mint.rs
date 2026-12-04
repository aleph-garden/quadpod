//! Minting the tokens the pod issues: DPoP-bound access tokens, whose claims
//! mirror exactly what `crate::auth::access_token` verifies, and the ID Token
//! Solid-OIDC §7 requires beside them. There is no HTTP path here: callers
//! are the pod's own machinery (#23, #49) and the token endpoint.

use josekit::jwt::JwtPayload;
use oxigraph::model::NamedNode;
use serde_json::json;

use crate::space::{GraphName, StorageSpace};

use super::KeySet;

/// Access-token lifetime. Fixed, not configurable: short-lived is the
/// design, and no consumer has asked for another value.
pub const ACCESS_TOKEN_TTL_SECS: i64 = 600;

/// ID Token lifetime, the same as the access token it is issued with.
pub const ID_TOKEN_TTL_SECS: i64 = 600;

/// A signed access token for `webid`, bound to the DPoP key whose RFC 7638
/// thumbprint is `jkt`. Claims: `iss` (the space root), `sub` and `webid`,
/// `aud`, `iat` = `now_unix`, `exp` = `iat` + [`ACCESS_TOKEN_TTL_SECS`],
/// `cnf.jkt`, and a random `jti`. With a `client_id`, the app the token was
/// issued to, `aud` is `["solid", client_id]` and `azp` is `client_id`
/// (Solid-OIDC §8.1); without one, `aud` is `["solid"]`.
pub fn mint_access_token(
    keys: &KeySet,
    space: &StorageSpace,
    webid: &NamedNode,
    jkt: &str,
    client_id: Option<&str>,
    now_unix: i64,
) -> String {
    let mut payload = common_claims(space, webid, jkt, now_unix, ACCESS_TOKEN_TTL_SECS);
    // `set_claim` rather than `set_audience`: the latter collapses a
    // one-element list to a bare JSON string, and the contract above is an
    // array.
    let aud = match client_id {
        Some(id) => json!(["solid", id]),
        None => json!(["solid"]),
    };
    payload.set_claim("aud", Some(aud)).expect("set aud claim");
    if let Some(id) = client_id {
        payload
            .set_claim("azp", Some(json!(id)))
            .expect("set azp claim");
    }
    payload
        .set_claim("jti", Some(json!(uuid::Uuid::new_v4().to_string())))
        .expect("set jti claim");
    keys.sign_jwt(&payload)
}

/// What an ID Token states: who signed in, to which app, with which DPoP
/// key, when, and the `nonce` the authorization request sent, if any.
pub struct IdToken<'a> {
    pub webid: &'a NamedNode,
    pub jkt: &'a str,
    pub client_id: &'a str,
    pub nonce: Option<&'a str>,
    /// The owner's sign-in, in Unix seconds.
    pub auth_time_unix: i64,
}

/// A signed ID Token (Solid-OIDC §7). Claims: `iss`, `sub` and `webid`,
/// `aud` and `azp` = the client ID, `nonce` when one was sent, `auth_time`,
/// `cnf.jkt`, `iat` = `now_unix`, and `exp` = `iat` + [`ID_TOKEN_TTL_SECS`].
pub fn mint_id_token(
    keys: &KeySet,
    space: &StorageSpace,
    t: &IdToken<'_>,
    now_unix: i64,
) -> String {
    let mut payload = common_claims(space, t.webid, t.jkt, now_unix, ID_TOKEN_TTL_SECS);
    payload
        .set_claim("aud", Some(json!(t.client_id)))
        .expect("set aud claim");
    payload
        .set_claim("azp", Some(json!(t.client_id)))
        .expect("set azp claim");
    payload
        .set_claim("auth_time", Some(json!(t.auth_time_unix)))
        .expect("set auth_time claim");
    if let Some(nonce) = t.nonce {
        payload
            .set_claim("nonce", Some(json!(nonce)))
            .expect("set nonce claim");
    }
    keys.sign_jwt(&payload)
}

/// The claims both tokens carry: `iss`, `sub`, `webid`, `cnf.jkt`, `iat` and
/// `exp` = `iat` + `ttl`.
fn common_claims(
    space: &StorageSpace,
    webid: &NamedNode,
    jkt: &str,
    now_unix: i64,
    ttl: i64,
) -> JwtPayload {
    let issuer = space.root().graph_iri().to_string();
    let mut payload = JwtPayload::new();
    payload.set_issuer(&issuer);
    payload.set_subject(webid.as_str());
    payload
        .set_claim("webid", Some(json!(webid.as_str())))
        .expect("set webid claim");
    payload
        .set_claim("cnf", Some(json!({ "jkt": jkt })))
        .expect("set cnf claim");
    // `iat`/`exp` as raw numeric claims, not josekit's `SystemTime`-taking
    // setters: the verifier reads `exp` as `as_i64`, and a `SystemTime`
    // round-trip cannot represent the caller's `now_unix` exactly.
    payload
        .set_claim("iat", Some(json!(now_unix)))
        .expect("set iat claim");
    payload
        .set_claim("exp", Some(json!(now_unix + ttl)))
        .expect("set exp claim");
    payload
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{verify_access_token, AuthError, Jwks, StaticJwksResolver};
    use crate::op::keys::{remove_test_key_file, write_test_key_file};

    /// A fresh key-file path per test. Cleaned up through
    /// [`crate::op::keys::remove_test_key_file`], the only file removal
    /// available here: `src/op/` may touch the filesystem in `keys.rs` alone.
    fn temp_path() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("op-mint-{}.json", uuid::Uuid::new_v4()))
    }

    /// The published public half, in the shape a `JwksResolver` hands back.
    fn resolver_for(keys: &KeySet) -> StaticJwksResolver {
        let jwks_value = keys.public_jwks();
        let parsed: Vec<josekit::jwk::Jwk> = jwks_value["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| josekit::jwk::Jwk::from_map(v.as_object().unwrap().clone()).unwrap())
            .collect();
        StaticJwksResolver::new("https://pod.toph.so/", Jwks { keys: parsed })
    }

    #[tokio::test]
    async fn a_minted_token_passes_the_pods_own_verifier() {
        let p = temp_path();
        let keys = KeySet::load_or_generate(&p).unwrap();
        let space = crate::space::StorageSpace::new("https://pod.toph.so/").unwrap();
        let webid = NamedNode::new("https://pod.toph.so/profile#it").unwrap();
        let now = 1_700_000_000_i64;

        let token = mint_access_token(&keys, &space, &webid, "some-jkt-thumbprint", None, now);

        let resolver = resolver_for(&keys);
        let claims = verify_access_token(&token, &resolver, now + 10)
            .await
            .expect("verifies");
        assert_eq!(claims.webid, webid.as_str());
        assert_eq!(claims.jkt, "some-jkt-thumbprint");
        assert_eq!(claims.issuer, "https://pod.toph.so/");
        assert_eq!(claims.audience, vec!["solid".to_string()]);

        // On the wire `aud` must be the array, not the bare string josekit's
        // `set_audience` writes for a single value: the verifier's
        // `parse_audience` accepts both, so the shape can only be pinned on
        // the token itself.
        use base64::Engine as _;
        let payload_segment = token.split('.').nth(1).expect("compact JWS has a payload");
        let raw: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload_segment)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(raw["aud"], serde_json::json!(["solid"]));

        remove_test_key_file(&p);
    }

    /// The self-consistency the verify side used to break. `signer_for`
    /// signs RS256 for a key declaring it, `alg_of` publishes `RS256` in the
    /// JWKS and `signing_algs` advertises it in discovery, so an operator who
    /// points `--op-key-file` at an RSA key gets a pod that mints RS256. With
    /// the verifier pinned to ES256 that pod refused every token it issued,
    /// as a bad signature, and nothing in the tree said so: every existing
    /// test here uses the generated ES256 key.
    #[tokio::test]
    async fn a_token_minted_from_an_rsa_key_passes_the_pods_own_verifier() {
        let p = temp_path();
        let mut jwk = josekit::jwk::Jwk::generate_rsa_key(2048).unwrap();
        jwk.set_algorithm("RS256");
        write_test_key_file(&p, &jwk);

        let keys = KeySet::load_or_generate(&p).expect("loads an RSA key");
        assert_eq!(keys.signing_algs(), vec!["RS256".to_string()]);

        let space = crate::space::StorageSpace::new("https://pod.toph.so/").unwrap();
        let webid = NamedNode::new("https://pod.toph.so/profile#it").unwrap();
        let now = 1_700_000_000_i64;
        let token = mint_access_token(&keys, &space, &webid, "rsa-jkt", None, now);

        let resolver = resolver_for(&keys);
        let claims = verify_access_token(&token, &resolver, now + 10)
            .await
            .expect("the pod must verify what the pod signed");
        assert_eq!(claims.webid, webid.as_str());
        assert_eq!(claims.jkt, "rsa-jkt");

        remove_test_key_file(&p);
    }

    #[tokio::test]
    async fn a_minted_token_expires_after_the_ttl() {
        let p = temp_path();
        let keys = KeySet::load_or_generate(&p).unwrap();
        let space = crate::space::StorageSpace::new("https://pod.toph.so/").unwrap();
        let webid = NamedNode::new("https://pod.toph.so/profile#it").unwrap();
        let now = 1_700_000_000_i64;

        let token = mint_access_token(&keys, &space, &webid, "jkt", None, now);

        let resolver = resolver_for(&keys);
        assert!(
            matches!(
                verify_access_token(&token, &resolver, now + ACCESS_TOKEN_TTL_SECS + 1).await,
                Err(AuthError::Expired)
            ),
            "past exp must refuse as expired"
        );
        remove_test_key_file(&p);
    }

    /// The payload of `token`, read without checking the signature.
    fn claims(token: &str) -> serde_json::Value {
        use base64::Engine as _;
        let segment = token.split('.').nth(1).expect("compact JWS has a payload");
        serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(segment)
                .unwrap(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn a_token_issued_to_an_app_names_it_in_aud_and_azp_and_still_verifies() {
        let p = temp_path();
        let keys = KeySet::load_or_generate(&p).unwrap();
        let space = crate::space::StorageSpace::new("https://pod.toph.so/").unwrap();
        let webid = NamedNode::new("https://pod.toph.so/profile#it").unwrap();
        let now = 1_700_000_000_i64;
        let token = mint_access_token(
            &keys,
            &space,
            &webid,
            "jkt",
            Some("https://app.example/id"),
            now,
        );

        let raw = claims(&token);
        assert_eq!(raw["aud"], json!(["solid", "https://app.example/id"]));
        assert_eq!(raw["azp"], "https://app.example/id");
        let verified = verify_access_token(&token, &resolver_for(&keys), now + 10)
            .await
            .expect("verifies");
        assert_eq!(verified.webid, webid.as_str());
        remove_test_key_file(&p);
    }

    #[test]
    fn an_id_token_carries_the_solid_oidc_claims() {
        let p = temp_path();
        let keys = KeySet::load_or_generate(&p).unwrap();
        let space = crate::space::StorageSpace::new("https://pod.toph.so/").unwrap();
        let webid = NamedNode::new("https://pod.toph.so/profile#it").unwrap();
        let t = IdToken {
            webid: &webid,
            jkt: "jkt-1",
            client_id: "https://app.example/id",
            nonce: Some("n-0S6"),
            auth_time_unix: 1_699_999_000,
        };
        let token = mint_id_token(&keys, &space, &t, 1_700_000_000);

        let payload = keys
            .verify_own_jwt(&token)
            .expect("the pod's own key signed it");
        assert_eq!(payload.issuer(), Some("https://pod.toph.so/"));
        let raw = claims(&token);
        assert_eq!(raw["sub"], webid.as_str());
        assert_eq!(raw["webid"], webid.as_str());
        assert_eq!(raw["aud"], "https://app.example/id");
        assert_eq!(raw["azp"], "https://app.example/id");
        assert_eq!(raw["nonce"], "n-0S6");
        assert_eq!(raw["auth_time"], 1_699_999_000);
        assert_eq!(raw["cnf"]["jkt"], "jkt-1");
        assert_eq!(raw["exp"], 1_700_000_000 + ID_TOKEN_TTL_SECS);

        let without = mint_id_token(&keys, &space, &IdToken { nonce: None, ..t }, 2);
        assert!(claims(&without).get("nonce").is_none());
        remove_test_key_file(&p);
    }

    #[test]
    fn a_token_another_key_signed_is_not_the_pods_own() {
        let (p, q) = (temp_path(), temp_path());
        let keys = KeySet::load_or_generate(&p).unwrap();
        let other = KeySet::load_or_generate(&q).unwrap();
        let space = crate::space::StorageSpace::new("https://pod.toph.so/").unwrap();
        let webid = NamedNode::new("https://pod.toph.so/profile#it").unwrap();
        let t = IdToken {
            webid: &webid,
            jkt: "j",
            client_id: "https://app.example/id",
            nonce: None,
            auth_time_unix: 1,
        };
        let token = mint_id_token(&other, &space, &t, 2);
        assert!(keys.verify_own_jwt(&token).is_none());
        assert!(keys.verify_own_jwt("not.a.jwt").is_none());
        remove_test_key_file(&p);
        remove_test_key_file(&q);
    }
}
