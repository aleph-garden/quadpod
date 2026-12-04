//! The OIDC discovery document, what `/.well-known/openid-configuration`
//! serves while the OP is on. It names the endpoints the pod serves under
//! `/.account/` and declares exactly what they support; `scopes_supported`
//! carries `webid`, the Solid-OIDC §10 conformance declaration.

use crate::space::{GraphName, StorageSpace};

use super::authorize::KNOWN_SCOPES;
use super::KeySet;

/// The discovery document for the OP at `space`'s root.
pub fn document(space: &StorageSpace, keys: &KeySet) -> serde_json::Value {
    let issuer = space.root().graph_iri().to_string();
    serde_json::json!({
        "issuer": issuer,
        "jwks_uri": format!("{issuer}.well-known/jwks.json"),
        "authorization_endpoint": format!("{issuer}.account/authorize"),
        "token_endpoint": format!("{issuer}.account/token"),
        "registration_endpoint": format!("{issuer}.account/register"),
        "end_session_endpoint": format!("{issuer}.account/end-session"),
        "scopes_supported": KNOWN_SCOPES,
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "subject_types_supported": ["public"],
        "claims_supported": ["iss", "sub", "aud", "azp", "exp", "iat", "auth_time", "nonce", "webid", "cnf"],
        "id_token_signing_alg_values_supported": keys.signing_algs(),
        // The proof algorithms `crate::auth::dpop` verifies.
        "dpop_signing_alg_values_supported": ["ES256", "RS256"],
        "authorization_response_iss_parameter_supported": true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::op::keys::remove_test_key_file;

    #[test]
    fn the_document_names_issuer_jwks_and_the_webid_scope() {
        let p = std::env::temp_dir().join(format!("op-disc-{}.json", uuid::Uuid::new_v4()));
        let keys = KeySet::load_or_generate(&p).unwrap();
        let space = crate::space::StorageSpace::new("https://pod.toph.so/").unwrap();
        let doc = document(&space, &keys);
        assert_eq!(doc["issuer"], "https://pod.toph.so/");
        assert_eq!(doc["jwks_uri"], "https://pod.toph.so/.well-known/jwks.json");
        assert_eq!(
            doc["scopes_supported"],
            serde_json::json!(["openid", "webid", "offline_access"])
        );
        assert_eq!(
            doc["id_token_signing_alg_values_supported"],
            serde_json::json!(["ES256"])
        );
        remove_test_key_file(&p);
    }

    #[test]
    fn the_document_names_the_endpoints_and_what_they_support() {
        let p = std::env::temp_dir().join(format!("op-disc-{}.json", uuid::Uuid::new_v4()));
        let keys = KeySet::load_or_generate(&p).unwrap();
        let space = crate::space::StorageSpace::new("https://pod.toph.so/").unwrap();
        let doc = document(&space, &keys);
        assert_eq!(
            doc["authorization_endpoint"],
            "https://pod.toph.so/.account/authorize"
        );
        assert_eq!(doc["token_endpoint"], "https://pod.toph.so/.account/token");
        assert_eq!(
            doc["registration_endpoint"],
            "https://pod.toph.so/.account/register"
        );
        assert_eq!(
            doc["end_session_endpoint"],
            "https://pod.toph.so/.account/end-session"
        );
        assert_eq!(doc["response_types_supported"], serde_json::json!(["code"]));
        assert_eq!(
            doc["grant_types_supported"],
            serde_json::json!(["authorization_code", "refresh_token"])
        );
        assert_eq!(
            doc["code_challenge_methods_supported"],
            serde_json::json!(["S256"])
        );
        assert_eq!(
            doc["token_endpoint_auth_methods_supported"],
            serde_json::json!(["none"])
        );
        assert_eq!(doc["authorization_response_iss_parameter_supported"], true);
        remove_test_key_file(&p);
    }
}
