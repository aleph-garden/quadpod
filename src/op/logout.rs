//! RP-initiated logout: whether a logout request comes from the app it names,
//! and where the browser goes afterwards.
//!
//! An `id_token_hint` the pod signed identifies the app, and the pod logs out
//! without asking. Without one, any page on the web could send the owner's
//! browser to the endpoint, so the pod asks the owner first.

use std::collections::HashMap;

use oxigraph::model::NamedNode;

use crate::space::{GraphName, StorageSpace};

use super::client::Client;
use super::KeySet;

/// What a logout request asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// Log out now. `client_id` names the app whose ID Token was the hint.
    LogOut { client_id: String },
    /// Ask the owner first. `client_id` is what the request claims, if any.
    Confirm { client_id: Option<String> },
    /// Refuse on the pod's own page, with this message, and end nothing.
    Refuse(String),
}

/// Decide the logout request `params`. A hint counts when the pod signed it,
/// names the pod as `iss` and the owner as `sub`, and carries one client ID as
/// `aud`; an expired one counts too (OpenID Connect RP-Initiated Logout §2).
pub fn decide(
    keys: &KeySet,
    space: &StorageSpace,
    owner: &NamedNode,
    params: &HashMap<String, String>,
) -> Decision {
    let param = |k: &str| params.get(k).map(String::as_str).filter(|v| !v.is_empty());
    let claimed = param("client_id").map(str::to_owned);
    let Some(hint) = param("id_token_hint") else {
        return Decision::Confirm { client_id: claimed };
    };
    let Some(payload) = keys.verify_own_jwt(hint) else {
        return Decision::Confirm { client_id: claimed };
    };
    let root = space.root();
    let issuer = root.graph_iri();
    let aud = payload
        .claim("aud")
        .and_then(|a| a.as_str())
        .map(str::to_owned);
    let ours = payload.issuer() == Some(issuer) && payload.subject() == Some(owner.as_str());
    let Some(hinted) = aud.filter(|_| ours) else {
        return Decision::Confirm { client_id: claimed };
    };
    match claimed {
        Some(c) if c != hinted => Decision::Refuse(
            "The id_token_hint was issued to another app than client_id names.".into(),
        ),
        _ => Decision::LogOut { client_id: hinted },
    }
}

/// Where the browser goes after a logout for `client`: the requested
/// `post_logout_redirect_uri` with `state`, when the app declared that URI.
/// `None` sends it to the pod's own signed-out page.
pub fn redirect_after(client: Option<&Client>, params: &HashMap<String, String>) -> Option<String> {
    let uri = params
        .get("post_logout_redirect_uri")
        .filter(|v| !v.is_empty())?;
    if !client?.allows_post_logout_redirect(uri) {
        return None;
    }
    Some(match params.get("state").filter(|v| !v.is_empty()) {
        Some(state) => super::authorize::with_query(uri, &[("state", state)]),
        None => uri.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::op::client::tests::{document_client, APP};
    use crate::op::keys::remove_test_key_file;
    use crate::op::{mint_id_token, IdToken};

    const OWNER: &str = "https://pod.toph.so/profile#me";

    struct Op {
        keys: KeySet,
        path: std::path::PathBuf,
        space: StorageSpace,
        owner: NamedNode,
    }

    impl Op {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("op-logout-{}.json", uuid::Uuid::new_v4()));
            Self {
                keys: KeySet::load_or_generate(&path).unwrap(),
                path,
                space: StorageSpace::new("https://pod.toph.so/").unwrap(),
                owner: NamedNode::new(OWNER).unwrap(),
            }
        }

        /// An ID Token issued to `client_id` that expired long ago.
        fn expired_hint(&self, client_id: &str) -> String {
            let t = IdToken {
                webid: &self.owner,
                jkt: "j",
                client_id,
                nonce: None,
                auth_time_unix: 1,
            };
            mint_id_token(&self.keys, &self.space, &t, 1_000)
        }

        fn decide(&self, pairs: &[(&str, &str)]) -> Decision {
            let params = pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            decide(&self.keys, &self.space, &self.owner, &params)
        }
    }

    impl Drop for Op {
        fn drop(&mut self) {
            remove_test_key_file(&self.path);
        }
    }

    #[test]
    fn an_expired_hint_the_pod_signed_logs_out_its_app() {
        let op = Op::new();
        let hint = op.expired_hint(APP);
        assert_eq!(
            op.decide(&[("id_token_hint", &hint)]),
            Decision::LogOut {
                client_id: APP.into()
            }
        );
        assert_eq!(
            op.decide(&[("id_token_hint", &hint), ("client_id", APP)]),
            Decision::LogOut {
                client_id: APP.into()
            }
        );
    }

    #[test]
    fn a_hint_for_another_app_than_client_id_is_refused() {
        let op = Op::new();
        let hint = op.expired_hint(APP);
        assert!(matches!(
            op.decide(&[
                ("id_token_hint", &hint),
                ("client_id", "https://b.example/id")
            ]),
            Decision::Refuse(_)
        ));
    }

    #[test]
    fn without_a_valid_hint_the_owner_is_asked() {
        let op = Op::new();
        assert_eq!(op.decide(&[]), Decision::Confirm { client_id: None });
        assert_eq!(
            op.decide(&[("client_id", APP)]),
            Decision::Confirm {
                client_id: Some(APP.into())
            }
        );
        let foreign = Op::new().expired_hint(APP);
        assert_eq!(
            op.decide(&[("id_token_hint", &foreign)]),
            Decision::Confirm { client_id: None }
        );
    }

    #[test]
    fn only_a_declared_post_logout_uri_is_followed() {
        let client = document_client();
        let params = |uri: &str| -> HashMap<String, String> {
            [("post_logout_redirect_uri", uri), ("state", "s1")]
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect()
        };
        assert_eq!(
            redirect_after(Some(&client), &params("https://app.example/bye")).as_deref(),
            Some("https://app.example/bye?state=s1")
        );
        assert_eq!(
            redirect_after(Some(&client), &params("https://evil.example/")),
            None
        );
        assert_eq!(
            redirect_after(None, &params("https://app.example/bye")),
            None
        );
    }
}
