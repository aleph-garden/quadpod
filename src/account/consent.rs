//! App approvals: one record in [`super::GRAPH`] per client ID the owner
//! approved, with the time of approval.
//!
//! These four functions are the interface to consent. The authorization
//! flow asks [`is_approved`] for the client ID of the app that sent the
//! signed-in owner. When the app is not approved, the flow shows the consent
//! page naming the client ID; approving there calls [`approve`], and
//! declining calls nothing and writes nothing, so the next authorization
//! asks again. The account page lists [`approvals`] and withdraws one with
//! [`revoke`].
//!
//! A record is keyed on the exact client ID string. Two client IDs that
//! differ in any character, on the same host or not, are two apps.

use std::time::SystemTime;

use oxigraph::model::Term;
use sha2::Digest as _;

use crate::sparql;
use crate::store::SparqlStore;

use super::{AccountError, GRAPH, RDF_TYPE};

/// The type every approval record carries. `reset` leaves records of this
/// type in place.
pub(super) const APPROVAL: &str = "urn:quadpod:account#Approval";
pub(super) const CLIENT_ID: &str = "urn:quadpod:account#clientId";
const APPROVED: &str = "urn:quadpod:account#approved";

/// The prefix of an approval record's subject; the hex SHA-256 of the
/// client ID completes it.
const APPROVAL_RECORD_PREFIX: &str = "urn:quadpod:account:approval:";

/// One approved app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    /// The client ID, exactly as approved.
    pub client_id: String,
    /// When the owner approved it, as an `xsd:dateTime` lexical form.
    pub approved: String,
}

/// Record that the owner approved the app `client_id` at `now`. Approving
/// an approved app again replaces its approval time. Refused with
/// [`AccountError::ClientId`] when `client_id` is no absolute IRI.
pub async fn approve(
    store: &dyn SparqlStore,
    client_id: &str,
    now: SystemTime,
) -> Result<(), AccountError> {
    if oxigraph::model::NamedNode::new(client_id).is_err() {
        return Err(AccountError::ClientId(client_id.to_owned()));
    }
    let subject = subject(client_id);
    let id = sparql::Literal::new(&oxigraph::model::Literal::new_simple_literal(client_id));
    let at = super::session::date_time_literal(now);
    store
        .update(&format!(
            "DELETE WHERE {{ GRAPH <{GRAPH}> {{ <{subject}> ?p ?o }} }}; \
             INSERT DATA {{ GRAPH <{GRAPH}> {{ \
               <{subject}> <{RDF_TYPE}> <{APPROVAL}> ; <{CLIENT_ID}> {id} ; <{APPROVED}> {at} \
             }} }}"
        ))
        .await?;
    Ok(())
}

/// Whether the owner approved the app `client_id`. Compares the exact
/// string; a client ID that was never approved, valid or not, reports
/// `false`.
pub async fn is_approved(store: &dyn SparqlStore, client_id: &str) -> Result<bool, AccountError> {
    let subject = subject(client_id);
    Ok(store
        .ask(&format!(
            "ASK {{ GRAPH <{GRAPH}> {{ <{subject}> <{RDF_TYPE}> <{APPROVAL}> }} }}"
        ))
        .await?)
}

/// Withdraw the approval of `client_id` at `now`, in one update: delete the
/// approval and every refresh token issued to `client_id`, and start the
/// unapproved lifetime of its registration, if it has one. The app can no
/// longer refresh, and its next authorization asks for consent again.
/// Revoking an app that is not approved deletes its refresh tokens and
/// changes nothing else.
pub async fn revoke(
    store: &dyn SparqlStore,
    client_id: &str,
    now: SystemTime,
) -> Result<(), AccountError> {
    let subject = subject(client_id);
    store
        .update(&format!(
            "DELETE WHERE {{ GRAPH <{GRAPH}> {{ <{subject}> ?p ?o }} }}; {refresh}{registration}",
            refresh = super::refresh::delete_refresh_tokens_update(client_id),
            registration = super::registration::mark_revoked(
                client_id,
                &super::session::date_time_literal(now)
            ),
        ))
        .await?;
    Ok(())
}

/// Every approved app, oldest approval first.
pub async fn approvals(store: &dyn SparqlStore) -> Result<Vec<Approval>, AccountError> {
    let solutions = store
        .query_solutions(&format!(
            "SELECT ?id ?approved WHERE {{ GRAPH <{GRAPH}> {{ \
               ?s <{RDF_TYPE}> <{APPROVAL}> ; <{CLIENT_ID}> ?id ; <{APPROVED}> ?approved \
             }} }} ORDER BY ?approved ?id"
        ))
        .await?;
    solutions
        .iter()
        .map(|s| {
            let text = |var: &str| match s.get(var) {
                Some(Term::Literal(l)) => Ok(l.value().to_owned()),
                other => Err(AccountError::Malformed(format!(
                    "approval {var} is not a literal: {other:?}"
                ))),
            };
            Ok(Approval {
                client_id: text("id")?,
                approved: text("approved")?,
            })
        })
        .collect()
}

/// The subject of the approval record for `client_id`. The hash keeps the
/// client ID out of the IRI, so every string names a valid subject.
fn subject(client_id: &str) -> String {
    format!(
        "{APPROVAL_RECORD_PREFIX}{}",
        hex::encode(sha2::Sha256::digest(client_id.as_bytes()))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::OxigraphStore;
    use std::time::Duration;

    const APP: &str = "https://app.example/id";

    fn t0() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    #[tokio::test]
    async fn an_approved_client_id_reports_approved_and_another_on_the_same_host_does_not() {
        let store = OxigraphStore::in_memory().unwrap();
        assert!(!is_approved(&store, APP).await.unwrap());
        approve(&store, APP, t0()).await.unwrap();
        assert!(is_approved(&store, APP).await.unwrap());
        for other in [
            "https://app.example/other-id",
            "https://app.example/id/",
            "https://app.example/ID",
            "not an IRI",
        ] {
            assert!(!is_approved(&store, other).await.unwrap(), "{other}");
        }
    }

    #[tokio::test]
    async fn approvals_list_each_client_id_with_its_approval_time() {
        let store = OxigraphStore::in_memory().unwrap();
        assert!(approvals(&store).await.unwrap().is_empty());
        approve(&store, APP, t0()).await.unwrap();
        approve(
            &store,
            "https://other.example/app#id",
            t0() + Duration::from_secs(60),
        )
        .await
        .unwrap();
        assert_eq!(
            approvals(&store).await.unwrap(),
            [
                Approval {
                    client_id: APP.into(),
                    approved: "2027-01-15T08:00:00Z".into()
                },
                Approval {
                    client_id: "https://other.example/app#id".into(),
                    approved: "2027-01-15T08:01:00Z".into()
                },
            ]
        );
    }

    #[tokio::test]
    async fn approving_again_replaces_the_approval_time() {
        let store = OxigraphStore::in_memory().unwrap();
        approve(&store, APP, t0()).await.unwrap();
        approve(&store, APP, t0() + Duration::from_secs(3600))
            .await
            .unwrap();
        let list = approvals(&store).await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].approved, "2027-01-15T09:00:00Z");
    }

    #[tokio::test]
    async fn a_revoked_app_reports_not_approved_and_others_stay() {
        let store = OxigraphStore::in_memory().unwrap();
        approve(&store, APP, t0()).await.unwrap();
        approve(&store, "https://app.example/other-id", t0())
            .await
            .unwrap();
        revoke(&store, APP, t0()).await.unwrap();
        assert!(!is_approved(&store, APP).await.unwrap());
        assert!(is_approved(&store, "https://app.example/other-id")
            .await
            .unwrap());
        revoke(&store, APP, t0()).await.unwrap();
        revoke(&store, "not an IRI", t0()).await.unwrap();
        assert_eq!(approvals(&store).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_client_id_that_is_no_absolute_iri_is_refused() {
        let store = OxigraphStore::in_memory().unwrap();
        for bad in [
            "",
            "app.example/id",
            "/id",
            "https://app.example/a b",
            "https://app.example/<x>",
        ] {
            let err = approve(&store, bad, t0()).await.unwrap_err();
            assert!(matches!(err, AccountError::ClientId(_)), "{bad:?}: {err}");
        }
        assert!(approvals(&store).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn revoking_deletes_the_apps_refresh_tokens_and_keeps_another_apps() {
        let store = OxigraphStore::in_memory().unwrap();
        let other = "https://other.example/id";
        approve(&store, APP, t0()).await.unwrap();
        approve(&store, other, t0()).await.unwrap();
        let grant = |id: &str| {
            crate::account::RefreshGrant::start(
                id,
                "jkt",
                "openid webid offline_access",
                t0(),
                t0(),
            )
        };
        let mine = crate::account::issue_refresh(&store, &grant(APP))
            .await
            .unwrap();
        let theirs = crate::account::issue_refresh(&store, &grant(other))
            .await
            .unwrap();
        revoke(&store, APP, t0()).await.unwrap();
        assert!(
            crate::account::redeem_refresh(&store, &mine, t0(), |_| true)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            crate::account::redeem_refresh(&store, &theirs, t0(), |_| true)
                .await
                .unwrap()
                .is_some()
        );
    }

    // The client ID reaches the store as a literal, so no character in it
    // changes the update.
    #[tokio::test]
    async fn a_client_id_with_query_syntax_is_stored_as_written() {
        let store = OxigraphStore::in_memory().unwrap();
        let tricky = "https://app.example/id?q=';DROP%20ALL;'";
        approve(&store, tricky, t0()).await.unwrap();
        assert!(is_approved(&store, tricky).await.unwrap());
        assert_eq!(approvals(&store).await.unwrap()[0].client_id, tricky);
    }
}
