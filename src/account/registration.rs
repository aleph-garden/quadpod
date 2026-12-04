//! Client registrations (RFC 7591): one record in [`super::GRAPH`] per
//! client ID the pod issued, with the metadata the client registered.
//!
//! A registered client ID is `urn:uuid:` and a random UUID. Registration is
//! open to any caller and grants nothing: the owner's approval decides every
//! login. A registration whose client ID the owner has not approved is
//! *unapproved*, counted from its creation or from the revocation of its
//! approval, whichever is later. The pod deletes an unapproved registration
//! [`UNAPPROVED_LIFETIME`] after that time and holds at most
//! [`MAX_UNAPPROVED`] of them, so an anonymous caller cannot grow the store
//! without bound.

use std::time::{Duration, SystemTime};

use oxigraph::model::Term;

use crate::store::SparqlStore;

use super::consent::{APPROVAL, CLIENT_ID};
use super::session::{date_time_literal, parse_date_time, string_literal};
use super::{AccountError, GRAPH, RDF_TYPE};

/// An unapproved registration ends this long after it became unapproved.
pub const UNAPPROVED_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);
/// The most unapproved registrations the pod holds at once.
pub const MAX_UNAPPROVED: usize = 100;

const REGISTRATION: &str = "urn:quadpod:account#Registration";
const METADATA: &str = "urn:quadpod:account#metadata";
const REVOKED: &str = "urn:quadpod:account#revoked";
const CREATED: &str = super::CREATED;

/// The prefix of a registration record's subject; the client ID's UUID
/// completes it.
const REGISTRATION_RECORD_PREFIX: &str = "urn:quadpod:account:client:";

/// The prefix every registered client ID carries.
pub const REGISTERED_CLIENT_PREFIX: &str = "urn:uuid:";

/// Serialises registrations, so two concurrent ones cannot both see room
/// under [`MAX_UNAPPROVED`]. Process-wide for the reason
/// `super::REMOVAL` gives.
static REGISTERING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Register a client with `metadata`, a JSON object the caller has already
/// checked, at `now`. Returns the new client ID. When the pod already holds
/// [`MAX_UNAPPROVED`] unapproved registrations, the oldest ones go in the
/// same update, so the count stays at the bound.
pub async fn register(
    store: &dyn SparqlStore,
    metadata: &serde_json::Value,
    now: SystemTime,
) -> Result<String, AccountError> {
    let _registering = REGISTERING.lock().await;
    sweep_registrations(store, now).await?;
    let unapproved = unapproved(store).await?;
    let evict: String = unapproved
        .iter()
        .take((unapproved.len() + 1).saturating_sub(MAX_UNAPPROVED))
        .map(|subject| format!("DELETE WHERE {{ GRAPH <{GRAPH}> {{ <{subject}> ?p ?o }} }}; "))
        .collect();
    let uuid = uuid::Uuid::new_v4();
    let client_id = format!("{REGISTERED_CLIENT_PREFIX}{uuid}");
    let subject = format!("{REGISTRATION_RECORD_PREFIX}{uuid}");
    let id = string_literal(&client_id);
    let metadata = string_literal(&metadata.to_string());
    let created = date_time_literal(now);
    store
        .update(&format!(
            "{evict}INSERT DATA {{ GRAPH <{GRAPH}> {{ \
               <{subject}> <{RDF_TYPE}> <{REGISTRATION}> ; <{CLIENT_ID}> {id} ; \
                 <{METADATA}> {metadata} ; <{CREATED}> {created} \
             }} }}"
        ))
        .await?;
    Ok(client_id)
}

/// The metadata `client_id` registered with, while its registration exists
/// and, if unapproved, has not expired at `now`. `None` for every other
/// client ID, including one that is no registered client ID at all.
pub async fn registration(
    store: &dyn SparqlStore,
    client_id: &str,
    now: SystemTime,
) -> Result<Option<serde_json::Value>, AccountError> {
    let Some(subject) = subject(client_id) else {
        return Ok(None);
    };
    let solutions = store
        .query_solutions(&format!(
            "SELECT ?metadata ?since ?approved WHERE {{ GRAPH <{GRAPH}> {{ \
               <{subject}> <{RDF_TYPE}> <{REGISTRATION}> ; <{CLIENT_ID}> ?id ; \
                 <{METADATA}> ?metadata ; <{CREATED}> ?created . \
               OPTIONAL {{ <{subject}> <{REVOKED}> ?revoked }} \
               BIND (COALESCE(?revoked, ?created) AS ?since) \
               BIND (EXISTS {{ ?a <{RDF_TYPE}> <{APPROVAL}> ; <{CLIENT_ID}> ?id }} AS ?approved) \
             }} }}"
        ))
        .await?;
    let Some(s) = solutions.first() else {
        return Ok(None);
    };
    let literal = |var: &str| match s.get(var) {
        Some(Term::Literal(l)) => Ok(l.value().to_owned()),
        other => Err(AccountError::Malformed(format!(
            "registration {var} is not a literal: {other:?}"
        ))),
    };
    let approved = literal("approved")? == "true";
    let since = parse_date_time(&literal("since")?)
        .ok_or_else(|| AccountError::Malformed("registration time is not a time".into()))?;
    if !approved && now.duration_since(since).unwrap_or_default() >= UNAPPROVED_LIFETIME {
        return Ok(None);
    }
    serde_json::from_str(&literal("metadata")?)
        .map(Some)
        .map_err(|e| AccountError::Malformed(format!("registration metadata: {e}")))
}

/// Delete every unapproved registration that has expired at `now`.
pub async fn sweep_registrations(
    store: &dyn SparqlStore,
    now: SystemTime,
) -> Result<(), AccountError> {
    let cutoff = date_time_literal(now - UNAPPROVED_LIFETIME);
    store
        .update(&format!(
            "DELETE {{ GRAPH <{GRAPH}> {{ ?s ?p ?o }} }} WHERE {{ GRAPH <{GRAPH}> {{ \
               {unapproved} FILTER (?since <= {cutoff}) ?s ?p ?o \
             }} }}",
            unapproved = unapproved_pattern(),
        ))
        .await?;
    Ok(())
}

/// The update that marks the registration of `client_id`, if any, revoked at
/// the time `at`, so its unapproved lifetime starts again. Empty when
/// `client_id` is no registered client ID. Meant to run in the same update as
/// the deletion of the approval.
pub(super) fn mark_revoked(client_id: &str, at: &crate::sparql::Literal) -> String {
    let Some(subject) = subject(client_id) else {
        return String::new();
    };
    format!(
        "; DELETE {{ GRAPH <{GRAPH}> {{ <{subject}> <{REVOKED}> ?old }} }} \
           INSERT {{ GRAPH <{GRAPH}> {{ <{subject}> <{REVOKED}> {at} }} }} \
           WHERE {{ GRAPH <{GRAPH}> {{ <{subject}> <{RDF_TYPE}> <{REGISTRATION}> \
             OPTIONAL {{ <{subject}> <{REVOKED}> ?old }} }} }}"
    )
}

/// The graph pattern that binds `?s` to each unapproved registration and
/// `?since` to the time it became unapproved.
fn unapproved_pattern() -> String {
    format!(
        "?s <{RDF_TYPE}> <{REGISTRATION}> ; <{CLIENT_ID}> ?id ; <{CREATED}> ?created . \
         OPTIONAL {{ ?s <{REVOKED}> ?revoked }} \
         BIND (COALESCE(?revoked, ?created) AS ?since) \
         FILTER NOT EXISTS {{ ?a <{RDF_TYPE}> <{APPROVAL}> ; <{CLIENT_ID}> ?id }} "
    )
}

/// The subjects of every unapproved registration, oldest first.
async fn unapproved(store: &dyn SparqlStore) -> Result<Vec<String>, AccountError> {
    let solutions = store
        .query_solutions(&format!(
            "SELECT ?s WHERE {{ GRAPH <{GRAPH}> {{ {} }} }} ORDER BY ?since ?s",
            unapproved_pattern(),
        ))
        .await?;
    solutions
        .iter()
        .map(|s| match s.get("s") {
            Some(Term::NamedNode(n)) => Ok(n.as_str().to_owned()),
            other => Err(AccountError::Malformed(format!(
                "registration subject: {other:?}"
            ))),
        })
        .collect()
}

/// The subject of the registration record for `client_id`, when it has the
/// shape of a registered client ID.
fn subject(client_id: &str) -> Option<String> {
    let uuid = uuid::Uuid::parse_str(client_id.strip_prefix(REGISTERED_CLIENT_PREFIX)?).ok()?;
    Some(format!("{REGISTRATION_RECORD_PREFIX}{uuid}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::{approve, revoke};
    use crate::store::OxigraphStore;

    fn t0() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    fn metadata() -> serde_json::Value {
        serde_json::json!({ "redirect_uris": ["https://app.example/cb"], "client_name": "App" })
    }

    #[tokio::test]
    async fn a_registration_round_trips_under_a_urn_uuid_client_id() {
        let store = OxigraphStore::in_memory().unwrap();
        let id = register(&store, &metadata(), t0()).await.unwrap();
        assert!(id.starts_with("urn:uuid:"), "{id}");
        assert_eq!(
            registration(&store, &id, t0()).await.unwrap(),
            Some(metadata())
        );
        let other = format!("urn:uuid:{}", uuid::Uuid::new_v4());
        for unknown in [
            other.as_str(),
            "urn:uuid:not-a-uuid",
            "my-app",
            "https://app.example/id",
        ] {
            assert_eq!(
                registration(&store, unknown, t0()).await.unwrap(),
                None,
                "{unknown}"
            );
        }
    }

    #[tokio::test]
    async fn an_unapproved_registration_expires_after_24_hours() {
        let store = OxigraphStore::in_memory().unwrap();
        let id = register(&store, &metadata(), t0()).await.unwrap();
        let almost = t0() + UNAPPROVED_LIFETIME - Duration::from_secs(1);
        assert!(registration(&store, &id, almost).await.unwrap().is_some());
        let later = t0() + Duration::from_secs(25 * 60 * 60);
        assert_eq!(registration(&store, &id, later).await.unwrap(), None);
        sweep_registrations(&store, later).await.unwrap();
        assert!(!store
            .ask(&format!("ASK {{ GRAPH <{GRAPH}> {{ ?s ?p ?o }} }}"))
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn an_approved_registration_persists_and_a_revoked_one_expires_a_day_after_revocation() {
        let store = OxigraphStore::in_memory().unwrap();
        let id = register(&store, &metadata(), t0()).await.unwrap();
        approve(&store, &id, t0()).await.unwrap();
        let month = t0() + Duration::from_secs(30 * 24 * 60 * 60);
        sweep_registrations(&store, month).await.unwrap();
        assert!(registration(&store, &id, month).await.unwrap().is_some());

        revoke(&store, &id, month).await.unwrap();
        assert!(registration(&store, &id, month + Duration::from_secs(60))
            .await
            .unwrap()
            .is_some());
        assert_eq!(
            registration(&store, &id, month + UNAPPROVED_LIFETIME)
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn the_101st_unapproved_registration_evicts_the_oldest() {
        let store = OxigraphStore::in_memory().unwrap();
        let approved = register(&store, &metadata(), t0()).await.unwrap();
        approve(&store, &approved, t0()).await.unwrap();
        let mut ids = Vec::new();
        for i in 0..MAX_UNAPPROVED as u64 {
            ids.push(
                register(&store, &metadata(), t0() + Duration::from_secs(i))
                    .await
                    .unwrap(),
            );
        }
        let at = t0() + Duration::from_secs(200);
        let newest = register(&store, &metadata(), at).await.unwrap();
        assert_eq!(
            registration(&store, &ids[0], at).await.unwrap(),
            None,
            "the oldest went"
        );
        assert!(registration(&store, &ids[1], at).await.unwrap().is_some());
        assert!(registration(&store, &newest, at).await.unwrap().is_some());
        assert!(
            registration(&store, &approved, at).await.unwrap().is_some(),
            "an approved one never counts"
        );
        assert_eq!(unapproved(&store).await.unwrap().len(), MAX_UNAPPROVED);
    }
}
