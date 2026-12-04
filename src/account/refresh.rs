//! Refresh tokens: one record in [`super::GRAPH`] per token the pod issued,
//! keyed on the token's SHA-256 hash, so a copy of the store yields no usable
//! token.
//!
//! Tokens form chains. A code exchange starts a chain; every refresh marks the
//! presented token rotated and adds its successor to the same chain. A rotated
//! token presented again is a stolen copy or a stolen original, and the pod
//! cannot tell which, so it deletes the whole chain. A chain ends
//! [`CHAIN_LIFETIME`] after it started, however often it rotated.

use std::time::{Duration, SystemTime};

use oxigraph::model::Term;
use sha2::Digest as _;

use crate::store::SparqlStore;

use super::consent::{APPROVAL, CLIENT_ID};
use super::session::{date_time_literal, parse_date_time, string_literal};
use super::{AccountError, GRAPH, RDF_TYPE};

/// A chain of refresh tokens ends this long after the code exchange that
/// started it.
pub const CHAIN_LIFETIME: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// The type every refresh token record carries.
pub(super) const REFRESH_TOKEN: &str = "urn:quadpod:account#RefreshToken";
const CHAIN: &str = "urn:quadpod:account#chain";
const JKT: &str = "urn:quadpod:account#jkt";
const SCOPE: &str = "urn:quadpod:account#scope";
const AUTH_TIME: &str = "urn:quadpod:account#authTime";
const CHAIN_START: &str = "urn:quadpod:account#chainStart";
const ROTATED: &str = "urn:quadpod:account#rotated";

const REFRESH_RECORD_PREFIX: &str = "urn:quadpod:account:refresh:";

/// What a refresh token stands for: the app it was issued to, the DPoP key it
/// is bound to, the scopes granted, the owner's sign-in time, and its chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshGrant {
    pub client_id: String,
    /// The RFC 7638 thumbprint of the key every refresh must prove.
    pub jkt: String,
    /// The granted scopes, space-separated.
    pub scope: String,
    pub auth_time: SystemTime,
    pub chain: String,
    pub chain_start: SystemTime,
}

impl RefreshGrant {
    /// The grant that starts a new chain at `now`.
    pub fn start(
        client_id: &str,
        jkt: &str,
        scope: &str,
        auth_time: SystemTime,
        now: SystemTime,
    ) -> Self {
        Self {
            client_id: client_id.to_owned(),
            jkt: jkt.to_owned(),
            scope: scope.to_owned(),
            auth_time,
            chain: uuid::Uuid::new_v4().to_string(),
            chain_start: now,
        }
    }
}

/// Serialises redemptions, so two concurrent ones of the same token cannot
/// both rotate it. Process-wide for the reason `super::REMOVAL` gives.
static REDEEMING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Store a new refresh token for `grant` and return it.
pub async fn issue_refresh(
    store: &dyn SparqlStore,
    grant: &RefreshGrant,
) -> Result<String, AccountError> {
    let token = super::random_token();
    store
        .update(&format!(
            "INSERT DATA {{ GRAPH <{GRAPH}> {{ {} }} }}",
            record(&token, grant)
        ))
        .await?;
    Ok(token)
}

/// Redeem `token` at `now`. A live token whose grant `accept` agrees to, and
/// whose client the owner still approves, is rotated: the result is its grant
/// and the successor token. A token `accept` refuses stays valid. Every other
/// outcome is `None`, and a rotated token or an expired chain also deletes
/// every token of its chain.
pub async fn redeem_refresh(
    store: &dyn SparqlStore,
    token: &str,
    now: SystemTime,
    accept: impl FnOnce(&RefreshGrant) -> bool,
) -> Result<Option<(RefreshGrant, String)>, AccountError> {
    let _redeeming = REDEEMING.lock().await;
    let subject = subject(token);
    let solutions = store
        .query_solutions(&format!(
            "SELECT ?client ?jkt ?scope ?authTime ?chain ?chainStart ?rotated ?approved WHERE {{ GRAPH <{GRAPH}> {{ \
               <{subject}> <{RDF_TYPE}> <{REFRESH_TOKEN}> ; <{CLIENT_ID}> ?client ; <{JKT}> ?jkt ; \
                 <{SCOPE}> ?scope ; <{AUTH_TIME}> ?authTime ; <{CHAIN}> ?chain ; <{CHAIN_START}> ?chainStart . \
               BIND (EXISTS {{ <{subject}> <{ROTATED}> ?r }} AS ?rotated) \
               BIND (EXISTS {{ ?a <{RDF_TYPE}> <{APPROVAL}> ; <{CLIENT_ID}> ?client }} AS ?approved) \
             }} }}"
        ))
        .await?;
    let Some(s) = solutions.first() else {
        return Ok(None);
    };
    let text = |var: &str| match s.get(var) {
        Some(Term::Literal(l)) => Ok(l.value().to_owned()),
        other => Err(AccountError::Malformed(format!(
            "refresh token {var} is not a literal: {other:?}"
        ))),
    };
    let time = |var: &str| {
        parse_date_time(&text(var)?)
            .ok_or_else(|| AccountError::Malformed(format!("refresh token {var} is not a time")))
    };
    let grant = RefreshGrant {
        client_id: text("client")?,
        jkt: text("jkt")?,
        scope: text("scope")?,
        auth_time: time("authTime")?,
        chain: text("chain")?,
        chain_start: time("chainStart")?,
    };
    let expired = now.duration_since(grant.chain_start).unwrap_or_default() >= CHAIN_LIFETIME;
    if text("rotated")? == "true" || expired {
        delete_chain(store, &grant.chain).await?;
        return Ok(None);
    }
    if text("approved")? != "true" || !accept(&grant) {
        return Ok(None);
    }
    let successor = super::random_token();
    store
        .update(&format!(
            "INSERT DATA {{ GRAPH <{GRAPH}> {{ <{subject}> <{ROTATED}> {at} . {next} }} }}",
            at = date_time_literal(now),
            next = record(&successor, &grant),
        ))
        .await?;
    Ok(Some((grant, successor)))
}

/// Delete every refresh token of the chain `chain`.
pub async fn delete_chain(store: &dyn SparqlStore, chain: &str) -> Result<(), AccountError> {
    let chain = string_literal(chain);
    store
        .update(&format!(
            "DELETE {{ GRAPH <{GRAPH}> {{ ?s ?p ?o }} }} WHERE {{ GRAPH <{GRAPH}> {{ \
               ?s <{RDF_TYPE}> <{REFRESH_TOKEN}> ; <{CHAIN}> {chain} . ?s ?p ?o \
             }} }}"
        ))
        .await?;
    Ok(())
}

/// Delete every refresh token issued to `client_id`.
pub async fn delete_refresh_tokens(
    store: &dyn SparqlStore,
    client_id: &str,
) -> Result<(), AccountError> {
    store
        .update(&delete_refresh_tokens_update(client_id))
        .await?;
    Ok(())
}

/// The update [`delete_refresh_tokens`] runs, for callers that combine it
/// with another one.
pub(super) fn delete_refresh_tokens_update(client_id: &str) -> String {
    let id = string_literal(client_id);
    format!(
        "DELETE {{ GRAPH <{GRAPH}> {{ ?s ?p ?o }} }} WHERE {{ GRAPH <{GRAPH}> {{ \
           ?s <{RDF_TYPE}> <{REFRESH_TOKEN}> ; <{CLIENT_ID}> {id} . ?s ?p ?o \
         }} }}"
    )
}

/// Delete every refresh token whose chain has ended at `now`.
pub async fn sweep_refresh_tokens(
    store: &dyn SparqlStore,
    now: SystemTime,
) -> Result<(), AccountError> {
    let cutoff = date_time_literal(now - CHAIN_LIFETIME);
    store
        .update(&format!(
            "DELETE {{ GRAPH <{GRAPH}> {{ ?s ?p ?o }} }} WHERE {{ GRAPH <{GRAPH}> {{ \
               ?s <{RDF_TYPE}> <{REFRESH_TOKEN}> ; <{CHAIN_START}> ?start . \
               FILTER (?start <= {cutoff}) ?s ?p ?o \
             }} }}"
        ))
        .await?;
    Ok(())
}

/// The triples of the record for `token` and `grant`.
fn record(token: &str, grant: &RefreshGrant) -> String {
    format!(
        "<{subject}> <{RDF_TYPE}> <{REFRESH_TOKEN}> ; <{CLIENT_ID}> {client} ; <{JKT}> {jkt} ; \
           <{SCOPE}> {scope} ; <{AUTH_TIME}> {auth_time} ; <{CHAIN}> {chain} ; <{CHAIN_START}> {chain_start} .",
        subject = subject(token),
        client = string_literal(&grant.client_id),
        jkt = string_literal(&grant.jkt),
        scope = string_literal(&grant.scope),
        auth_time = date_time_literal(grant.auth_time),
        chain = string_literal(&grant.chain),
        chain_start = date_time_literal(grant.chain_start),
    )
}

/// The subject of the record for `token`. The hash keeps the token out of the
/// store and makes every string a valid subject.
fn subject(token: &str) -> String {
    format!(
        "{REFRESH_RECORD_PREFIX}{}",
        hex::encode(sha2::Sha256::digest(token.as_bytes()))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::{approve, revoke};
    use crate::store::OxigraphStore;

    const APP: &str = "https://app.example/id";

    fn t0() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    async fn approved_store() -> OxigraphStore {
        let store = OxigraphStore::in_memory().unwrap();
        approve(&store, APP, t0()).await.unwrap();
        store
    }

    fn grant() -> RefreshGrant {
        RefreshGrant::start(APP, "key-a", "openid webid offline_access", t0(), t0())
    }

    #[tokio::test]
    async fn the_store_holds_the_hash_and_never_the_token() {
        let store = approved_store().await;
        let token = issue_refresh(&store, &grant()).await.unwrap();
        let dump = store
            .query_solutions(&format!(
                "SELECT ?s ?o WHERE {{ GRAPH <{GRAPH}> {{ ?s ?p ?o }} }}"
            ))
            .await
            .unwrap();
        let text = format!("{dump:?}");
        assert!(!text.contains(&token), "{text}");
        assert!(text.contains(&hex::encode(sha2::Sha256::digest(token.as_bytes()))));
    }

    #[tokio::test]
    async fn rotation_replaces_the_token_and_keeps_the_grant() {
        let store = approved_store().await;
        let r1 = issue_refresh(&store, &grant()).await.unwrap();
        let (g, r2) = redeem_refresh(&store, &r1, t0(), |_| true)
            .await
            .unwrap()
            .expect("rotates");
        assert_eq!(g, grant_with_chain(&g.chain));
        assert_ne!(r1, r2);
        assert!(redeem_refresh(&store, &r2, t0(), |_| true)
            .await
            .unwrap()
            .is_some());
    }

    fn grant_with_chain(chain: &str) -> RefreshGrant {
        RefreshGrant {
            chain: chain.to_owned(),
            ..grant()
        }
    }

    #[tokio::test]
    async fn a_rotated_token_presented_again_ends_the_whole_chain() {
        let store = approved_store().await;
        let r1 = issue_refresh(&store, &grant()).await.unwrap();
        let (_, r2) = redeem_refresh(&store, &r1, t0(), |_| true)
            .await
            .unwrap()
            .unwrap();
        assert!(redeem_refresh(&store, &r1, t0(), |_| true)
            .await
            .unwrap()
            .is_none());
        assert!(
            redeem_refresh(&store, &r2, t0(), |_| true)
                .await
                .unwrap()
                .is_none(),
            "the successor went too"
        );
    }

    #[tokio::test]
    async fn a_refused_token_stays_valid() {
        let store = approved_store().await;
        let r1 = issue_refresh(&store, &grant()).await.unwrap();
        assert!(redeem_refresh(&store, &r1, t0(), |g| g.jkt == "key-b")
            .await
            .unwrap()
            .is_none());
        assert!(redeem_refresh(&store, &r1, t0(), |g| g.jkt == "key-a")
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn a_chain_ends_30_days_after_it_started() {
        let store = approved_store().await;
        let mut token = issue_refresh(&store, &grant()).await.unwrap();
        for day in 1..30u64 {
            let at = t0() + Duration::from_secs(day * 24 * 60 * 60);
            token = redeem_refresh(&store, &token, at, |_| true)
                .await
                .unwrap()
                .expect("within the chain")
                .1;
        }
        let day_31 = t0() + Duration::from_secs(31 * 24 * 60 * 60);
        assert!(redeem_refresh(&store, &token, day_31, |_| true)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn a_token_of_a_revoked_app_is_refused() {
        let store = approved_store().await;
        let r1 = issue_refresh(&store, &grant()).await.unwrap();
        revoke(&store, APP, t0()).await.unwrap();
        assert!(redeem_refresh(&store, &r1, t0(), |_| true)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn the_sweep_deletes_ended_chains_only() {
        let store = approved_store().await;
        let old = issue_refresh(&store, &grant()).await.unwrap();
        let young = issue_refresh(
            &store,
            &RefreshGrant::start(APP, "key-a", "openid", t0(), t0() + CHAIN_LIFETIME),
        )
        .await
        .unwrap();
        sweep_refresh_tokens(&store, t0() + CHAIN_LIFETIME)
            .await
            .unwrap();
        let at = t0() + CHAIN_LIFETIME;
        assert!(redeem_refresh(&store, &old, at, |_| true)
            .await
            .unwrap()
            .is_none());
        assert!(redeem_refresh(&store, &young, at, |_| true)
            .await
            .unwrap()
            .is_some());
    }
}
