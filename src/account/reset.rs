//! `quadpod owner reset`: delete every credential and every session from
//! the store the pod uses, while the pod is stopped.

use oxigraph::model::Term;

use crate::store::{OxigraphStore, SparqlStore, StoreError};

use super::{AccountError, GRAPH, PASSKEY, PASSWORD, RDF_TYPE, SESSION};

/// What a reset deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResetReport {
    pub passwords: usize,
    pub passkeys: usize,
    pub sessions: usize,
}

/// Why a reset changed nothing.
#[derive(Debug, thiserror::Error)]
pub enum ResetError {
    #[error("nothing to reset in a memory store")]
    MemoryStore,
    #[error("the pod is running on this store; stop it first")]
    Running,
    #[error("--rdf-store: expected `rocksdb:<dir>`, got `{0}`")]
    UnknownStore(String),
    #[error("--rdf-store rocksdb: {0}")]
    Open(StoreError),
    #[error(transparent)]
    Account(#[from] AccountError),
}

/// Open the store `rdf_store` names, in `--rdf-store`'s syntax, and
/// [`reset`] it. Refused for a memory store, which a new process opens
/// empty, and for a directory another process holds, which it leaves
/// unchanged. RocksDB's lock on the directory decides which process
/// holds it, so a reset cannot run beside the pod.
pub async fn reset_store(rdf_store: &str) -> Result<ResetReport, ResetError> {
    let spec = rdf_store.trim();
    if spec == "memory" {
        return Err(ResetError::MemoryStore);
    }
    let dir = spec
        .strip_prefix("rocksdb:")
        .ok_or_else(|| ResetError::UnknownStore(spec.to_owned()))?;
    let store = OxigraphStore::open(std::path::Path::new(dir)).map_err(|e| match e {
        StoreError::Locked(_) => ResetError::Running,
        other => ResetError::Open(other),
    })?;
    Ok(reset(&store).await?)
}

/// Delete every credential and every session record, in one update.
/// Every other account record, such as an app approval, stays.
pub async fn reset(store: &dyn SparqlStore) -> Result<ResetReport, AccountError> {
    let types = format!("<{PASSWORD}> <{PASSKEY}> <{SESSION}>");
    let counts = store
        .query_solutions(&format!(
            "SELECT ?t (COUNT(DISTINCT ?s) AS ?n) WHERE {{ GRAPH <{GRAPH}> {{ \
               ?s <{RDF_TYPE}> ?t VALUES ?t {{ {types} }} \
             }} }} GROUP BY ?t"
        ))
        .await?;
    let mut report = ResetReport { passwords: 0, passkeys: 0, sessions: 0 };
    for s in &counts {
        let n = match s.get("n") {
            Some(Term::Literal(l)) => l.value().parse::<usize>().ok(),
            _ => None,
        }
        .ok_or_else(|| AccountError::Malformed("record count is not a number".into()))?;
        match s.get("t") {
            Some(Term::NamedNode(t)) if t.as_str() == PASSWORD => report.passwords = n,
            Some(Term::NamedNode(t)) if t.as_str() == PASSKEY => report.passkeys = n,
            Some(Term::NamedNode(t)) if t.as_str() == SESSION => report.sessions = n,
            other => return Err(AccountError::Malformed(format!("unexpected record type {other:?}"))),
        }
    }
    store
        .update(&format!(
            "DELETE {{ GRAPH <{GRAPH}> {{ ?s ?p ?o }} }} WHERE {{ GRAPH <{GRAPH}> {{ \
               ?s <{RDF_TYPE}> ?t VALUES ?t {{ {types} }} ?s ?p ?o \
             }} }}"
        ))
        .await?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::{add_passkey, has_credential, set_password, test_passkey, GRAPH, RDF_TYPE};

    fn temp_dir() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("quadpod-reset-{}", uuid::Uuid::new_v4()))
    }

    /// A record of a kind `reset` leaves alone, standing for an app
    /// approval.
    const KEPT: &str = "urn:quadpod:account:kept";

    /// A store holding a password, two passkeys, one session and one record
    /// of another kind.
    async fn populate(store: &dyn SparqlStore) {
        set_password(store, "the quick brown fox jumps").await.unwrap();
        add_passkey(store, "a", &test_passkey(1)).await.unwrap();
        add_passkey(store, "b", &test_passkey(2)).await.unwrap();
        store
            .update(&format!(
                "INSERT DATA {{ GRAPH <{GRAPH}> {{ \
                   <urn:quadpod:account:session:1> <{RDF_TYPE}> <{}> . \
                   <urn:quadpod:account:session:1> <urn:quadpod:account#lastUse> \"x\" . \
                   <{KEPT}> <{RDF_TYPE}> <urn:quadpod:account#Kept> \
                 }} }}",
                super::super::SESSION,
            ))
            .await
            .unwrap();
    }

    async fn triples_in_graph(store: &dyn SparqlStore) -> usize {
        store
            .query_solutions(&format!("SELECT * WHERE {{ GRAPH <{GRAPH}> {{ ?s ?p ?o }} }}"))
            .await
            .unwrap()
            .len()
    }

    #[tokio::test]
    async fn reset_deletes_credentials_and_sessions_and_keeps_the_rest() {
        let store = OxigraphStore::in_memory().unwrap();
        populate(&store).await;
        let report = reset(&store).await.unwrap();
        assert_eq!(report, ResetReport { passwords: 1, passkeys: 2, sessions: 1 });
        assert!(!has_credential(&store).await.unwrap());
        let left = store
            .query_solutions(&format!("SELECT ?s WHERE {{ GRAPH <{GRAPH}> {{ ?s ?p ?o }} }}"))
            .await
            .unwrap();
        let left: Vec<String> = left.iter().map(|s| s.get("s").unwrap().to_string()).collect();
        assert_eq!(left, [format!("<{KEPT}>")], "only the other record stays");
    }

    #[tokio::test]
    async fn a_reset_of_a_stopped_rocksdb_store_leaves_no_credential() {
        let dir = temp_dir();
        {
            let store = OxigraphStore::open(&dir).unwrap();
            populate(&store).await;
        }
        let report = reset_store(&format!("rocksdb:{}", dir.display())).await.unwrap();
        assert_eq!(report, ResetReport { passwords: 1, passkeys: 2, sessions: 1 });
        let store = OxigraphStore::open(&dir).unwrap();
        assert!(!has_credential(&store).await.unwrap());
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn a_reset_while_the_store_is_held_refuses_and_changes_nothing() {
        let dir = temp_dir();
        let held = OxigraphStore::open(&dir).unwrap();
        populate(&held).await;
        let before = triples_in_graph(&held).await;

        let err = reset_store(&format!("rocksdb:{}", dir.display())).await.unwrap_err();
        assert!(matches!(err, ResetError::Running), "{err}");
        assert_eq!(err.to_string(), "the pod is running on this store; stop it first");

        assert_eq!(triples_in_graph(&held).await, before, "the store is unchanged");
        drop(held);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn a_memory_store_is_refused() {
        let err = reset_store("memory").await.unwrap_err();
        assert!(matches!(err, ResetError::MemoryStore), "{err}");
        assert_eq!(err.to_string(), "nothing to reset in a memory store");
    }

    #[tokio::test]
    async fn an_unknown_store_spec_is_refused() {
        let err = reset_store("http://oxigraph:7878/").await.unwrap_err();
        assert!(matches!(err, ResetError::UnknownStore(_)), "{err}");
    }
}
