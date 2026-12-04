//! The owner's password: the length rule, the Argon2id hash, and the one
//! record in [`super::GRAPH`] that holds it.

use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};

use crate::sparql;
use crate::store::SparqlStore;

use super::{AccountError, GRAPH, PASSWORD, PASSWORD_RECORD, PHC, RDF_TYPE};

/// Why a password was refused. Each variant names the bound it failed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PasswordError {
    #[error("a password needs at least {min} characters")]
    TooShort { min: usize },
    #[error("a password holds at most {max} characters")]
    TooLong { max: usize },
}

/// The shortest password accepted, in Unicode code points.
const MIN_LEN: usize = 15;
/// The longest password accepted, in Unicode code points. The bound caps
/// the input one request can hand the hasher.
const MAX_LEN: usize = 128;

/// Check `password` against the password rule: 15 to 128 Unicode code
/// points. There is no other rule.
pub fn check_password(password: &str) -> Result<(), PasswordError> {
    let len = password.chars().count();
    if len < MIN_LEN {
        return Err(PasswordError::TooShort { min: MIN_LEN });
    }
    if len > MAX_LEN {
        return Err(PasswordError::TooLong { max: MAX_LEN });
    }
    Ok(())
}

/// Argon2id with the OWASP baseline: 19 MiB of memory, 2 iterations, 1 lane.
/// The PHC string records the parameters, so a hash made with other
/// parameters still verifies.
fn hasher() -> Argon2<'static> {
    let params = Params::new(19 * 1024, 2, 1, None).expect("the OWASP baseline is valid");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Set the account's password, replacing the one it held. The store keeps
/// the PHC string of an Argon2id hash with a fresh random salt. A password
/// that breaks [`check_password`] stores nothing.
pub async fn set_password(store: &dyn SparqlStore, password: &str) -> Result<(), AccountError> {
    check_password(password)?;
    let password = password.to_owned();
    // One hash takes tens of milliseconds of CPU, which belongs on the
    // blocking pool and not on a runtime worker.
    let phc = tokio::task::spawn_blocking(move || {
        hasher()
            .hash_password(password.as_bytes())
            .map(|h| h.to_string())
            .map_err(|e| AccountError::Hashing(e.to_string()))
    })
    .await
    .map_err(|e| AccountError::Hashing(e.to_string()))??;
    let phc = sparql::Literal::new(&oxigraph::model::Literal::new_simple_literal(phc));
    store
        .update(&format!(
            "DELETE WHERE {{ GRAPH <{GRAPH}> {{ <{PASSWORD_RECORD}> ?p ?o }} }}; \
             INSERT DATA {{ GRAPH <{GRAPH}> {{ \
               <{PASSWORD_RECORD}> <{RDF_TYPE}> <{PASSWORD}> ; <{PHC}> {phc} \
             }} }}"
        ))
        .await?;
    Ok(())
}

/// Whether `password` is the account's password. `false` when the account
/// holds no password.
pub async fn verify_password(
    store: &dyn SparqlStore,
    password: &str,
) -> Result<bool, AccountError> {
    let Some(phc) = stored_phc(store).await? else {
        return Ok(false);
    };
    let password = password.to_owned();
    tokio::task::spawn_blocking(move || {
        let hash = PasswordHash::new(&phc).map_err(|e| AccountError::Malformed(e.to_string()))?;
        match hasher().verify_password(password.as_bytes(), &hash) {
            Ok(()) => Ok(true),
            Err(argon2::password_hash::Error::PasswordInvalid) => Ok(false),
            Err(e) => Err(AccountError::Hashing(e.to_string())),
        }
    })
    .await
    .map_err(|e| AccountError::Hashing(e.to_string()))?
}

/// Remove the account's password. Refused with
/// [`AccountError::LastCredential`] when the account holds no passkey, and
/// with [`AccountError::NoSuchCredential`] when it holds no password.
pub async fn remove_password(store: &dyn SparqlStore) -> Result<(), AccountError> {
    super::remove_credential(store, PASSWORD_RECORD).await
}

/// Whether the account holds a password.
pub async fn has_password(store: &dyn SparqlStore) -> Result<bool, AccountError> {
    Ok(store
        .ask(&format!(
            "ASK {{ GRAPH <{GRAPH}> {{ <{PASSWORD_RECORD}> <{RDF_TYPE}> <{PASSWORD}> }} }}"
        ))
        .await?)
}

/// The stored PHC string, if the account holds a password.
async fn stored_phc(store: &dyn SparqlStore) -> Result<Option<String>, AccountError> {
    let solutions = store
        .query_solutions(&format!(
            "SELECT ?phc WHERE {{ GRAPH <{GRAPH}> {{ <{PASSWORD_RECORD}> <{PHC}> ?phc }} }}"
        ))
        .await?;
    match solutions.first().and_then(|s| s.get("phc")) {
        None => Ok(None),
        Some(oxigraph::model::Term::Literal(l)) => Ok(Some(l.value().to_owned())),
        Some(other) => Err(AccountError::Malformed(format!(
            "password hash is not a literal: {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::OxigraphStore;

    fn of_len(n: usize) -> String {
        "a".repeat(n)
    }

    #[test]
    fn fourteen_characters_are_refused_naming_the_minimum() {
        let err = check_password(&of_len(14)).unwrap_err();
        assert_eq!(err, PasswordError::TooShort { min: 15 });
        assert!(err.to_string().contains("15"), "{err}");
    }

    #[test]
    fn fifteen_and_128_characters_are_accepted() {
        assert_eq!(check_password(&of_len(15)), Ok(()));
        assert_eq!(check_password(&of_len(128)), Ok(()));
    }

    #[test]
    fn one_hundred_twenty_nine_characters_are_refused_naming_the_maximum() {
        let err = check_password(&of_len(129)).unwrap_err();
        assert_eq!(err, PasswordError::TooLong { max: 128 });
        assert!(err.to_string().contains("128"), "{err}");
    }

    // The bounds count code points: fifteen two-byte characters are thirty
    // bytes and still a fifteen-character password, and 128 four-byte
    // characters are 512 bytes and still within the maximum.
    #[test]
    fn length_counts_code_points_not_bytes() {
        let short = "ü".repeat(14);
        assert_eq!(short.len(), 28);
        assert_eq!(
            check_password(&short),
            Err(PasswordError::TooShort { min: 15 })
        );
        assert_eq!(check_password(&"ü".repeat(15)), Ok(()));
        assert_eq!(check_password(&"🔑".repeat(128)), Ok(()));
        assert_eq!(
            check_password(&"🔑".repeat(129)),
            Err(PasswordError::TooLong { max: 128 })
        );
    }

    #[test]
    fn a_passphrase_of_lowercase_words_is_accepted() {
        let phrase = "correct horse battery staple on the moon";
        assert_eq!(phrase.chars().count(), 40);
        assert_eq!(check_password(phrase), Ok(()));
    }

    /// Every literal in the account graph.
    async fn stored_literals(store: &dyn SparqlStore) -> Vec<String> {
        store
            .query_solutions(&format!(
                "SELECT ?o WHERE {{ GRAPH <{}> {{ ?s ?p ?o FILTER isLiteral(?o) }} }}",
                super::super::GRAPH
            ))
            .await
            .unwrap()
            .iter()
            .map(|s| match s.get("o") {
                Some(oxigraph::model::Term::Literal(l)) => l.value().to_owned(),
                other => panic!("not a literal: {other:?}"),
            })
            .collect()
    }

    #[tokio::test]
    async fn the_store_holds_an_argon2id_hash_and_never_the_password() {
        let store = OxigraphStore::in_memory().unwrap();
        let password = "the quick brown fox jumps";
        set_password(&store, password).await.unwrap();
        let literals = stored_literals(&store).await;
        assert_eq!(literals.len(), 1, "{literals:?}");
        let phc = &literals[0];
        assert!(phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{phc}");
        assert!(!phc.contains(password));
        let dump = store
            .query_solutions("SELECT ?g ?s ?p ?o WHERE { GRAPH ?g { ?s ?p ?o } }")
            .await
            .unwrap();
        assert!(
            !format!("{dump:?}").contains(password),
            "the password reached the store"
        );
    }

    #[tokio::test]
    async fn verify_accepts_the_right_password_and_refuses_a_wrong_one() {
        let store = OxigraphStore::in_memory().unwrap();
        assert!(!has_password(&store).await.unwrap());
        assert!(!verify_password(&store, "no password is set at all")
            .await
            .unwrap());
        set_password(&store, "the quick brown fox jumps")
            .await
            .unwrap();
        assert!(has_password(&store).await.unwrap());
        assert!(verify_password(&store, "the quick brown fox jumps")
            .await
            .unwrap());
        assert!(!verify_password(&store, "the quick brown fox jumped")
            .await
            .unwrap());
    }

    // At most one password: setting a second replaces the first.
    #[tokio::test]
    async fn setting_a_password_replaces_the_previous_one() {
        let store = OxigraphStore::in_memory().unwrap();
        set_password(&store, "the first password here")
            .await
            .unwrap();
        set_password(&store, "the second password here")
            .await
            .unwrap();
        assert_eq!(stored_literals(&store).await.len(), 1);
        assert!(!verify_password(&store, "the first password here")
            .await
            .unwrap());
        assert!(verify_password(&store, "the second password here")
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn setting_a_password_that_breaks_the_rule_stores_nothing() {
        let store = OxigraphStore::in_memory().unwrap();
        let err = set_password(&store, "too short").await.unwrap_err();
        assert!(
            matches!(
                err,
                AccountError::Password(PasswordError::TooShort { min: 15 })
            ),
            "{err}"
        );
        assert!(stored_literals(&store).await.is_empty());
    }
}
