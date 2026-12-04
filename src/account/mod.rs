//! The owner's account: credentials, sessions and app approvals.
//!
//! Every account record is a triple in one named graph, [`GRAPH`], and this
//! module is the only place that names that graph or queries it. The graph
//! belongs to the `urn:quadpod:` namespace, which no request path resolves to
//! (`crate::space`), so no LDP request reads or writes an account record,
//! whatever rights its agent holds.

/// The named graph that holds every account record.
pub const GRAPH: &str = "urn:quadpod:account";

/// A fresh secret token: 256 bits from the operating system's CSPRNG,
/// encoded as unpadded base64url so it fits a cookie, a form field and a
/// URL without escaping.
///
/// # Panics
///
/// When the operating system cannot supply random bytes. No token is safe
/// to hand out then, and no request can be answered without one.
pub fn random_token() -> String {
    use base64::Engine as _;
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("the operating system supplies random bytes");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

mod consent;
mod passkey;
mod password;
mod refresh;
mod registration;
mod reset;
mod session;
mod setup;

pub use consent::{approvals, approve, is_approved, revoke, Approval};
#[cfg(test)]
pub(crate) use passkey::test_passkey;
pub use passkey::{add_passkey, passkeys, remove_passkey, update_passkey, PasskeyRecord};
pub use password::{
    check_password, has_password, remove_password, set_password, verify_password, PasswordError,
};
pub use refresh::{
    delete_chain, delete_refresh_tokens, issue_refresh, redeem_refresh, sweep_refresh_tokens,
    RefreshGrant, CHAIN_LIFETIME,
};
pub use registration::{
    register, registration, sweep_registrations, MAX_UNAPPROVED, REGISTERED_CLIENT_PREFIX,
    UNAPPROVED_LIFETIME,
};
pub use reset::{reset, reset_store, ResetError, ResetReport};
pub use session::{
    create_session, end_session, session, sessions, sweep_sessions, NewSession, SessionRecord,
    SignedIn, ABSOLUTE as SESSION_ABSOLUTE, FRESH,
};
pub use setup::{Setup, SetupError, SetupRefusal};

use crate::store::{SparqlStore, StoreError};

/// The account vocabulary. Each term is an IRI in [`GRAPH`]'s own namespace, so
/// no resource on the pod can use one by accident.
const RDF_TYPE: &str = crate::container::RDF_TYPE;
const PASSWORD: &str = "urn:quadpod:account#Password";
const PHC: &str = "urn:quadpod:account#phc";
const PASSKEY: &str = "urn:quadpod:account#Passkey";
const WEBAUTHN_CREDENTIAL: &str = "urn:quadpod:account#webauthnCredential";
const LABEL: &str = "urn:quadpod:account#label";
const CREATED: &str = "urn:quadpod:account#created";
/// The type every session record carries. `reset` deletes every record of
/// this type.
const SESSION: &str = "urn:quadpod:account#Session";

/// The subject of the password record. The account holds at most one
/// password, so the subject is fixed.
const PASSWORD_RECORD: &str = "urn:quadpod:account:password";

/// The prefix of a passkey record's subject; the record ID completes it.
const PASSKEY_RECORD_PREFIX: &str = "urn:quadpod:account:passkey:";

/// The types a credential record carries, as a SPARQL `VALUES` body.
const CREDENTIAL_TYPES: &str = "<urn:quadpod:account#Password> <urn:quadpod:account#Passkey>";

/// Why an account operation failed.
#[derive(Debug, thiserror::Error)]
pub enum AccountError {
    #[error(transparent)]
    Password(#[from] PasswordError),
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Hashing or verifying did not complete. Carries the reason, never the
    /// password.
    #[error("password hashing failed: {0}")]
    Hashing(String),
    /// A stored record does not have the shape this module writes.
    #[error("malformed account record: {0}")]
    Malformed(String),
    /// The credential to remove does not exist.
    #[error("no such credential")]
    NoSuchCredential,
    /// The credential to remove is the account's only one.
    #[error("the account's last credential cannot be removed")]
    LastCredential,
    /// A client ID to approve is no absolute IRI.
    #[error("a client ID is an absolute IRI, got {0:?}")]
    ClientId(String),
}

/// Whether the account holds any credential, a password or a passkey.
pub async fn has_credential(store: &dyn SparqlStore) -> Result<bool, AccountError> {
    Ok(store
        .ask(&format!(
            "ASK {{ GRAPH <{GRAPH}> {{ ?s <{RDF_TYPE}> ?t VALUES ?t {{ {CREDENTIAL_TYPES} }} }} }}"
        ))
        .await?)
}

/// Serialises every credential removal, so two removals cannot both see the
/// other's credential and leave the account with none. A process-wide lock
/// covers the whole store because one process holds a store at a time
/// (`docs/decisions.md`, ADR-7). Its ceiling: removals on different stores
/// in one process, which only tests have, wait for each other too.
static REMOVAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Delete the credential record `subject`, unless it is the account's last
/// credential.
async fn remove_credential(store: &dyn SparqlStore, subject: &str) -> Result<(), AccountError> {
    let _removal = REMOVAL.lock().await;
    let exists = store
        .ask(&format!(
            "ASK {{ GRAPH <{GRAPH}> {{ <{subject}> <{RDF_TYPE}> ?t VALUES ?t {{ {CREDENTIAL_TYPES} }} }} }}"
        ))
        .await?;
    if !exists {
        return Err(AccountError::NoSuchCredential);
    }
    let another = store
        .ask(&format!(
            "ASK {{ GRAPH <{GRAPH}> {{ ?s <{RDF_TYPE}> ?t VALUES ?t {{ {CREDENTIAL_TYPES} }} \
             FILTER (?s != <{subject}>) }} }}"
        ))
        .await?;
    if !another {
        return Err(AccountError::LastCredential);
    }
    store
        .update(&format!(
            "DELETE WHERE {{ GRAPH <{GRAPH}> {{ <{subject}> ?p ?o }} }}"
        ))
        .await?;
    Ok(())
}
