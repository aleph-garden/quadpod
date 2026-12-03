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

mod password;

pub use password::{check_password, has_password, set_password, verify_password, PasswordError};

use crate::store::StoreError;

/// The account vocabulary. Each term is an IRI in [`GRAPH`]'s own namespace, so
/// no resource on the pod can use one by accident.
const RDF_TYPE: &str = crate::container::RDF_TYPE;
const PASSWORD: &str = "urn:quadpod:account#Password";
const PHC: &str = "urn:quadpod:account#phc";

/// The subject of the password record. The account holds at most one
/// password, so the subject is fixed.
const PASSWORD_RECORD: &str = "urn:quadpod:account:password";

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
}
