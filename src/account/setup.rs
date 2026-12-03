//! The setup token: how the first credential comes into existence.
//!
//! A start that finds no credential in the store generates a token, keeps it
//! in this process's memory only and logs the setup URL that carries it. The
//! token is valid for [`LIFETIME`] after the start and is never written to
//! the store or a file; the next start replaces it.

use std::time::{Duration, SystemTime};

use crate::store::SparqlStore;

use super::AccountError;

/// How long a setup token stays valid after the start that generated it.
pub const LIFETIME: Duration = Duration::from_secs(60 * 60);

/// The setup state of one running pod.
pub struct Setup {
    state: tokio::sync::Mutex<State>,
}

#[expect(dead_code, reason = "no page checks the token yet")]
enum State {
    /// No setup is possible: the account existed at start, or setup
    /// completed.
    Closed,
    /// Setup accepts `token` until `expires`.
    Open { token: String, expires: SystemTime },
}

impl Setup {
    /// The setup for a start at `now`: open with a fresh token when `store`
    /// holds no credential, closed otherwise. An open setup logs its URL,
    /// `<base>.account/setup?token=…`, once at `WARN`, so a default-level
    /// subscriber shows it. `base` is the pod's base URI, ending in `/`.
    pub async fn at_start(store: &dyn SparqlStore, base: &str, now: SystemTime) -> Result<Self, AccountError> {
        if super::has_credential(store).await? {
            return Ok(Self::closed());
        }
        let token = super::random_token();
        tracing::warn!(
            "no account exists yet; create it within {} minutes at {base}.account/setup?token={token}",
            LIFETIME.as_secs() / 60,
        );
        Ok(Self::open(token, now + LIFETIME))
    }

    /// A setup that accepts nothing.
    pub fn closed() -> Self {
        Self { state: tokio::sync::Mutex::new(State::Closed) }
    }

    /// A setup that accepts `token` until `expires`.
    pub(crate) fn open(token: String, expires: SystemTime) -> Self {
        Self { state: tokio::sync::Mutex::new(State::Open { token, expires }) }
    }

    /// Whether this setup still holds a token, expired or not.
    pub async fn is_open(&self) -> bool {
        matches!(*self.state.lock().await, State::Open { .. })
    }
}
