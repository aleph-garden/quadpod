//! The setup token: how the first credential comes into existence.
//!
//! A start that finds no credential in the store generates a token, keeps it
//! in this process's memory only and logs the setup URL that carries it. The
//! token is valid for [`LIFETIME`] after the start and is never written to
//! the store or a file; the next start replaces it.

use std::time::{Duration, SystemTime};

use subtle::ConstantTimeEq;

use crate::store::SparqlStore;

use super::{AccountError, PasswordError};

/// How long a setup token stays valid after the start that generated it.
pub const LIFETIME: Duration = Duration::from_secs(60 * 60);

/// Why the setup page refuses a token. Each variant's message tells the
/// owner what to do next.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SetupRefusal {
    #[error("This page needs the setup URL from the pod's log.")]
    Missing,
    #[error("Setup is complete. Sign in instead.")]
    Closed,
    #[error("This setup link is not valid. Use the setup URL from the pod's most recent start.")]
    Invalid,
    #[error("This setup link has expired. Restart the pod to log a new one.")]
    Expired,
}

/// Why completing setup created no account.
#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    #[error(transparent)]
    Refused(#[from] SetupRefusal),
    #[error(transparent)]
    Password(#[from] PasswordError),
    #[error(transparent)]
    Account(#[from] AccountError),
}

/// The setup state of one running pod.
pub struct Setup {
    state: tokio::sync::Mutex<State>,
}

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
    pub async fn at_start(
        store: &dyn SparqlStore,
        base: &str,
        now: SystemTime,
    ) -> Result<Self, AccountError> {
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
        Self {
            state: tokio::sync::Mutex::new(State::Closed),
        }
    }

    /// A setup that accepts `token` until `expires`.
    pub(crate) fn open(token: String, expires: SystemTime) -> Self {
        Self {
            state: tokio::sync::Mutex::new(State::Open { token, expires }),
        }
    }

    /// Whether this setup still holds a token, expired or not.
    pub async fn is_open(&self) -> bool {
        matches!(*self.state.lock().await, State::Open { .. })
    }

    /// Whether `presented` is this start's setup token and still valid at
    /// `now`. The comparison takes the same time for every presented value of
    /// the token's length.
    pub async fn check(
        &self,
        presented: Option<&str>,
        now: SystemTime,
    ) -> Result<(), SetupRefusal> {
        Self::valid(&*self.state.lock().await, presented, now)
    }

    /// Create the account with `password`, when `presented` is valid at
    /// `now`, and consume the token. One lock covers the token check, the
    /// check that no credential exists and the write, so of two concurrent
    /// submissions exactly one creates the account. A password that breaks
    /// the password rule leaves the token valid.
    pub async fn complete_with_password(
        &self,
        store: &dyn SparqlStore,
        presented: &str,
        password: &str,
        now: SystemTime,
    ) -> Result<(), SetupError> {
        let mut state = self.state.lock().await;
        Self::valid(&state, Some(presented), now)?;
        super::check_password(password)?;
        if super::has_credential(store).await? {
            *state = State::Closed;
            return Err(SetupRefusal::Closed.into());
        }
        super::set_password(store, password).await?;
        *state = State::Closed;
        Ok(())
    }

    /// Create the account with `passkey`, named `label`, when `presented`
    /// is valid at `now`, and consume the token. The same lock as in
    /// [`Setup::complete_with_password`] covers the token check, the check
    /// that no credential exists and the write.
    pub async fn complete_with_passkey(
        &self,
        store: &dyn SparqlStore,
        presented: &str,
        label: &str,
        passkey: &webauthn_rs::prelude::Passkey,
        now: SystemTime,
    ) -> Result<(), SetupError> {
        let mut state = self.state.lock().await;
        Self::valid(&state, Some(presented), now)?;
        if super::has_credential(store).await? {
            *state = State::Closed;
            return Err(SetupRefusal::Closed.into());
        }
        super::add_passkey(store, label, passkey).await?;
        *state = State::Closed;
        Ok(())
    }

    fn valid(state: &State, presented: Option<&str>, now: SystemTime) -> Result<(), SetupRefusal> {
        let State::Open { token, expires } = state else {
            return Err(SetupRefusal::Closed);
        };
        let presented = presented.ok_or(SetupRefusal::Missing)?;
        if !bool::from(token.as_bytes().ct_eq(presented.as_bytes())) {
            return Err(SetupRefusal::Invalid);
        }
        if now >= *expires {
            return Err(SetupRefusal::Expired);
        }
        Ok(())
    }
}
