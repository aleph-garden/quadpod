//! Authentication-time configuration: an optional trusted-issuer allowlist,
//! enforced in [`super::authenticate`].
//!
//! Built from process configuration by [`crate::config::Config::auth_config`],
//! which owns the environment/flag parsing.

use std::collections::HashSet;

/// Configuration consulted by [`super::authenticate`] before trusting an
/// access token's issuer.
///
/// `trusted_issuers`: if `Some(set)`, an access token whose `iss` is not in
/// `set` is rejected BEFORE any JWKS fetch is attempted, this shrinks the
/// SSRF surface (an untrusted issuer never triggers an outbound request) and
/// is defense-in-depth over the WebID-issuer binding, which remains the
/// primary control. If `None`, any issuer is allowed to proceed to the
/// WebID-issuer binding check (open federation).
#[derive(Clone, Default)]
pub struct AuthConfig {
    pub trusted_issuers: Option<HashSet<String>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_open_federation() {
        let cfg = AuthConfig::default();
        assert!(cfg.trusted_issuers.is_none());
    }
}
