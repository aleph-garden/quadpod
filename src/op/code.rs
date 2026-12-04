//! Authorization codes: issued by the authorization endpoint, redeemed once
//! at the token endpoint.
//!
//! Codes live [`CODE_TTL`] and are held in process memory only, at most
//! [`MAX_CODES`] at once. A restart drops the codes in flight; the app then
//! starts its login again. A code stays in memory after its redemption until
//! it expires, so that a second redemption is recognised and can end the
//! refresh chain the first one started.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

/// A code is redeemable this long after it was issued.
pub const CODE_TTL: Duration = Duration::from_secs(60);
/// The most codes held at once.
pub const MAX_CODES: usize = 1024;

/// What a code stands for: everything the token endpoint issues from, so a
/// token request can never widen what the owner approved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeGrant {
    pub client_id: String,
    pub redirect_uri: String,
    /// The PKCE `code_challenge`, for the `S256` method.
    pub challenge: String,
    pub nonce: Option<String>,
    /// The granted scopes, space-separated.
    pub scope: String,
    /// The owner's sign-in.
    pub auth_time: SystemTime,
}

/// The outcome of a redemption.
#[derive(Debug, PartialEq, Eq)]
pub enum Redemption {
    /// The first redemption of a live code.
    Fresh(CodeGrant),
    /// A code redeemed before, with the refresh chain its first redemption
    /// started, if any.
    Replayed { chain: Option<String> },
    /// No live code by that value.
    Unknown,
}

struct Entry {
    grant: CodeGrant,
    issued: SystemTime,
    redeemed: bool,
    chain: Option<String>,
}

#[derive(Default)]
pub struct Codes {
    map: Mutex<HashMap<String, Entry>>,
}

impl Codes {
    /// Issue a code for `grant` at `now`. When [`MAX_CODES`] are held,
    /// expired codes go first and then the oldest.
    pub fn issue(&self, grant: CodeGrant, now: SystemTime) -> String {
        let code = crate::account::random_token();
        let mut map = self.map.lock().expect("codes lock");
        if map.len() >= MAX_CODES {
            map.retain(|_, e| !expired(e.issued, now));
            if map.len() >= MAX_CODES {
                if let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, e)| e.issued)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest);
                }
            }
        }
        map.insert(
            code.clone(),
            Entry {
                grant,
                issued: now,
                redeemed: false,
                chain: None,
            },
        );
        code
    }

    /// Redeem `code` at `now`. Marks a fresh code redeemed.
    pub fn redeem(&self, code: &str, now: SystemTime) -> Redemption {
        let mut map = self.map.lock().expect("codes lock");
        match map.get_mut(code) {
            Some(e) if expired(e.issued, now) => {
                map.remove(code);
                Redemption::Unknown
            }
            Some(e) if e.redeemed => Redemption::Replayed {
                chain: e.chain.clone(),
            },
            Some(e) => {
                e.redeemed = true;
                Redemption::Fresh(e.grant.clone())
            }
            None => Redemption::Unknown,
        }
    }

    /// Record that the redemption of `code` started the refresh chain `chain`.
    pub fn started_chain(&self, code: &str, chain: &str) {
        if let Some(e) = self.map.lock().expect("codes lock").get_mut(code) {
            e.chain = Some(chain.to_owned());
        }
    }

    #[cfg(test)]
    fn held(&self) -> usize {
        self.map.lock().unwrap().len()
    }
}

fn expired(issued: SystemTime, now: SystemTime) -> bool {
    now.duration_since(issued).unwrap_or_default() >= CODE_TTL
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t0() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    fn grant() -> CodeGrant {
        CodeGrant {
            client_id: "https://app.example/id".into(),
            redirect_uri: "https://app.example/callback".into(),
            challenge: "c".into(),
            nonce: None,
            scope: "openid webid".into(),
            auth_time: t0(),
        }
    }

    #[test]
    fn a_code_redeems_once_and_then_reports_its_chain() {
        let codes = Codes::default();
        let code = codes.issue(grant(), t0());
        assert_eq!(codes.redeem(&code, t0()), Redemption::Fresh(grant()));
        codes.started_chain(&code, "chain-1");
        assert_eq!(
            codes.redeem(&code, t0()),
            Redemption::Replayed {
                chain: Some("chain-1".into())
            }
        );
    }

    #[test]
    fn a_code_issued_61_seconds_ago_is_unknown() {
        let codes = Codes::default();
        let code = codes.issue(grant(), t0());
        assert_eq!(
            codes.redeem(&code, t0() + Duration::from_secs(61)),
            Redemption::Unknown
        );
        assert_eq!(codes.redeem("never issued", t0()), Redemption::Unknown);
    }

    #[test]
    fn the_map_holds_at_most_1024_codes() {
        let codes = Codes::default();
        let first = codes.issue(grant(), t0());
        for i in 1..=MAX_CODES as u64 {
            codes.issue(grant(), t0() + Duration::from_millis(i));
        }
        assert_eq!(codes.held(), MAX_CODES);
        assert_eq!(
            codes.redeem(&first, t0()),
            Redemption::Unknown,
            "the oldest went"
        );
    }
}
