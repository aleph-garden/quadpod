//! Sessions: one record in [`super::GRAPH`] per signed-in browser.
//!
//! The browser holds a random session ID in a cookie; the record holds the
//! ID's SHA-256 hash and never the ID, so a copy of the store yields no
//! usable cookie. A record also holds the sign-in time, the last-use time,
//! the browser's user agent and the session's CSRF token. A session ends
//! [`IDLE`] after its last use or [`ABSOLUTE`] after its sign-in, whichever
//! comes first.

use std::time::{Duration, SystemTime};

use oxigraph::model::{vocab::xsd, NamedNode, Term};
use sha2::Digest as _;

use crate::sparql;
use crate::store::SparqlStore;

use super::{AccountError, GRAPH, RDF_TYPE, SESSION};

/// A session ends this long after its last use.
pub const IDLE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// A session ends this long after its sign-in, however often it is used.
pub const ABSOLUTE: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// A lookup writes the last-use time only when the stored one is at least
/// this old, so a burst of page loads costs one store update.
const LAST_USE_STEP: Duration = Duration::from_secs(60);

const SIGNED_IN: &str = "urn:quadpod:account#signedIn";
const LAST_USE: &str = "urn:quadpod:account#lastUse";
const USER_AGENT: &str = "urn:quadpod:account#userAgent";
const CSRF: &str = "urn:quadpod:account#csrf";

/// The prefix of a session record's subject; the hex SHA-256 of the session
/// ID completes it.
const SESSION_RECORD_PREFIX: &str = "urn:quadpod:account:session:";

/// A session just created. `id` goes into the browser's cookie and nowhere
/// else; the store keeps only its hash.
pub struct NewSession {
    pub id: String,
    pub csrf: String,
}

/// A request's signed-in identity: the answer to "which WebID is signed in".
#[derive(Debug, Clone)]
pub struct SignedIn {
    /// The WebID the session signs in as, the pod's `--owner-webid`.
    pub webid: NamedNode,
    pub signed_in_at: SystemTime,
    /// Names the session record, for ending it.
    pub session_id_hash: String,
    /// The token every POST of this session echoes.
    pub csrf: String,
}

/// A session may change the account's credentials for this long after its
/// sign-in.
pub const FRESH: Duration = Duration::from_secs(10 * 60);

impl SignedIn {
    /// Whether the session signed in at most [`FRESH`] before `now`, so it
    /// may set the password or add or remove a passkey.
    pub fn is_fresh(&self, now: SystemTime) -> bool {
        now.duration_since(self.signed_in_at).unwrap_or_default() <= FRESH
    }
}

/// Create a session signed in at `now` for a browser that sent
/// `user_agent`, and return its fresh ID and CSRF token.
pub async fn create_session(
    store: &dyn SparqlStore,
    user_agent: &str,
    now: SystemTime,
) -> Result<NewSession, AccountError> {
    let new = NewSession {
        id: super::random_token(),
        csrf: super::random_token(),
    };
    let subject = subject(&hash(&new.id));
    let at = date_time_literal(now);
    let user_agent = string_literal(user_agent);
    let csrf = string_literal(&new.csrf);
    store
        .update(&format!(
            "INSERT DATA {{ GRAPH <{GRAPH}> {{ \
               <{subject}> <{RDF_TYPE}> <{SESSION}> ; \
                 <{SIGNED_IN}> {at} ; <{LAST_USE}> {at} ; \
                 <{USER_AGENT}> {user_agent} ; <{CSRF}> {csrf} \
             }} }}"
        ))
        .await?;
    Ok(new)
}

/// The session whose ID is `id`, signed in as `owner`, if it exists and has
/// not expired at `now`. An expired session's record is deleted. A session
/// last used [`LAST_USE_STEP`] or more ago gets `now` as its last use.
pub async fn session(
    store: &dyn SparqlStore,
    id: &str,
    owner: &NamedNode,
    now: SystemTime,
) -> Result<Option<SignedIn>, AccountError> {
    let session_id_hash = hash(id);
    let subject = subject(&session_id_hash);
    let solutions = store
        .query_solutions(&format!(
            "SELECT ?signedIn ?lastUse ?csrf WHERE {{ GRAPH <{GRAPH}> {{ \
               <{subject}> <{RDF_TYPE}> <{SESSION}> ; \
                 <{SIGNED_IN}> ?signedIn ; <{LAST_USE}> ?lastUse ; <{CSRF}> ?csrf \
             }} }}"
        ))
        .await?;
    let Some(s) = solutions.first() else {
        return Ok(None);
    };
    let text = |var: &str| match s.get(var) {
        Some(Term::Literal(l)) => Ok(l.value().to_owned()),
        other => Err(AccountError::Malformed(format!(
            "session {var} is not a literal: {other:?}"
        ))),
    };
    let time = |var: &str| {
        parse_date_time(&text(var)?)
            .ok_or_else(|| AccountError::Malformed(format!("session {var} is not a time")))
    };
    let signed_in_at = time("signedIn")?;
    let last_use = time("lastUse")?;
    let since = |t: SystemTime| now.duration_since(t).unwrap_or_default();
    if since(last_use) > IDLE || since(signed_in_at) > ABSOLUTE {
        delete(store, &subject).await?;
        return Ok(None);
    }
    if since(last_use) >= LAST_USE_STEP {
        let at = date_time_literal(now);
        store
            .update(&format!(
                "DELETE {{ GRAPH <{GRAPH}> {{ <{subject}> <{LAST_USE}> ?t }} }} \
                 INSERT {{ GRAPH <{GRAPH}> {{ <{subject}> <{LAST_USE}> {at} }} }} \
                 WHERE {{ GRAPH <{GRAPH}> {{ <{subject}> <{LAST_USE}> ?t }} }}"
            ))
            .await?;
    }
    Ok(Some(SignedIn {
        webid: owner.clone(),
        signed_in_at,
        session_id_hash,
        csrf: text("csrf")?,
    }))
}

/// Delete the session record named by `session_id_hash`, a
/// [`SignedIn::session_id_hash`]. Deleting a record that does not exist
/// changes nothing. Refused with [`AccountError::Malformed`] for a value
/// that is no SHA-256 hex digest.
pub async fn end_session(
    store: &dyn SparqlStore,
    session_id_hash: &str,
) -> Result<(), AccountError> {
    // The hash is interpolated into an IRI, so its alphabet is checked here.
    let is_digest = session_id_hash.len() == 64
        && session_id_hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !is_digest {
        return Err(AccountError::Malformed("not a session ID hash".into()));
    }
    delete(store, &subject(session_id_hash)).await
}

/// One live session, as the account page lists it. It holds the ID hash
/// and never the ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRecord {
    /// Names the session record, for [`end_session`].
    pub session_id_hash: String,
    /// The sign-in time, as an `xsd:dateTime` lexical form.
    pub signed_in: String,
    /// The last-use time, as an `xsd:dateTime` lexical form.
    pub last_use: String,
    pub user_agent: String,
}

/// Every session that has not expired at `now`, newest sign-in first.
pub async fn sessions(
    store: &dyn SparqlStore,
    now: SystemTime,
) -> Result<Vec<SessionRecord>, AccountError> {
    let idle = date_time_literal(now - IDLE);
    let absolute = date_time_literal(now - ABSOLUTE);
    let solutions = store
        .query_solutions(&format!(
            "SELECT ?s ?signedIn ?lastUse ?userAgent WHERE {{ GRAPH <{GRAPH}> {{ \
               ?s <{RDF_TYPE}> <{SESSION}> ; <{SIGNED_IN}> ?signedIn ; <{LAST_USE}> ?lastUse ; \
                 <{USER_AGENT}> ?userAgent . \
               FILTER (?lastUse >= {idle} && ?signedIn >= {absolute}) \
             }} }} ORDER BY DESC(?signedIn) ?s"
        ))
        .await?;
    solutions
        .iter()
        .map(|s| {
            let text = |var: &str| match s.get(var) {
                Some(Term::Literal(l)) => Ok(l.value().to_owned()),
                other => Err(AccountError::Malformed(format!(
                    "session {var} is not a literal: {other:?}"
                ))),
            };
            let session_id_hash = match s.get("s") {
                Some(Term::NamedNode(n)) => n
                    .as_str()
                    .strip_prefix(SESSION_RECORD_PREFIX)
                    .map(str::to_owned),
                _ => None,
            }
            .ok_or_else(|| AccountError::Malformed("session record has no ID hash".into()))?;
            Ok(SessionRecord {
                session_id_hash,
                signed_in: text("signedIn")?,
                last_use: text("lastUse")?,
                user_agent: text("userAgent")?,
            })
        })
        .collect()
}

/// Delete every session record that has expired at `now`.
pub async fn sweep_sessions(store: &dyn SparqlStore, now: SystemTime) -> Result<(), AccountError> {
    let idle = date_time_literal(now - IDLE);
    let absolute = date_time_literal(now - ABSOLUTE);
    store
        .update(&format!(
            "DELETE {{ GRAPH <{GRAPH}> {{ ?s ?p ?o }} }} WHERE {{ GRAPH <{GRAPH}> {{ \
               ?s <{RDF_TYPE}> <{SESSION}> ; <{SIGNED_IN}> ?signedIn ; <{LAST_USE}> ?lastUse . \
               FILTER (?lastUse < {idle} || ?signedIn < {absolute}) \
               ?s ?p ?o \
             }} }}"
        ))
        .await?;
    Ok(())
}

async fn delete(store: &dyn SparqlStore, subject: &str) -> Result<(), AccountError> {
    store
        .update(&format!(
            "DELETE WHERE {{ GRAPH <{GRAPH}> {{ <{subject}> ?p ?o }} }}"
        ))
        .await?;
    Ok(())
}

/// The hex SHA-256 of a session ID.
fn hash(id: &str) -> String {
    hex::encode(sha2::Sha256::digest(id.as_bytes()))
}

fn subject(session_id_hash: &str) -> String {
    format!("{SESSION_RECORD_PREFIX}{session_id_hash}")
}

pub(super) fn string_literal(value: &str) -> sparql::Literal {
    sparql::Literal::new(&oxigraph::model::Literal::new_simple_literal(value))
}

pub(super) fn date_time_literal(t: SystemTime) -> sparql::Literal {
    sparql::Literal::new(&oxigraph::model::Literal::new_typed_literal(
        date_time(t),
        xsd::DATE_TIME,
    ))
}

/// `t` as an `xsd:dateTime` in UTC, to the second: `YYYY-MM-DDTHH:MM:SSZ`.
/// A time before 1970 renders as 1970-01-01T00:00:00Z; the pod never stores
/// one.
fn date_time(t: SystemTime) -> String {
    let secs = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (days, rest) = ((secs / 86_400) as i64, secs % 86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}

/// The inverse of [`date_time`]; `None` for any other form.
pub(super) fn parse_date_time(s: &str) -> Option<SystemTime> {
    let b = s.as_bytes();
    let shape_ok = b.len() == 20
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'Z';
    if !shape_ok {
        return None;
    }
    let num = |r: std::ops::Range<usize>| s.get(r)?.parse::<u64>().ok();
    let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hh, mm, ss) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    let days = u64::try_from(days_from_civil(y as i64, m as i64, d as i64)).ok()?;
    Some(SystemTime::UNIX_EPOCH + Duration::from_secs(days * 86_400 + hh * 3600 + mm * 60 + ss))
}

/// The proleptic Gregorian date `days` days after 1970-01-01, after Howard
/// Hinnant's `civil_from_days`.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// The number of days from 1970-01-01 to the date `y`-`m`-`d`; the inverse of
/// [`civil_from_days`].
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::OxigraphStore;

    const OWNER: &str = "https://alice.example/card#me";
    const DAY: Duration = Duration::from_secs(24 * 60 * 60);

    fn owner() -> oxigraph::model::NamedNode {
        oxigraph::model::NamedNode::new(OWNER).unwrap()
    }

    /// A fixed start, whole seconds, so stored times compare exactly.
    fn t0() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    /// The stored last-use time of the one session in `store`.
    async fn last_use(store: &dyn SparqlStore) -> String {
        let s = store
            .query_solutions(&format!(
                "SELECT ?t WHERE {{ GRAPH <{GRAPH}> {{ ?s <{LAST_USE}> ?t }} }}"
            ))
            .await
            .unwrap();
        assert_eq!(s.len(), 1);
        s[0].get("t").unwrap().to_string()
    }

    async fn records(store: &dyn SparqlStore) -> usize {
        store
            .query_solutions(&format!(
                "SELECT ?s WHERE {{ GRAPH <{GRAPH}> {{ ?s <{RDF_TYPE}> <{SESSION}> }} }}"
            ))
            .await
            .unwrap()
            .len()
    }

    #[test]
    fn a_time_round_trips_through_its_xsd_date_time_form() {
        assert_eq!(date_time(SystemTime::UNIX_EPOCH), "1970-01-01T00:00:00Z");
        assert_eq!(date_time(t0()), "2027-01-15T08:00:00Z");
        for secs in [0, 951_782_400, 1_709_164_799, 4_102_444_800] {
            let t = SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
            assert_eq!(parse_date_time(&date_time(t)), Some(t), "{secs}");
        }
        assert_eq!(parse_date_time("2027-01-15T08:00:00"), None);
        assert_eq!(parse_date_time("2027-13-15T08:00:00Z"), None);
    }

    #[tokio::test]
    async fn a_session_is_fresh_for_ten_minutes_after_its_sign_in() {
        let store = OxigraphStore::in_memory().unwrap();
        let new = create_session(&store, "ua", t0()).await.unwrap();
        let s = session(&store, &new.id, &owner(), t0())
            .await
            .unwrap()
            .unwrap();
        assert!(s.is_fresh(t0() + Duration::from_secs(10 * 60)));
        assert!(!s.is_fresh(t0() + Duration::from_secs(10 * 60 + 1)));
    }

    #[tokio::test]
    async fn a_new_session_is_found_by_its_id_and_signs_in_as_the_owner() {
        let store = OxigraphStore::in_memory().unwrap();
        let new = create_session(&store, "Firefox", t0()).await.unwrap();
        assert_eq!(new.id.len(), 43);
        let s = session(&store, &new.id, &owner(), t0())
            .await
            .unwrap()
            .expect("signed in");
        assert_eq!(s.webid.as_str(), OWNER);
        assert_eq!(s.signed_in_at, t0());
        assert_eq!(s.csrf, new.csrf);
        assert_ne!(s.csrf, new.id);
        assert!(session(&store, "not-a-session", &owner(), t0())
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn the_store_holds_the_id_hash_and_never_the_id() {
        let store = OxigraphStore::in_memory().unwrap();
        let new = create_session(&store, "Firefox", t0()).await.unwrap();
        let dump = format!(
            "{:?}",
            store
                .query_solutions("SELECT ?g ?s ?p ?o WHERE { GRAPH ?g { ?s ?p ?o } }")
                .await
                .unwrap()
        );
        assert!(!dump.contains(&new.id), "the session ID reached the store");
        let s = session(&store, &new.id, &owner(), t0())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s.session_id_hash.len(), 64);
        assert!(dump.contains(&s.session_id_hash), "{dump}");
        assert!(dump.contains("Firefox"), "{dump}");
    }

    #[tokio::test]
    async fn a_session_idle_for_more_than_seven_days_ends_and_its_record_goes() {
        let store = OxigraphStore::in_memory().unwrap();
        let new = create_session(&store, "ua", t0()).await.unwrap();
        assert!(session(&store, &new.id, &owner(), t0() + 7 * DAY)
            .await
            .unwrap()
            .is_some());
        let later = t0() + 14 * DAY + Duration::from_secs(1);
        assert!(session(&store, &new.id, &owner(), later)
            .await
            .unwrap()
            .is_none());
        assert_eq!(records(&store).await, 0);
    }

    #[tokio::test]
    async fn a_session_used_daily_ends_thirty_days_after_its_sign_in() {
        let store = OxigraphStore::in_memory().unwrap();
        let new = create_session(&store, "ua", t0()).await.unwrap();
        for day in 1..=30 {
            assert!(
                session(&store, &new.id, &owner(), t0() + day * DAY)
                    .await
                    .unwrap()
                    .is_some(),
                "day {day}"
            );
        }
        let after = t0() + 30 * DAY + Duration::from_secs(1);
        assert!(session(&store, &new.id, &owner(), after)
            .await
            .unwrap()
            .is_none());
        assert_eq!(records(&store).await, 0);
    }

    #[tokio::test]
    async fn last_use_is_written_at_most_once_a_minute() {
        let store = OxigraphStore::in_memory().unwrap();
        let new = create_session(&store, "ua", t0()).await.unwrap();
        let first = last_use(&store).await;
        session(&store, &new.id, &owner(), t0() + Duration::from_secs(59))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            last_use(&store).await,
            first,
            "a lookup within the minute wrote last use"
        );
        session(&store, &new.id, &owner(), t0() + Duration::from_secs(60))
            .await
            .unwrap()
            .unwrap();
        assert!(
            last_use(&store).await.contains("08:01:00"),
            "{}",
            last_use(&store).await
        );
    }

    #[tokio::test]
    async fn ending_a_session_deletes_its_record() {
        let store = OxigraphStore::in_memory().unwrap();
        let new = create_session(&store, "ua", t0()).await.unwrap();
        let other = create_session(&store, "ua", t0()).await.unwrap();
        let s = session(&store, &new.id, &owner(), t0())
            .await
            .unwrap()
            .unwrap();
        end_session(&store, &s.session_id_hash).await.unwrap();
        assert!(session(&store, &new.id, &owner(), t0())
            .await
            .unwrap()
            .is_none());
        assert!(session(&store, &other.id, &owner(), t0())
            .await
            .unwrap()
            .is_some());
        assert!(end_session(&store, "<urn:x> ?p ?o } } ; DROP ALL ; #")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn the_session_list_shows_each_live_session_newest_sign_in_first() {
        let store = OxigraphStore::in_memory().unwrap();
        let expired = create_session(&store, "Old", t0()).await.unwrap();
        let laptop = create_session(&store, "Laptop", t0() + 6 * DAY)
            .await
            .unwrap();
        let phone = create_session(&store, "Phone", t0() + 7 * DAY)
            .await
            .unwrap();
        let now = t0() + 7 * DAY + Duration::from_secs(1);
        session(&store, &laptop.id, &owner(), now)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            sessions(&store, now).await.unwrap(),
            [
                SessionRecord {
                    session_id_hash: hash(&phone.id),
                    signed_in: "2027-01-22T08:00:00Z".into(),
                    last_use: "2027-01-22T08:00:00Z".into(),
                    user_agent: "Phone".into(),
                },
                SessionRecord {
                    session_id_hash: hash(&laptop.id),
                    signed_in: "2027-01-21T08:00:00Z".into(),
                    last_use: "2027-01-22T08:00:01Z".into(),
                    user_agent: "Laptop".into(),
                },
            ],
            "the session idle for over seven days is listed",
        );
        assert!(!format!("{:?}", sessions(&store, now).await.unwrap()).contains(&expired.id));
    }

    #[tokio::test]
    async fn the_sweep_deletes_expired_records_only() {
        let store = OxigraphStore::in_memory().unwrap();
        let old = create_session(&store, "ua", t0()).await.unwrap();
        let idle = create_session(&store, "ua", t0() + 22 * DAY).await.unwrap();
        let fresh = create_session(&store, "ua", t0() + 29 * DAY).await.unwrap();
        for day in [6, 12, 18, 24, 29] {
            session(&store, &old.id, &owner(), t0() + day * DAY)
                .await
                .unwrap()
                .unwrap();
        }
        sweep_sessions(&store, t0() + 29 * DAY).await.unwrap();
        assert_eq!(records(&store).await, 3, "the sweep deleted a live session");
        // At day 31, `old` is past its absolute limit although it was used on
        // day 29, and `idle` was last used nine days before.
        sweep_sessions(&store, t0() + 31 * DAY).await.unwrap();
        assert_eq!(records(&store).await, 1);
        assert!(session(&store, &fresh.id, &owner(), t0() + 31 * DAY)
            .await
            .unwrap()
            .is_some());
        assert!(session(&store, &idle.id, &owner(), t0() + 22 * DAY)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn a_session_survives_reopening_a_rocksdb_store() {
        let dir = std::env::temp_dir().join(format!("quadpod-session-{}", uuid::Uuid::new_v4()));
        let new = {
            let store = OxigraphStore::open(&dir).unwrap();
            create_session(&store, "ua", t0()).await.unwrap()
        };
        let store = OxigraphStore::open(&dir).unwrap();
        assert!(session(&store, &new.id, &owner(), t0() + DAY)
            .await
            .unwrap()
            .is_some());
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
}
