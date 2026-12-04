//! The setup token a start logs when the store holds no account.
//!
//! Its own test binary, and therefore its own process, for the reason
//! `tests/observability.rs` gives: `tracing`'s callsite-interest cache is
//! global, so the capturing subscriber is installed before anything logs and
//! one test reads everything it captured.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use quadpod::{
    account::Setup,
    store::{OxigraphStore, SparqlStore},
};

/// A `tracing` sink this test can read back.
#[derive(Clone, Default)]
struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for CapturedLogs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("nothing panics holding this lock")
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedLogs {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

impl CapturedLogs {
    fn text(&self) -> String {
        let bytes = self
            .0
            .lock()
            .expect("nothing panics holding this lock")
            .clone();
        String::from_utf8(bytes).expect("the formatter writes utf-8")
    }
}

const BASE: &str = "https://pod.example/";

/// Every setup URL in `log`, in order.
fn setup_urls(log: &str) -> Vec<String> {
    let prefix = format!("{BASE}.account/setup?token=");
    log.match_indices(&prefix)
        .map(|(at, _)| {
            let rest = &log[at..];
            let end = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
            rest[..end].to_owned()
        })
        .collect()
}

/// Every quad in the store, sorted, for comparing before and after.
async fn dump(store: &dyn SparqlStore) -> String {
    let mut quads: Vec<String> = store
        .query_solutions("SELECT ?g ?s ?p ?o WHERE { GRAPH ?g { ?s ?p ?o } }")
        .await
        .unwrap()
        .iter()
        .map(|s| format!("{s:?}"))
        .collect();
    quads.sort();
    quads.join("\n")
}

#[tokio::test]
async fn a_start_logs_a_setup_url_exactly_when_no_account_exists() {
    let logs = CapturedLogs::default();
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .finish(),
    )
    .unwrap();

    let store = OxigraphStore::in_memory().unwrap();
    let before = dump(&store).await;
    let now = SystemTime::now();

    // A start without an account logs one URL carrying a 256-bit token, and
    // writes nothing.
    let first = Setup::at_start(&store, BASE, now).await.unwrap();
    let urls = setup_urls(&logs.text());
    assert_eq!(urls.len(), 1, "{}", logs.text());
    let token = urls[0].rsplit('=').next().unwrap().to_owned();
    assert_eq!(token.len(), 43, "{token}");
    assert!(first.is_open().await);
    let after = dump(&store).await;
    assert_eq!(after, before, "the start wrote to the store");
    assert!(!after.contains(&token));

    // A second start replaces the token.
    let second = Setup::at_start(&store, BASE, now + Duration::from_secs(5))
        .await
        .unwrap();
    let urls = setup_urls(&logs.text());
    assert_eq!(urls.len(), 2, "{}", logs.text());
    assert_ne!(urls[0], urls[1], "a restart reuses the token");
    assert!(second.is_open().await);

    // A start with an account logs nothing and opens no setup.
    quadpod::account::set_password(&store, "the quick brown fox jumps")
        .await
        .unwrap();
    let logged = logs.text().len();
    let third = Setup::at_start(&store, BASE, now).await.unwrap();
    assert!(!third.is_open().await);
    assert_eq!(
        logs.text().len(),
        logged,
        "a start with an account logged:\n{}",
        &logs.text()[logged..]
    );
}
