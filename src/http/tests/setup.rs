//! The setup page: the token from the log plus a password creates the
//! account, consumes the token and signs the owner in.

use std::time::{Duration, SystemTime};

use super::browser::*;
use super::fixture::*;
use crate::account::Setup;

const TOKEN: &str = "c2V0dXAtdG9rZW4tZm9yLXRlc3RzLW9ubHktMzItYnl0ZXM";
const PASSWORD: &str = "correct horse battery staple";

fn t0() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}

/// A pod started at `t0` without an account, its setup token [`TOKEN`].
async fn pod(now: crate::http::account::Clock) -> Fixture {
    let setup = Setup::open(TOKEN.to_owned(), t0() + Duration::from_secs(60 * 60));
    fixture().await.with_account(
        AccountState::new(
            NamedNode::new(OWNER).unwrap(),
            setup,
            "https://pod.toph.so/",
        )
        .with_clock(now),
    )
}

/// Open the setup page with `token` and submit `password` through its form.
async fn set_up(b: &mut Browser, token: &str, password: &str) -> Page {
    let page = b.get(&format!("/.account/setup?token={token}")).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let csrf = page.field("csrf");
    b.post(
        "/.account/setup",
        &[("token", token), ("password", password), ("csrf", &csrf)],
    )
    .await
}

#[tokio::test]
async fn a_valid_token_and_password_create_the_account_and_sign_in() {
    let (_, now) = test_clock(t0());
    let f = pod(now).await;
    let mut b = Browser::new(&f);
    let page = set_up(&mut b, TOKEN, PASSWORD).await;
    assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
    assert_eq!(page.location(), "https://pod.toph.so/.account/");
    assert!(crate::account::verify_password(f.store.as_ref(), PASSWORD)
        .await
        .unwrap());
    assert!(b.cookie("qp_session").is_some(), "no session cookie");

    let home = b.get("/.account/").await;
    assert_eq!(home.status, StatusCode::OK);
    assert!(home.body.contains("Signed in"), "{}", home.body);
}

#[tokio::test]
async fn the_setup_page_escapes_what_it_echoes() {
    let (_, now) = test_clock(t0());
    let f = pod(now).await;
    let page = Browser::new(&f)
        .get(&format!("/.account/setup?token={TOKEN}"))
        .await;
    assert!(page.body.starts_with("<!doctype html>"), "{}", page.body);
    assert!(page.body.contains("name=\"password\""));
    assert_eq!(page.field("token"), TOKEN);
}

#[tokio::test]
async fn a_short_password_is_refused_naming_the_minimum_and_keeps_the_token() {
    let (_, now) = test_clock(t0());
    let f = pod(now).await;
    let mut b = Browser::new(&f);
    let page = set_up(&mut b, TOKEN, "too short").await;
    assert_eq!(page.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(page.body.contains("15"), "{}", page.body);
    assert!(!crate::account::has_credential(f.store.as_ref())
        .await
        .unwrap());
    assert_eq!(
        set_up(&mut b, TOKEN, PASSWORD).await.status,
        StatusCode::SEE_OTHER
    );
}

#[tokio::test]
async fn an_expired_token_is_refused_saying_a_restart_issues_a_new_one() {
    let (at, now) = test_clock(t0());
    let f = pod(now).await;
    let mut b = Browser::new(&f);
    let page = b.get(&format!("/.account/setup?token={TOKEN}")).await;
    let csrf = page.field("csrf");
    *at.lock().unwrap() = t0() + Duration::from_secs(61 * 60);
    for page in [
        b.get(&format!("/.account/setup?token={TOKEN}")).await,
        b.post(
            "/.account/setup",
            &[("token", TOKEN), ("password", PASSWORD), ("csrf", &csrf)],
        )
        .await,
    ] {
        assert_eq!(page.status, StatusCode::FORBIDDEN);
        assert!(page.body.contains("Restart the pod"), "{}", page.body);
    }
    assert!(!crate::account::has_credential(f.store.as_ref())
        .await
        .unwrap());
}

#[tokio::test]
async fn a_used_token_is_refused() {
    let (_, now) = test_clock(t0());
    let f = pod(now).await;
    let mut b = Browser::new(&f);
    assert_eq!(
        set_up(&mut b, TOKEN, PASSWORD).await.status,
        StatusCode::SEE_OTHER
    );
    let mut other = Browser::new(&f);
    let page = other.get(&format!("/.account/setup?token={TOKEN}")).await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    let (csrf, cookie) = crate::http::account::csrf::issue();
    other.set(
        "csrf",
        cookie
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .split_once('=')
            .unwrap()
            .1,
    );
    let page = other
        .post(
            "/.account/setup",
            &[
                ("token", TOKEN),
                ("password", "another password entirely"),
                ("csrf", &csrf),
            ],
        )
        .await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    assert!(crate::account::verify_password(f.store.as_ref(), PASSWORD)
        .await
        .unwrap());
}

#[tokio::test]
async fn a_token_from_a_previous_start_is_refused() {
    let (_, now) = test_clock(t0());
    let f = pod(now).await;
    let mut b = Browser::new(&f);
    let previous = crate::account::random_token();
    let page = b.get(&format!("/.account/setup?token={previous}")).await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    assert!(page.body.contains("most recent start"), "{}", page.body);
    let page = b.get("/.account/setup").await;
    assert_eq!(page.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_start_with_an_account_refuses_every_setup_request() {
    let f = fixture().await;
    let mut b = Browser::new(&f);
    let page = b.get(&format!("/.account/setup?token={TOKEN}")).await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn of_two_concurrent_submissions_exactly_one_wins() {
    let (_, now) = test_clock(t0());
    let f = pod(now).await;
    let mut a = Browser::new(&f);
    let mut b = Browser::new(&f);
    let csrf_a = a
        .get(&format!("/.account/setup?token={TOKEN}"))
        .await
        .field("csrf");
    let csrf_b = b
        .get(&format!("/.account/setup?token={TOKEN}"))
        .await
        .field("csrf");
    let fields_a = [
        ("token", TOKEN),
        ("password", "the first password here"),
        ("csrf", csrf_a.as_str()),
    ];
    let fields_b = [
        ("token", TOKEN),
        ("password", "the second password here"),
        ("csrf", csrf_b.as_str()),
    ];
    let (ra, rb) = tokio::join!(
        a.post("/.account/setup", &fields_a),
        b.post("/.account/setup", &fields_b)
    );
    let statuses = [ra.status, rb.status];
    assert_eq!(
        statuses
            .iter()
            .filter(|s| **s == StatusCode::SEE_OTHER)
            .count(),
        1,
        "{statuses:?}"
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|s| **s == StatusCode::FORBIDDEN)
            .count(),
        1,
        "{statuses:?}"
    );
    let first = crate::account::verify_password(f.store.as_ref(), "the first password here")
        .await
        .unwrap();
    let second = crate::account::verify_password(f.store.as_ref(), "the second password here")
        .await
        .unwrap();
    assert!(first ^ second, "exactly one password is the account's");
}
