//! Passkeys on the setup page, driven through real WebAuthn
//! ceremonies by the software authenticator of `webauthn-authenticator-rs`.

use webauthn_authenticator_rs::prelude::{CreationChallengeResponse, Url};
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_authenticator_rs::WebauthnAuthenticator as _;

use super::browser::*;
use super::fixture::*;
use crate::account::Setup;

const TOKEN: &str = "c2V0dXAtdG9rZW4tZm9yLXRlc3RzLW9ubHktMzItYnl0ZXM";

fn t0() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}

/// The origin the browser runs the pages on, the fixture's base URI.
fn origin() -> Url {
    Url::parse("https://pod.toph.so").unwrap()
}

/// A software authenticator that reports user verification, which every
/// passkey ceremony requires.
fn authenticator() -> SoftPasskey {
    SoftPasskey::new(true)
}

/// A pod started at `t0` without an account, its setup token [`TOKEN`].
async fn pod(now: crate::http::account::Clock) -> Fixture {
    let setup = Setup::open(TOKEN.to_owned(), t0() + Duration::from_secs(60 * 60));
    fixture().await.with_account(
        AccountState::new(NamedNode::new(OWNER).unwrap(), setup, "https://pod.toph.so/").with_clock(now),
    )
}

/// Create the account on the setup page with a passkey `key` makes,
/// named `label`.
async fn set_up(b: &mut Browser, key: &mut SoftPasskey, label: &str) -> Page {
    let page = b.get(&format!("/.account/setup?token={TOKEN}")).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let csrf = page.field("csrf");
    let options = b.post("/.account/setup/passkey/options", &[("csrf", &csrf), ("token", TOKEN)]).await;
    assert_eq!(options.status, StatusCode::OK, "{}", options.body);
    let options: CreationChallengeResponse = serde_json::from_str(&options.body).unwrap();
    let credential = key.do_registration(origin(), options).unwrap();
    let credential = serde_json::to_string(&credential).unwrap();
    b.post(
        "/.account/setup/passkey",
        &[("csrf", &csrf), ("token", TOKEN), ("label", label), ("credential", &credential)],
    )
    .await
}

#[tokio::test]
async fn the_setup_page_offers_a_passkey_and_serves_its_script() {
    let (_, now) = test_clock(t0());
    let f = pod(now).await;
    let mut b = Browser::new(&f);
    let setup = b.get(&format!("/.account/setup?token={TOKEN}")).await;
    assert!(setup.body.contains(r#"action="setup/passkey""#), "{}", setup.body);
    assert!(setup.body.contains(r#"<script src="passkey.js"></script>"#), "{}", setup.body);
    let script = b.get("/.account/passkey.js").await;
    assert_eq!(script.status, StatusCode::OK);
    assert_eq!(script.headers[header::CONTENT_TYPE], "text/javascript; charset=utf-8");
    assert!(script.body.contains("navigator.credentials.create"), "{}", script.body);
}

#[tokio::test]
async fn setup_completes_with_a_passkey() {
    let (_, now) = test_clock(t0());
    let f = pod(now).await;
    let mut b = Browser::new(&f);
    let page = set_up(&mut b, &mut authenticator(), "laptop").await;
    assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
    assert_eq!(page.location(), "https://pod.toph.so/.account/");
    assert!(b.cookie("qp_session").is_some(), "no session cookie");
    let records = crate::account::passkeys(f.store.as_ref()).await.unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].label, "laptop");
    assert!(!crate::account::has_password(f.store.as_ref()).await.unwrap());
    assert!(b.get("/.account/").await.body.contains("Signed in"));
    let again = Browser::new(&f).get(&format!("/.account/setup?token={TOKEN}")).await;
    assert_eq!(again.status, StatusCode::FORBIDDEN, "the token is consumed");
}

#[tokio::test]
async fn registration_options_need_the_setup_token() {
    let (_, now) = test_clock(t0());
    let f = pod(now).await;
    let mut b = Browser::new(&f);
    let csrf = b.get(&format!("/.account/setup?token={TOKEN}")).await.field("csrf");
    let previous = crate::account::random_token();
    let page = b.post("/.account/setup/passkey/options", &[("csrf", &csrf), ("token", &previous)]).await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    assert!(page.set_cookie("qp_ceremony").is_none(), "a ceremony started");
}

#[tokio::test]
async fn every_passkey_post_needs_the_csrf_token() {
    let (_, now) = test_clock(t0());
    let f = pod(now).await;
    let mut b = Browser::new(&f);
    b.get(&format!("/.account/setup?token={TOKEN}")).await;
    for path in ["/.account/setup/passkey/options", "/.account/setup/passkey"] {
        let page = b.post(path, &[("token", TOKEN), ("label", "laptop"), ("credential", "{}")]).await;
        assert_eq!(page.status, StatusCode::FORBIDDEN, "{path}");
        assert!(page.set_cookie("qp_ceremony").is_none(), "{path} started a ceremony");
    }
}
