//! Passkeys on the setup and sign-in pages, driven through real WebAuthn
//! ceremonies by the software authenticator of `webauthn-authenticator-rs`.

use webauthn_authenticator_rs::prelude::{
    CreationChallengeResponse, RequestChallengeResponse, Url,
};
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
        AccountState::new(
            NamedNode::new(OWNER).unwrap(),
            setup,
            "https://pod.toph.so/",
        )
        .with_clock(now),
    )
}

/// Create the account on the setup page with a passkey `key` makes,
/// named `label`.
async fn set_up(b: &mut Browser, key: &mut SoftPasskey, label: &str) -> Page {
    let page = b.get(&format!("/.account/setup?token={TOKEN}")).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let csrf = page.field("csrf");
    let options = b
        .post(
            "/.account/setup/passkey/options",
            &[("csrf", &csrf), ("token", TOKEN)],
        )
        .await;
    assert_eq!(options.status, StatusCode::OK, "{}", options.body);
    let options: CreationChallengeResponse = serde_json::from_str(&options.body).unwrap();
    let credential = key.do_registration(origin(), options).unwrap();
    let credential = serde_json::to_string(&credential).unwrap();
    b.post(
        "/.account/setup/passkey",
        &[
            ("csrf", &csrf),
            ("token", TOKEN),
            ("label", label),
            ("credential", &credential),
        ],
    )
    .await
}

/// A pod whose account holds one passkey that `key` made, and whose clock
/// the test moves.
async fn pod_with_passkey(key: &mut SoftPasskey) -> (Fixture, Arc<std::sync::Mutex<SystemTime>>) {
    let (at, now) = test_clock(t0());
    let f = pod(now).await;
    let page = set_up(&mut Browser::new(&f), key, "laptop").await;
    assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
    (f, at)
}

/// Open the sign-in page, start a passkey sign-in, pass its options
/// through `edit` and let `key` answer them. Returns the page's CSRF token
/// and the assertion as JSON.
async fn assertion_with(
    b: &mut Browser,
    key: &mut SoftPasskey,
    edit: impl FnOnce(&mut serde_json::Value),
) -> (String, String) {
    let page = b.get("/.account/login").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let csrf = page.field("csrf");
    let options = b
        .post("/.account/login/passkey/options", &[("csrf", &csrf)])
        .await;
    assert_eq!(options.status, StatusCode::OK, "{}", options.body);
    let mut options: serde_json::Value = serde_json::from_str(&options.body).unwrap();
    edit(&mut options);
    let options: RequestChallengeResponse = serde_json::from_value(options).unwrap();
    let credential = key.do_authentication(origin(), options).unwrap();
    (csrf, serde_json::to_string(&credential).unwrap())
}

async fn assertion(b: &mut Browser, key: &mut SoftPasskey) -> (String, String) {
    assertion_with(b, key, |_| {}).await
}

async fn sign_in(b: &mut Browser, csrf: &str, credential: &str) -> Page {
    b.post(
        "/.account/login/passkey",
        &[("csrf", csrf), ("credential", credential)],
    )
    .await
}

/// The stored passkeys as their serialised JSON.
async fn stored(f: &Fixture) -> Vec<serde_json::Value> {
    crate::account::passkeys(f.store.as_ref())
        .await
        .unwrap()
        .iter()
        .map(|r| serde_json::to_value(&r.passkey).unwrap())
        .collect()
}

#[tokio::test]
async fn the_pages_offer_a_passkey_and_serve_its_script() {
    let (_, now) = test_clock(t0());
    let f = pod(now).await;
    let mut b = Browser::new(&f);
    let setup = b.get(&format!("/.account/setup?token={TOKEN}")).await;
    assert!(
        setup.body.contains(r#"action="setup/passkey""#),
        "{}",
        setup.body
    );
    assert!(
        setup.body.contains(r#"<script src="passkey.js"></script>"#),
        "{}",
        setup.body
    );
    let login = b.get("/.account/login").await;
    assert!(
        login.body.contains(r#"action="login/passkey""#),
        "{}",
        login.body
    );
    assert!(
        login.body.contains(r#"<script src="passkey.js"></script>"#),
        "{}",
        login.body
    );
    let script = b.get("/.account/passkey.js").await;
    assert_eq!(script.status, StatusCode::OK);
    assert_eq!(
        script.headers[header::CONTENT_TYPE],
        "text/javascript; charset=utf-8"
    );
    assert!(
        script.body.contains("navigator.credentials.create"),
        "{}",
        script.body
    );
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
    assert!(!crate::account::has_password(f.store.as_ref())
        .await
        .unwrap());
    assert!(b.get("/.account/").await.body.contains("Signed in"));
    let again = Browser::new(&f)
        .get(&format!("/.account/setup?token={TOKEN}"))
        .await;
    assert_eq!(again.status, StatusCode::FORBIDDEN, "the token is consumed");
}

#[tokio::test]
async fn registration_options_need_the_setup_token() {
    let (_, now) = test_clock(t0());
    let f = pod(now).await;
    let mut b = Browser::new(&f);
    let csrf = b
        .get(&format!("/.account/setup?token={TOKEN}"))
        .await
        .field("csrf");
    let previous = crate::account::random_token();
    let page = b
        .post(
            "/.account/setup/passkey/options",
            &[("csrf", &csrf), ("token", &previous)],
        )
        .await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    assert!(
        page.set_cookie("qp_ceremony").is_none(),
        "a ceremony started"
    );
}

#[tokio::test]
async fn a_known_passkey_signs_in_and_its_counter_is_stored() {
    let mut key = authenticator();
    let (f, _) = pod_with_passkey(&mut key).await;
    let counter = stored(&f).await[0]["cred"]["counter"].as_u64().unwrap();
    let mut b = Browser::new(&f);
    let (csrf, credential) = assertion(&mut b, &mut key).await;
    let page = sign_in(&mut b, &csrf, &credential).await;
    assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
    assert_eq!(page.location(), "https://pod.toph.so/.account/");
    let id = b.cookie("qp_session").expect("a session cookie");
    let s = crate::account::session(f.store.as_ref(), id, &NamedNode::new(OWNER).unwrap(), t0())
        .await
        .unwrap()
        .expect("a session");
    assert_eq!(s.webid.as_str(), OWNER);
    let after = stored(&f).await[0]["cred"]["counter"].as_u64().unwrap();
    assert!(after > counter, "the counter stayed at {after}");
}

#[tokio::test]
async fn an_assertion_for_an_unknown_credential_creates_no_session_and_counts_as_a_failure() {
    let mut known = authenticator();
    let (f, _) = pod_with_passkey(&mut known).await;
    // A passkey the account does not hold: registered with another pod.
    let mut unknown = authenticator();
    let (other, _) = pod_with_passkey(&mut unknown).await;
    let unknown_id = stored(&other).await[0]["cred"]["cred_id"].clone();

    let mut b = Browser::from(&f, "203.0.113.7:4711");
    let (csrf, credential) = assertion_with(&mut b, &mut unknown, |options| {
        options["publicKey"]["allowCredentials"] =
            serde_json::json!([{ "type": "public-key", "id": unknown_id }]);
    })
    .await;
    let page = sign_in(&mut b, &csrf, &credential).await;
    assert_eq!(page.status, StatusCode::FORBIDDEN, "{}", page.body);
    assert!(page.body.contains("Sign-in failed."), "{}", page.body);
    assert!(b.cookie("qp_session").is_none(), "a session was created");

    // The failure opened the IP's throttle window.
    let (csrf, credential) = assertion(&mut b, &mut known).await;
    let page = sign_in(&mut b, &csrf, &credential).await;
    assert_eq!(page.status, StatusCode::TOO_MANY_REQUESTS, "{}", page.body);
    assert!(b.cookie("qp_session").is_none());
}

/// The first answer that names a challenge uses it up, so even a valid
/// assertion for it fails afterwards.
#[tokio::test]
async fn a_replayed_challenge_is_refused() {
    let mut key = authenticator();
    let (f, at) = pod_with_passkey(&mut key).await;
    let mut b = Browser::new(&f);
    let (csrf, credential) = assertion(&mut b, &mut key).await;
    let failed = sign_in(&mut b, &csrf, "{}").await;
    assert_eq!(failed.status, StatusCode::FORBIDDEN);
    *at.lock().unwrap() += Duration::from_secs(1);
    let page = sign_in(&mut b, &failed.field("csrf"), &credential).await;
    assert_eq!(page.status, StatusCode::FORBIDDEN, "{}", page.body);
    assert!(page.body.contains("Sign-in failed."), "{}", page.body);
    assert!(b.cookie("qp_session").is_none(), "the replay signed in");
}

#[tokio::test]
async fn an_expired_challenge_is_refused() {
    let mut key = authenticator();
    let (f, at) = pod_with_passkey(&mut key).await;
    let mut b = Browser::new(&f);
    let (csrf, credential) = assertion(&mut b, &mut key).await;
    *at.lock().unwrap() += Duration::from_secs(5 * 60 + 1);
    let page = sign_in(&mut b, &csrf, &credential).await;
    assert_eq!(page.status, StatusCode::FORBIDDEN, "{}", page.body);
    assert!(page.body.contains("Sign-in failed."), "{}", page.body);
    assert!(
        b.cookie("qp_session").is_none(),
        "the expired challenge signed in"
    );
}

#[tokio::test]
async fn every_passkey_post_needs_the_csrf_token() {
    let (_, now) = test_clock(t0());
    let f = pod(now).await;
    let mut b = Browser::new(&f);
    b.get(&format!("/.account/setup?token={TOKEN}")).await;
    for path in [
        "/.account/setup/passkey/options",
        "/.account/setup/passkey",
        "/.account/login/passkey/options",
        "/.account/login/passkey",
    ] {
        let page = b
            .post(
                path,
                &[("token", TOKEN), ("label", "laptop"), ("credential", "{}")],
            )
            .await;
        assert_eq!(page.status, StatusCode::FORBIDDEN, "{path}");
        assert!(
            page.set_cookie("qp_ceremony").is_none(),
            "{path} started a ceremony"
        );
    }
}
