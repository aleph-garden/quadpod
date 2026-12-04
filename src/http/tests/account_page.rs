//! The account page: its four sections, and the changes it makes.

use super::browser::*;
use super::fixture::*;

const PASSWORD: &str = "correct horse battery staple";

fn t0() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}

/// A pod whose account holds [`PASSWORD`] and whose clock the test moves,
/// starting at [`t0`].
async fn pod() -> (Fixture, Arc<std::sync::Mutex<SystemTime>>) {
    let (at, now) = test_clock(t0());
    let f = fixture().await;
    crate::account::set_password(f.store.as_ref(), PASSWORD)
        .await
        .unwrap();
    let f = f.with_account(
        AccountState::new(
            NamedNode::new(OWNER).unwrap(),
            crate::account::Setup::closed(),
            "https://pod.toph.so/",
        )
        .with_clock(now),
    );
    (f, at)
}

/// A browser holding a session signed in at `at`.
async fn signed_in_at(f: &Fixture, at: SystemTime) -> Browser {
    let new = crate::account::create_session(f.store.as_ref(), "TestBrowser/1", at)
        .await
        .unwrap();
    let mut b = Browser::new(f);
    b.set("qp_session", &new.id);
    b
}

#[tokio::test]
async fn the_account_page_shows_its_four_sections() {
    let (f, _) = pod().await;
    let mut b = signed_in_at(&f, t0()).await;
    let page = b.get("/.account/").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert!(page.body.contains(OWNER), "{}", page.body);
    for section in [
        "<h2>Password</h2>",
        "<h2>Passkeys</h2>",
        "<h2>Sessions</h2>",
        "<h2>Apps</h2>",
    ] {
        assert!(
            page.body.contains(section),
            "{section} missing from:\n{}",
            page.body
        );
    }
}

#[tokio::test]
async fn a_browser_without_a_session_signs_in_and_returns_to_the_account_page() {
    let (f, _) = pod().await;
    let mut b = Browser::new(&f);
    let page = b.get("/.account/").await;
    assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
    let login = page
        .location()
        .strip_prefix("https://pod.toph.so")
        .expect("a page on the pod")
        .to_owned();
    assert_eq!(login, "/.account/login?return=/.account/");
    let page = super::sign_in::sign_in_at(&mut b, &login, PASSWORD).await;
    assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
    assert_eq!(page.location(), "https://pod.toph.so/.account/");
    assert_eq!(b.get("/.account/").await.status, StatusCode::OK);
}

const TEN_MINUTES: Duration = Duration::from_secs(10 * 60);
const TWO_HOURS: Duration = Duration::from_secs(2 * 60 * 60);

/// Where a credential change from a session that is not fresh sends the
/// browser.
const SIGN_IN_AGAIN: &str = "https://pod.toph.so/.account/login?return=/.account/";

/// A pod whose account holds one passkey and no password, with the clock
/// at [`t0`].
async fn passkey_only_pod() -> Fixture {
    let (_, now) = test_clock(t0());
    let f = fixture().await;
    crate::account::add_passkey(f.store.as_ref(), "laptop", &crate::account::test_passkey(1))
        .await
        .unwrap();
    f.with_account(
        AccountState::new(
            NamedNode::new(OWNER).unwrap(),
            crate::account::Setup::closed(),
            "https://pod.toph.so/",
        )
        .with_clock(now),
    )
}

async fn change_password(b: &mut Browser, password: &str) -> Page {
    let csrf = b.get("/.account/").await.field("csrf");
    b.post(
        "/.account/password",
        &[("csrf", &csrf), ("password", password)],
    )
    .await
}

async fn remove_passkey(b: &mut Browser, id: uuid::Uuid) -> Page {
    let csrf = b.get("/.account/").await.field("csrf");
    b.post(
        "/.account/passkey/remove",
        &[("csrf", &csrf), ("id", &id.to_string())],
    )
    .await
}

async fn passkey_ids(f: &Fixture) -> Vec<uuid::Uuid> {
    crate::account::passkeys(f.store.as_ref())
        .await
        .unwrap()
        .iter()
        .map(|r| r.id)
        .collect()
}

#[tokio::test]
async fn a_session_signed_in_within_ten_minutes_changes_the_password() {
    let (f, at) = pod().await;
    let mut b = signed_in_at(&f, t0()).await;
    *at.lock().unwrap() += TEN_MINUTES;
    let page = change_password(&mut b, "a brand new passphrase here").await;
    assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
    assert_eq!(page.location(), "https://pod.toph.so/.account/");
    assert!(
        crate::account::verify_password(f.store.as_ref(), "a brand new passphrase here")
            .await
            .unwrap()
    );
    assert!(!crate::account::verify_password(f.store.as_ref(), PASSWORD)
        .await
        .unwrap());
}

#[tokio::test]
async fn a_two_hour_old_session_is_sent_to_sign_in_again_before_a_password_change() {
    let (f, at) = pod().await;
    let mut b = signed_in_at(&f, t0()).await;
    *at.lock().unwrap() += TWO_HOURS;
    let page = change_password(&mut b, "a brand new passphrase here").await;
    assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
    assert_eq!(page.location(), SIGN_IN_AGAIN);
    assert!(
        crate::account::verify_password(f.store.as_ref(), PASSWORD)
            .await
            .unwrap(),
        "the password changed"
    );

    // The sign-in page shows its form to the old session, and signing in
    // there makes the change go through.
    let page =
        super::sign_in::sign_in_at(&mut b, "/.account/login?return=/.account/", PASSWORD).await;
    assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
    assert_eq!(page.location(), "https://pod.toph.so/.account/");
    let page = change_password(&mut b, "a brand new passphrase here").await;
    assert_eq!(page.location(), "https://pod.toph.so/.account/");
    assert!(
        crate::account::verify_password(f.store.as_ref(), "a brand new passphrase here")
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn a_password_that_breaks_the_rule_is_refused_on_the_account_page() {
    let (f, _) = pod().await;
    let mut b = signed_in_at(&f, t0()).await;
    let page = change_password(&mut b, "fourteen chars").await;
    assert_eq!(
        page.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        page.body
    );
    assert!(page.body.contains("15"), "{}", page.body);
    assert!(page.body.contains("<h2>Password</h2>"), "{}", page.body);
    assert!(crate::account::verify_password(f.store.as_ref(), PASSWORD)
        .await
        .unwrap());
}

#[tokio::test]
async fn a_passkey_only_account_gets_a_password() {
    let f = passkey_only_pod().await;
    let mut b = signed_in_at(&f, t0()).await;
    assert!(b.get("/.account/").await.body.contains("Set password"));
    let page = change_password(&mut b, "a brand new passphrase here").await;
    assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
    assert!(
        crate::account::verify_password(f.store.as_ref(), "a brand new passphrase here")
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn a_fresh_session_removes_a_passkey_and_an_old_one_is_sent_to_sign_in_again() {
    let (f, at) = pod().await;
    let id =
        crate::account::add_passkey(f.store.as_ref(), "laptop", &crate::account::test_passkey(1))
            .await
            .unwrap();
    let mut b = signed_in_at(&f, t0()).await;
    *at.lock().unwrap() += TWO_HOURS;
    let page = remove_passkey(&mut b, id).await;
    assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
    assert_eq!(page.location(), SIGN_IN_AGAIN);
    assert_eq!(passkey_ids(&f).await, [id], "the passkey is gone");

    let mut b = signed_in_at(&f, t0() + TWO_HOURS).await;
    assert!(b.get("/.account/").await.body.contains("laptop"));
    let page = remove_passkey(&mut b, id).await;
    assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
    assert_eq!(page.location(), "https://pod.toph.so/.account/");
    assert!(passkey_ids(&f).await.is_empty());
}

#[tokio::test]
async fn removing_the_only_credential_is_refused_with_a_message() {
    let f = passkey_only_pod().await;
    let ids = passkey_ids(&f).await;
    let mut b = signed_in_at(&f, t0()).await;
    let page = remove_passkey(&mut b, ids[0]).await;
    assert_eq!(page.status, StatusCode::CONFLICT, "{}", page.body);
    assert!(page.body.contains("last credential"), "{}", page.body);
    assert_eq!(passkey_ids(&f).await, ids, "the passkey is gone");
}

#[tokio::test]
async fn a_credential_post_without_the_csrf_token_changes_nothing() {
    let (f, _) = pod().await;
    let id =
        crate::account::add_passkey(f.store.as_ref(), "laptop", &crate::account::test_passkey(1))
            .await
            .unwrap();
    let mut b = signed_in_at(&f, t0()).await;
    let page = b
        .post(
            "/.account/password",
            &[("password", "a brand new passphrase here")],
        )
        .await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    let page = b
        .post("/.account/passkey/remove", &[("id", &id.to_string())])
        .await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    assert!(crate::account::verify_password(f.store.as_ref(), PASSWORD)
        .await
        .unwrap());
    assert_eq!(passkey_ids(&f).await, [id]);
}

mod passkeys {
    use webauthn_authenticator_rs::prelude::{CreationChallengeResponse, Url};
    use webauthn_authenticator_rs::softpasskey::SoftPasskey;
    use webauthn_authenticator_rs::WebauthnAuthenticator as _;

    use super::*;

    /// Start adding a passkey from the account page. Returns the page's
    /// CSRF token and the options page.
    async fn start(b: &mut Browser) -> (String, Page) {
        let csrf = b.get("/.account/").await.field("csrf");
        let options = b
            .post(
                "/.account/passkey/options",
                &[("csrf", &csrf), ("label", "phone")],
            )
            .await;
        (csrf, options)
    }

    /// Let a software authenticator answer `options`, a successful start.
    fn register(options: &Page) -> String {
        assert_eq!(options.status, StatusCode::OK, "{}", options.body);
        let options: CreationChallengeResponse = serde_json::from_str(&options.body).unwrap();
        let credential = SoftPasskey::new(true)
            .do_registration(Url::parse("https://pod.toph.so").unwrap(), options)
            .unwrap();
        serde_json::to_string(&credential).unwrap()
    }

    async fn finish(b: &mut Browser, csrf: &str, credential: &str) -> Page {
        b.post(
            "/.account/passkey",
            &[
                ("csrf", csrf),
                ("label", "phone"),
                ("credential", credential),
            ],
        )
        .await
    }

    #[tokio::test]
    async fn a_fresh_session_adds_a_passkey_and_existing_ones_are_excluded() {
        let (f, _) = pod().await;
        crate::account::add_passkey(f.store.as_ref(), "laptop", &crate::account::test_passkey(1))
            .await
            .unwrap();
        let mut b = signed_in_at(&f, t0()).await;
        let page = b.get("/.account/").await;
        assert!(
            page.body.contains(r#"data-options="passkey/options""#),
            "{}",
            page.body
        );
        let (csrf, options) = start(&mut b).await;
        let json: serde_json::Value = serde_json::from_str(&options.body).unwrap();
        let excluded = json["publicKey"]["excludeCredentials"]
            .as_array()
            .expect("excluded credentials");
        let stored = serde_json::to_value(crate::account::test_passkey(1)).unwrap();
        assert_eq!(excluded.len(), 1);
        assert_eq!(excluded[0]["id"], stored["cred"]["cred_id"]);

        let page = finish(&mut b, &csrf, &register(&options)).await;
        assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
        assert_eq!(page.location(), "https://pod.toph.so/.account/");
        let labels: Vec<String> = crate::account::passkeys(f.store.as_ref())
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.label)
            .collect();
        assert_eq!(labels, ["laptop", "phone"]);
    }

    #[tokio::test]
    async fn a_two_hour_old_session_starts_no_registration() {
        let (f, at) = pod().await;
        let mut b = signed_in_at(&f, t0()).await;
        *at.lock().unwrap() += TWO_HOURS;
        let (_, options) = start(&mut b).await;
        assert_eq!(options.status, StatusCode::SEE_OTHER, "{}", options.body);
        assert_eq!(options.location(), SIGN_IN_AGAIN);
        assert!(
            options.set_cookie("qp_ceremony").is_none(),
            "a ceremony started"
        );
    }

    #[tokio::test]
    async fn a_registration_finished_after_the_session_went_stale_adds_nothing() {
        let (f, at) = pod().await;
        let mut b = signed_in_at(&f, t0()).await;
        let (csrf, options) = start(&mut b).await;
        let credential = register(&options);
        *at.lock().unwrap() += TEN_MINUTES + Duration::from_secs(1);
        let page = finish(&mut b, &csrf, &credential).await;
        assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
        assert_eq!(page.location(), SIGN_IN_AGAIN);
        assert!(passkey_ids(&f).await.is_empty());
    }

    /// A registration started by one session finishes only in that session.
    #[tokio::test]
    async fn another_session_cannot_finish_a_registration() {
        let (f, _) = pod().await;
        let mut started = signed_in_at(&f, t0()).await;
        let (_, options) = start(&mut started).await;
        let credential = register(&options);
        let mut other = signed_in_at(&f, t0()).await;
        other.set("qp_ceremony", started.cookie("qp_ceremony").unwrap());
        let csrf = other.get("/.account/").await.field("csrf");
        let page = finish(&mut other, &csrf, &credential).await;
        assert_eq!(
            page.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{}",
            page.body
        );
        assert!(passkey_ids(&f).await.is_empty());
    }
}

/// The ID hash of the session `b` holds.
async fn session_hash(f: &Fixture, b: &Browser) -> String {
    let id = b.cookie("qp_session").expect("a session cookie");
    crate::account::session(f.store.as_ref(), id, &NamedNode::new(OWNER).unwrap(), t0())
        .await
        .unwrap()
        .expect("a live session")
        .session_id_hash
}

async fn end_session(b: &mut Browser, hash: &str) -> Page {
    let csrf = b.get("/.account/").await.field("csrf");
    b.post(
        "/.account/sessions/end",
        &[("csrf", &csrf), ("session", hash)],
    )
    .await
}

#[tokio::test]
async fn the_sessions_section_lists_each_session_and_marks_the_current_one() {
    let (f, _) = pod().await;
    crate::account::create_session(f.store.as_ref(), "Phone <Browser>", t0())
        .await
        .unwrap();
    let mut b = signed_in_at(&f, t0() + Duration::from_secs(60)).await;
    let page = b.get("/.account/").await;
    let sessions = &page.body
        [page.body.find("<h2>Sessions</h2>").unwrap()..page.body.find("<h2>Apps</h2>").unwrap()];
    assert!(sessions.contains("TestBrowser/1, signed in 2027-01-15T08:01:00Z, last used 2027-01-15T08:01:00Z (this session)"), "{sessions}");
    assert!(sessions.contains("Phone &lt;Browser&gt;, signed in 2027-01-15T08:00:00Z, last used 2027-01-15T08:00:00Z\n"), "{sessions}");
    assert_eq!(sessions.matches("(this session)").count(), 1, "{sessions}");
    assert_eq!(
        sessions.matches(r#"action="sessions/end""#).count(),
        2,
        "{sessions}"
    );
    assert!(sessions.contains(&session_hash(&f, &b).await), "{sessions}");
    assert!(
        !page.body.contains(b.cookie("qp_session").unwrap()),
        "the page shows the session ID"
    );
}

#[tokio::test]
async fn ending_another_session_signs_that_browser_out_on_its_next_request() {
    let (f, at) = pod().await;
    let mut laptop = signed_in_at(&f, t0()).await;
    let mut phone = signed_in_at(&f, t0()).await;
    // Ending a session needs no fresh sign-in.
    *at.lock().unwrap() += TWO_HOURS;
    let page = end_session(&mut laptop, &session_hash(&f, &phone).await).await;
    assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
    assert_eq!(page.location(), "https://pod.toph.so/.account/");
    let next = phone.get("/.account/").await;
    assert_eq!(next.status, StatusCode::SEE_OTHER, "{}", next.body);
    assert_eq!(next.location(), SIGN_IN_AGAIN);
    assert_eq!(laptop.get("/.account/").await.status, StatusCode::OK);
}

#[tokio::test]
async fn ending_the_current_session_signs_out() {
    let (f, _) = pod().await;
    let mut b = signed_in_at(&f, t0()).await;
    let id = b.cookie("qp_session").unwrap().to_owned();
    let hash = session_hash(&f, &b).await;
    let page = end_session(&mut b, &hash).await;
    assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
    assert_eq!(page.location(), "https://pod.toph.so/.account/login");
    assert!(page.set_cookie("qp_session").unwrap().contains("Max-Age=0"));
    assert!(b.cookie("qp_session").is_none());
    let mut old = Browser::new(&f);
    old.set("qp_session", &id);
    assert_eq!(
        old.get("/.account/").await.status,
        StatusCode::SEE_OTHER,
        "the session record remains"
    );
}

/// A form on another origin that ends a session carries the session
/// cookie and no token, and changes nothing.
#[tokio::test]
async fn ending_a_session_without_the_csrf_token_keeps_it() {
    let (f, _) = pod().await;
    let mut b = signed_in_at(&f, t0()).await;
    let phone = signed_in_at(&f, t0()).await;
    let hash = session_hash(&f, &phone).await;
    let page = b
        .post("/.account/sessions/end", &[("session", &hash)])
        .await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    assert_eq!(session_hash(&f, &phone).await, hash);
}

const APP: &str = "https://app.example/id";

/// The apps section of the account page `b` loads.
async fn apps_section(b: &mut Browser) -> String {
    let body = b.get("/.account/").await.body;
    body[body.find("<h2>Apps</h2>").unwrap()..].to_owned()
}

#[tokio::test]
async fn the_apps_section_lists_each_approved_app_with_its_approval_time() {
    let (f, _) = pod().await;
    let mut b = signed_in_at(&f, t0()).await;
    assert!(apps_section(&mut b).await.contains("No app is approved."));
    crate::account::approve(f.store.as_ref(), APP, t0())
        .await
        .unwrap();
    crate::account::approve(f.store.as_ref(), "https://other.example/app?a=1&b=2", t0())
        .await
        .unwrap();
    let apps = apps_section(&mut b).await;
    assert!(
        apps.contains("https://app.example/id, approved 2027-01-15T08:00:00Z"),
        "{apps}"
    );
    assert!(
        apps.contains("https://other.example/app?a=1&amp;b=2, approved 2027-01-15T08:00:00Z"),
        "{apps}"
    );
    assert_eq!(apps.matches(r#"action="apps/revoke""#).count(), 2, "{apps}");
}

#[tokio::test]
async fn a_revoked_app_reports_not_approved_and_needs_no_fresh_sign_in() {
    let (f, at) = pod().await;
    crate::account::approve(f.store.as_ref(), APP, t0())
        .await
        .unwrap();
    crate::account::approve(f.store.as_ref(), "https://app.example/other-id", t0())
        .await
        .unwrap();
    let mut b = signed_in_at(&f, t0()).await;
    *at.lock().unwrap() += TWO_HOURS;
    let csrf = b.get("/.account/").await.field("csrf");
    let page = b
        .post(
            "/.account/apps/revoke",
            &[("csrf", &csrf), ("client_id", APP)],
        )
        .await;
    assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
    assert_eq!(page.location(), "https://pod.toph.so/.account/");
    assert!(!crate::account::is_approved(f.store.as_ref(), APP)
        .await
        .unwrap());
    assert!(
        crate::account::is_approved(f.store.as_ref(), "https://app.example/other-id")
            .await
            .unwrap()
    );
    let apps = apps_section(&mut b).await;
    assert!(!apps.contains("https://app.example/id,"), "{apps}");
}

#[tokio::test]
async fn revoking_without_the_csrf_token_keeps_the_approval() {
    let (f, _) = pod().await;
    crate::account::approve(f.store.as_ref(), APP, t0())
        .await
        .unwrap();
    let mut b = signed_in_at(&f, t0()).await;
    let page = b.post("/.account/apps/revoke", &[("client_id", APP)]).await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    assert!(crate::account::is_approved(f.store.as_ref(), APP)
        .await
        .unwrap());
}
