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
    crate::account::set_password(f.store.as_ref(), PASSWORD).await.unwrap();
    let f = f.with_account(
        AccountState::new(NamedNode::new(OWNER).unwrap(), crate::account::Setup::closed(), "https://pod.toph.so/")
            .with_clock(now),
    );
    (f, at)
}

/// A browser holding a session signed in at `at`.
async fn signed_in_at(f: &Fixture, at: SystemTime) -> Browser {
    let new = crate::account::create_session(f.store.as_ref(), "TestBrowser/1", at).await.unwrap();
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
    for section in ["<h2>Password</h2>", "<h2>Passkeys</h2>", "<h2>Sessions</h2>", "<h2>Apps</h2>"] {
        assert!(page.body.contains(section), "{section} missing from:\n{}", page.body);
    }
}

#[tokio::test]
async fn a_browser_without_a_session_signs_in_and_returns_to_the_account_page() {
    let (f, _) = pod().await;
    let mut b = Browser::new(&f);
    let page = b.get("/.account/").await;
    assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
    let login = page.location().strip_prefix("https://pod.toph.so").expect("a page on the pod").to_owned();
    assert_eq!(login, "/.account/login?return=/.account/");
    let page = super::sign_in::sign_in_at(&mut b, &login, PASSWORD).await;
    assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
    assert_eq!(page.location(), "https://pod.toph.so/.account/");
    assert_eq!(b.get("/.account/").await.status, StatusCode::OK);
}
