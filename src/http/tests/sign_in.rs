//! Signing in with the password, and the session that results.

use super::browser::*;
use super::fixture::*;

const PASSWORD: &str = "correct horse battery staple";

/// A pod whose account holds [`PASSWORD`].
async fn pod() -> Fixture {
    let f = fixture().await;
    crate::account::set_password(f.store.as_ref(), PASSWORD)
        .await
        .unwrap();
    f
}

/// Open the sign-in page at `uri` and submit `password` through its form.
pub(super) async fn sign_in_at(b: &mut Browser, uri: &str, password: &str) -> Page {
    let page = b.get(uri).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let mut fields = vec![
        ("password", password.to_owned()),
        ("csrf", page.field("csrf")),
    ];
    if page.body.contains("name=\"return\"") {
        fields.push(("return", page.field("return")));
    }
    let fields: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
    b.post("/.account/login", &fields).await
}

pub(super) async fn sign_in(b: &mut Browser, password: &str) -> Page {
    sign_in_at(b, "/.account/login", password).await
}

/// The session the browser's session cookie names, read from the store.
pub(super) async fn session_of(f: &Fixture, b: &Browser) -> Option<crate::account::SignedIn> {
    let id = b.cookie("qp_session")?;
    crate::account::session(
        f.store.as_ref(),
        id,
        &NamedNode::new(OWNER).unwrap(),
        std::time::SystemTime::now(),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn the_right_password_signs_in_as_the_owner() {
    let f = pod().await;
    let mut b = Browser::new(&f);
    let page = sign_in(&mut b, PASSWORD).await;
    assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
    assert_eq!(page.location(), "https://pod.toph.so/.account/");
    let s = session_of(&f, &b).await.expect("a session");
    assert_eq!(s.webid.as_str(), OWNER);
    let home = b.get("/.account/").await;
    assert!(home.body.contains(OWNER), "{}", home.body);
}

#[tokio::test]
async fn the_session_cookie_is_http_only_secure_lax_and_scoped_to_the_segment() {
    let f = pod().await;
    let mut b = Browser::new(&f);
    let cookie = sign_in(&mut b, PASSWORD)
        .await
        .set_cookie("qp_session")
        .expect("a session cookie");
    for attribute in ["HttpOnly", "Secure", "SameSite=Lax", "Path=/.account/"] {
        assert!(
            cookie.split("; ").any(|a| a == attribute),
            "{attribute} missing from {cookie}"
        );
    }
    // 256 bits in unpadded base64url.
    let id = cookie
        .split(';')
        .next()
        .unwrap()
        .strip_prefix("qp_session=")
        .unwrap();
    assert_eq!(id.len(), 43, "{cookie}");
}

/// Every failed sign-in answers with the same status and the same page, so
/// none tells which part was wrong.
#[tokio::test]
async fn every_failure_answers_alike_and_creates_no_session() {
    let mut answers = Vec::new();
    for (password, stored) in [
        ("a wrong password of length", true),
        ("short", true),
        (PASSWORD, false),
        ("", true),
    ] {
        let f = if stored { pod().await } else { fixture().await };
        let mut b = Browser::new(&f);
        let page = sign_in(&mut b, password).await;
        assert!(
            b.cookie("qp_session").is_none(),
            "{password:?} created a session"
        );
        let body = page.body.replace(&page.field("csrf"), "CSRF");
        answers.push((page.status, body));
    }
    assert_eq!(answers[0].0, StatusCode::FORBIDDEN);
    assert!(answers[0].1.contains("Sign-in failed"), "{}", answers[0].1);
    for a in &answers[1..] {
        assert_eq!(a, &answers[0]);
    }
}

/// A session ID the client held before signing in, made up or real, does
/// not name the session the sign-in creates.
#[tokio::test]
async fn a_sign_in_issues_a_new_session_id() {
    let f = pod().await;
    let mut b = Browser::new(&f);
    b.set("qp_session", "chosen-by-an-attacker");
    sign_in(&mut b, PASSWORD).await;
    let first = b.cookie("qp_session").unwrap().to_owned();
    assert_ne!(first, "chosen-by-an-attacker");
    let mut stale = Browser::new(&f);
    stale.set("qp_session", "chosen-by-an-attacker");
    assert!(session_of(&f, &stale).await.is_none());

    // Signing in again with a valid session replaces it.
    let csrf = session_of(&f, &b).await.unwrap().csrf;
    let page = b
        .post(
            "/.account/login",
            &[("password", PASSWORD), ("csrf", &csrf)],
        )
        .await;
    assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
    let second = b.cookie("qp_session").unwrap().to_owned();
    assert_ne!(second, first);
    let mut old = Browser::new(&f);
    old.set("qp_session", &first);
    assert!(
        session_of(&f, &old).await.is_none(),
        "the earlier session still exists"
    );
}

#[tokio::test]
async fn a_signed_in_browser_opening_the_sign_in_page_goes_to_the_account_page() {
    let f = pod().await;
    let mut b = Browser::new(&f);
    sign_in(&mut b, PASSWORD).await;
    let page = b.get("/.account/login").await;
    assert_eq!(page.status, StatusCode::SEE_OTHER);
    assert_eq!(page.location(), "https://pod.toph.so/.account/");
}

/// Once signed in, a POST echoes the session's CSRF token. A double-submit
/// pair no longer passes, so a cookie planted from a sibling origin passes
/// no signed-in POST.
#[tokio::test]
async fn a_signed_in_post_needs_the_session_csrf_token() {
    let f = pod().await;
    let mut b = Browser::new(&f);
    sign_in(&mut b, PASSWORD).await;
    let csrf = session_of(&f, &b).await.unwrap().csrf;
    assert_eq!(
        b.post("/.account/notes", &[("csrf", &csrf)]).await.status,
        StatusCode::NOT_FOUND
    );
    b.set("csrf", "planted-double-submit-token");
    let page = b
        .post(
            "/.account/notes",
            &[("csrf", "planted-double-submit-token")],
        )
        .await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn signing_out_deletes_the_record_and_clears_the_cookie() {
    let f = pod().await;
    let mut b = Browser::new(&f);
    sign_in(&mut b, PASSWORD).await;
    let id = b.cookie("qp_session").unwrap().to_owned();
    let csrf = b.get("/.account/").await.field("csrf");
    let page = b.post("/.account/logout", &[("csrf", &csrf)]).await;
    assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
    let cleared = page
        .set_cookie("qp_session")
        .expect("the cookie is cleared");
    for attribute in ["Max-Age=0", "Path=/.account/"] {
        assert!(
            cleared.split("; ").any(|a| a == attribute),
            "{attribute} missing from {cleared}"
        );
    }
    assert!(b.cookie("qp_session").is_none());
    let mut old = Browser::new(&f);
    old.set("qp_session", &id);
    assert!(
        session_of(&f, &old).await.is_none(),
        "the session record remains"
    );
    assert_eq!(
        b.get("/.account/").await.status,
        StatusCode::SEE_OTHER,
        "the browser is still signed in"
    );
}

/// A form on another origin that posts the sign-out carries the session
/// cookie and no token, and changes nothing.
#[tokio::test]
async fn a_sign_out_without_the_csrf_token_keeps_the_session() {
    let f = pod().await;
    let mut b = Browser::new(&f);
    sign_in(&mut b, PASSWORD).await;
    let page = b.post("/.account/logout", &[]).await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    assert!(session_of(&f, &b).await.is_some());
}

/// The URL-encoded form of `s`, for a query parameter.
fn encoded(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[tokio::test]
async fn a_return_target_under_the_segment_is_where_sign_in_goes() {
    let f = pod().await;
    let target = "/.account/authorize?client_id=https%3A%2F%2Fapp.example%2Fid";
    let mut b = Browser::new(&f);
    let page = sign_in_at(
        &mut b,
        &format!("/.account/login?return={}", encoded(target)),
        PASSWORD,
    )
    .await;
    assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
    assert_eq!(page.location(), format!("https://pod.toph.so{target}"));
    // A signed-in browser opening the sign-in page goes there too.
    let page = b
        .get(&format!(
            "/.account/login?return={}",
            encoded("/.account/sessions")
        ))
        .await;
    assert_eq!(page.location(), "https://pod.toph.so/.account/sessions");
}

#[tokio::test]
async fn a_return_target_off_the_segment_falls_back_to_the_account_page() {
    for target in [
        "https://evil.example/",
        "//evil.example/",
        "/\\evil.example/",
        "/.account/../x",
        "/.account/%2e%2e/x",
        "/.account/./../x",
        "/.account/..",
        "/.accounts/x",
        "/notes/",
        "javascript:alert(1)",
        "/.account/\nSet-Cookie: x=y",
    ] {
        let f = pod().await;
        let mut b = Browser::new(&f);
        let page = sign_in_at(
            &mut b,
            &format!("/.account/login?return={}", encoded(target)),
            PASSWORD,
        )
        .await;
        assert_eq!(
            page.status,
            StatusCode::SEE_OTHER,
            "{target:?}: {}",
            page.body
        );
        assert_eq!(
            page.location(),
            "https://pod.toph.so/.account/",
            "{target:?}"
        );
    }
}

/// A pod whose account holds [`PASSWORD`] and whose clock the test moves.
async fn pod_at(now: crate::http::account::Clock) -> Fixture {
    let f = pod().await;
    f.with_account(
        AccountState::new(
            NamedNode::new(OWNER).unwrap(),
            crate::account::Setup::closed(),
            "https://pod.toph.so/",
        )
        .with_clock(now),
    )
}

fn t0() -> std::time::SystemTime {
    std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_800_000_000)
}

#[tokio::test]
async fn after_a_failure_the_next_attempt_waits_and_is_not_checked() {
    let (at, now) = test_clock(t0());
    let f = pod_at(now).await;
    let mut b = Browser::from(&f, "203.0.113.7:4711");
    assert_eq!(
        sign_in(&mut b, "a wrong password of length").await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        sign_in(&mut b, "a wrong password of length").await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    *at.lock().unwrap() += std::time::Duration::from_secs(1);
    assert_eq!(
        sign_in(&mut b, "a wrong password of length").await.status,
        StatusCode::FORBIDDEN
    );
    // Two consecutive failures: the right password inside the window is
    // refused unchecked, and the page says when to retry.
    let page = sign_in(&mut b, PASSWORD).await;
    assert_eq!(page.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(page.headers[header::RETRY_AFTER], "2");
    assert!(page.body.contains("2 seconds"), "{}", page.body);
    assert!(b.cookie("qp_session").is_none());
    *at.lock().unwrap() += std::time::Duration::from_secs(2);
    assert_eq!(
        sign_in(&mut b, PASSWORD).await.status,
        StatusCode::SEE_OTHER
    );
    // The success reset the delay to one second.
    let mut again = Browser::from(&f, "203.0.113.7:4712");
    assert_eq!(
        sign_in(&mut again, "a wrong password of length")
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    *at.lock().unwrap() += std::time::Duration::from_secs(1);
    assert_eq!(
        sign_in(&mut again, PASSWORD).await.status,
        StatusCode::SEE_OTHER
    );
}

#[tokio::test]
async fn a_throttled_ip_does_not_keep_another_from_signing_in() {
    let (_, now) = test_clock(t0());
    let f = pod_at(now).await;
    let mut attacker = Browser::from(&f, "203.0.113.7:4711");
    assert_eq!(
        sign_in(&mut attacker, "a wrong password of length")
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        sign_in(&mut attacker, PASSWORD).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    let mut owner = Browser::from(&f, "[2001:db8::1]:443");
    assert_eq!(
        sign_in(&mut owner, PASSWORD).await.status,
        StatusCode::SEE_OTHER
    );
}
