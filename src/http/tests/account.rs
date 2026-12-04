//! The reserved `/.account/` segment: the pod's own pages, which LDP never
//! reaches. Routing refuses every method but GET and POST, the DPoP layer
//! lets every request through, and every answer forbids caching and framing.
//!
//! That the segment is reserved in the URI space itself, so no `Slug` can
//! allocate it, is pinned in `crate::space` and in `containers.rs`.

use super::fixture::*;

/// Every spelling the router knows for the segment: the two bare forms and
/// a path below it.
const PATHS: [&str; 3] = ["/.account", "/.account/", "/.account/notes"];

async fn send(f: &Fixture, req: Request<Body>) -> axum::response::Response {
    f.app.clone().oneshot(req).await.unwrap()
}

#[tokio::test]
async fn a_put_with_root_write_answers_405_and_creates_nothing() {
    let f = fixture().await;
    let req = f
        .owner_request("PUT", "/.account/notes")
        .header(header::CONTENT_TYPE, "text/turtle")
        .body(Body::from("<#it> <http://schema.org/name> \"x\" ."))
        .unwrap();
    assert_eq!(send(&f, req).await.status(), StatusCode::METHOD_NOT_ALLOWED);

    let listing = f.get_turtle("/").await;
    assert!(
        !listing.contains(".account"),
        "root listing names the segment:\n{listing}"
    );
    // No graph anywhere in the store carries the segment's IRI.
    let graphs = f
        .store
        .query_solutions("SELECT DISTINCT ?g WHERE { GRAPH ?g { ?s ?p ?o } }")
        .await
        .unwrap();
    for s in graphs {
        let g = s.get("g").unwrap().to_string();
        assert!(!g.contains("/.account"), "a write reached the store: {g}");
    }
}

#[tokio::test]
async fn every_method_but_get_and_post_answers_405() {
    let f = fixture().await;
    for path in PATHS {
        for method in ["PUT", "DELETE", "PATCH"] {
            let req = f
                .owner_request(method, path)
                .header(header::CONTENT_TYPE, "text/turtle")
                .body(Body::from("<#it> <http://schema.org/name> \"x\" ."))
                .unwrap();
            assert_eq!(
                send(&f, req).await.status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "{method} {path}"
            );
        }
    }
}

/// The pages authenticate by cookie, so a request without DPoP credentials
/// reaches the route, where the DPoP layer would have answered 401. A path
/// with no page behind it answers 404 there.
#[tokio::test]
async fn an_unauthenticated_get_reaches_the_route() {
    let f = fixture().await;
    for path in PATHS {
        let req = Request::builder().uri(path).body(Body::empty()).unwrap();
        assert_ne!(
            send(&f, req).await.status(),
            StatusCode::UNAUTHORIZED,
            "GET {path}"
        );
    }
    let req = Request::builder()
        .uri("/.account/notes")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&f, req).await.status(), StatusCode::NOT_FOUND);
}

/// A DPoP token the pod cannot verify is no reason to refuse a page: the
/// DPoP layer does not look at requests under the segment at all.
#[tokio::test]
async fn invalid_dpop_credentials_are_ignored_under_the_segment() {
    let f = fixture().await;
    let req = Request::builder()
        .uri("/.account/notes")
        .header(header::AUTHORIZATION, "DPoP not-a-token")
        .header("dpop", "not-a-proof")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&f, req).await.status(), StatusCode::NOT_FOUND);
}

/// A name that only starts with the segment's name is an ordinary resource,
/// and the DPoP layer still guards it.
#[tokio::test]
async fn a_near_miss_is_an_ordinary_guarded_resource() {
    let f = fixture().await;
    let req = Request::builder()
        .uri("/.accounts")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&f, req).await.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn every_answer_forbids_caching_and_framing() {
    let f = fixture().await;
    for path in PATHS {
        for method in ["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH"] {
            let req = Request::builder()
                .method(method)
                .uri(path)
                .body(Body::empty())
                .unwrap();
            let res = send(&f, req).await;
            assert_eq!(
                res.headers()
                    .get(header::CACHE_CONTROL)
                    .map(|v| v.to_str().unwrap()),
                Some("no-store"),
                "{method} {path} answered {}",
                res.status()
            );
            assert_eq!(
                res.headers()
                    .get(header::CONTENT_SECURITY_POLICY)
                    .map(|v| v.to_str().unwrap()),
                Some("frame-ancestors 'none'"),
                "{method} {path} answered {}",
                res.status()
            );
        }
    }
}

/// Every quad in the store, for comparing its state before and after a
/// request.
async fn all_quads(f: &Fixture) -> Vec<String> {
    let mut quads: Vec<String> = f
        .store
        .query_solutions("SELECT ?g ?s ?p ?o WHERE { GRAPH ?g { ?s ?p ?o } }")
        .await
        .unwrap()
        .iter()
        .map(|s| format!("{s:?}"))
        .collect();
    quads.sort();
    quads
}

/// A form POST to `path` with an optional CSRF cookie and an optional CSRF
/// form field.
fn form_post(path: &str, cookie: Option<&str>, field: Option<&str>) -> Request<Body> {
    let mut b = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, format!("theme=dark; csrf={c}"));
    }
    let body = match field {
        Some(v) => format!("password=x&csrf={v}"),
        None => "password=x".to_owned(),
    };
    b.body(Body::from(body)).unwrap()
}

#[tokio::test]
async fn a_post_without_a_valid_csrf_token_is_refused_and_changes_nothing() {
    let f = fixture().await;
    let before = all_quads(&f).await;
    let token = "aGVsbG8tdGhpcy1pcy1hLXRva2VuLW9mLTMyLWJ5dGVz";
    for (cookie, field, case) in [
        (None, None, "no token at all"),
        (Some(token), None, "a cookie without the field"),
        (None, Some(token), "the field without a cookie"),
        (
            Some(token),
            Some("bm90LXRoZS1zYW1lLXRva2VuLWF0LWFsbC1ub3Qtb25l"),
            "a field that differs",
        ),
        (Some(token), Some(&token[..20]), "a field that is a prefix"),
        (Some(""), Some(""), "two empty values"),
    ] {
        for path in PATHS {
            let res = send(&f, form_post(path, cookie, field)).await;
            assert_eq!(res.status(), StatusCode::FORBIDDEN, "{case}, POST {path}");
        }
    }
    assert_eq!(
        all_quads(&f).await,
        before,
        "a refused POST changed the store"
    );
}

/// A matching cookie and field pass the check, and the request reaches the
/// route: no path has a form, so it answers 404.
#[tokio::test]
async fn a_post_with_a_matching_double_submit_token_reaches_the_route() {
    let f = fixture().await;
    let (token, _) = crate::http::account::csrf::issue();
    for path in PATHS {
        let res = send(&f, form_post(path, Some(&token), Some(&token))).await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "POST {path}");
    }
}

/// The cookie that carries a fresh token is short-lived, scoped to the
/// segment, and never readable by script or sent cross-site.
#[tokio::test]
async fn an_issued_token_is_random_and_its_cookie_is_scoped_to_the_segment() {
    let (token, cookie) = crate::http::account::csrf::issue();
    let (other, _) = crate::http::account::csrf::issue();
    assert_ne!(token, other, "two issued tokens are the same");
    // 256 bits in unpadded base64url.
    assert_eq!(token.len(), 43, "{token}");
    let cookie = cookie.to_str().unwrap();
    assert!(cookie.starts_with(&format!("csrf={token};")), "{cookie}");
    for attribute in [
        "Path=/.account/",
        "Max-Age=3600",
        "HttpOnly",
        "Secure",
        "SameSite=Strict",
    ] {
        assert!(
            cookie.split("; ").any(|a| a == attribute),
            "{attribute} missing from {cookie}"
        );
    }
}
