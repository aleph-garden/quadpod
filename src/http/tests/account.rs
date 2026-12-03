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
    let req = f.owner_request("PUT", "/.account/notes")
        .header(header::CONTENT_TYPE, "text/turtle")
        .body(Body::from("<#it> <http://schema.org/name> \"x\" ."))
        .unwrap();
    assert_eq!(send(&f, req).await.status(), StatusCode::METHOD_NOT_ALLOWED);

    let listing = f.get_turtle("/").await;
    assert!(!listing.contains(".account"), "root listing names the segment:\n{listing}");
    // No graph anywhere in the store carries the segment's IRI.
    let graphs = f.store.query_solutions(
        "SELECT DISTINCT ?g WHERE { GRAPH ?g { ?s ?p ?o } }",
    ).await.unwrap();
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
            let req = f.owner_request(method, path)
                .header(header::CONTENT_TYPE, "text/turtle")
                .body(Body::from("<#it> <http://schema.org/name> \"x\" ."))
                .unwrap();
            assert_eq!(send(&f, req).await.status(), StatusCode::METHOD_NOT_ALLOWED, "{method} {path}");
        }
    }
}

/// The pages authenticate by cookie, so a request without DPoP credentials
/// reaches the route. A path with no page behind it answers 404 there,
/// where the DPoP layer would have answered 401.
#[tokio::test]
async fn an_unauthenticated_get_reaches_the_route() {
    let f = fixture().await;
    for path in PATHS {
        let req = Request::builder().uri(path).body(Body::empty()).unwrap();
        assert_eq!(send(&f, req).await.status(), StatusCode::NOT_FOUND, "GET {path}");
    }
}

/// A DPoP token the pod cannot verify is no reason to refuse a page: the
/// DPoP layer does not look at requests under the segment at all.
#[tokio::test]
async fn invalid_dpop_credentials_are_ignored_under_the_segment() {
    let f = fixture().await;
    let req = Request::builder()
        .uri("/.account/")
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
    let req = Request::builder().uri("/.accounts").body(Body::empty()).unwrap();
    assert_eq!(send(&f, req).await.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn every_answer_forbids_caching_and_framing() {
    let f = fixture().await;
    for path in PATHS {
        for method in ["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH"] {
            let req = Request::builder().method(method).uri(path).body(Body::empty()).unwrap();
            let res = send(&f, req).await;
            assert_eq!(res.headers().get(header::CACHE_CONTROL).map(|v| v.to_str().unwrap()),
                Some("no-store"), "{method} {path} answered {}", res.status());
            assert_eq!(res.headers().get(header::CONTENT_SECURITY_POLICY).map(|v| v.to_str().unwrap()),
                Some("frame-ancestors 'none'"), "{method} {path} answered {}", res.status());
        }
    }
}
