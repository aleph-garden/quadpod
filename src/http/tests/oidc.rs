//! The OIDC protocol endpoints under `/.account/`: registration, the
//! authorization flow with sign-in and consent, the token endpoint, and
//! logout, driven over HTTP the way a Solid app and a browser drive them.

use std::collections::HashMap;

use super::browser::*;
use super::fixture::*;
use crate::op::client::tests::{document, StaticFetcher, APP};

const PASSWORD: &str = "correct horse battery staple";
const VERIFIER: &str = "dBjftJeZ4CVP-mJ0kz2Ytiz4ZY8iQpfR0bsGBdYB8ZU";
/// The base64url SHA-256 of [`VERIFIER`], computed with `sha256sum`.
const CHALLENGE: &str = "Twec__hYJqfrkgZHXsUc1skVWOYq36nfLSjcD7viUD0";
const CALLBACK: &str = "https://app.example/callback";
const OTHER_APP: &str = "https://b.example/id";

/// A pod running as its own OP, whose account holds [`PASSWORD`], and whose
/// Client ID Documents come from a static map holding [`APP`] and
/// [`OTHER_APP`].
struct Pod {
    f: Fixture,
    key_path: std::path::PathBuf,
}

impl Drop for Pod {
    fn drop(&mut self) {
        std::fs::remove_file(&self.key_path).ok();
    }
}

async fn pod() -> Pod {
    let (f, _, key_path) = fixture_with_op().await;
    let fetcher = StaticFetcher::serving(APP, document(APP));
    fetcher.put(OTHER_APP, {
        let mut d = document(OTHER_APP);
        d["redirect_uris"] = serde_json::json!(["https://b.example/callback"]);
        d
    });
    let account = AccountState::new(
        NamedNode::new(OWNER).unwrap(),
        crate::account::Setup::closed(),
        "https://pod.toph.so/",
    )
    .with_fetcher(fetcher);
    let f = f.with_account(account);
    crate::account::set_password(f.store.as_ref(), PASSWORD)
        .await
        .unwrap();
    Pod { f, key_path }
}

/// The authorization request path for `client_id` with `extra` parameters,
/// `state=xyz` and the PKCE challenge.
fn authorize_path(client_id: &str, redirect_uri: &str, extra: &[(&str, &str)]) -> String {
    let mut params = vec![
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("response_type", "code"),
        ("scope", "openid webid offline_access"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
        ("state", "xyz"),
    ];
    params.extend_from_slice(extra);
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(&params)
        .finish();
    format!("/.account/authorize?{query}")
}

/// The path and query of `url`, an absolute URL on the pod.
fn on_pod(url: &str) -> &str {
    url.strip_prefix("https://pod.toph.so")
        .unwrap_or_else(|| panic!("{url} is not on the pod"))
}

/// The query parameters of `url`.
fn query_of(url: &str) -> HashMap<String, String> {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

/// Sign in and approve `client_id` through the flow, as far as each step is
/// still needed, returning the code.
async fn log_in(b: &mut Browser, client_id: &str, redirect_uri: &str) -> String {
    let mut page = b.get(&authorize_path(client_id, redirect_uri, &[])).await;
    for _ in 0..4 {
        if page.status == StatusCode::OK {
            page = b
                .post(
                    "/.account/authorize",
                    &[
                        ("csrf", &page.field("csrf")),
                        ("query", &page.field("query")),
                        ("decision", "approve"),
                    ],
                )
                .await;
            continue;
        }
        assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
        let next = page.location().to_owned();
        if next.starts_with(redirect_uri) {
            return query_of(&next)["code"].clone();
        }
        page = if next.contains("/.account/login") {
            super::sign_in::sign_in_at(b, on_pod(&next), PASSWORD).await
        } else {
            b.get(on_pod(&next)).await
        };
    }
    panic!("the flow did not end at {redirect_uri}");
}

/// POST `fields` to the token endpoint with a fresh DPoP proof from `key`.
async fn token(
    p: &Pod,
    key: &crate::auth::testsupport::TestClient,
    fields: &[(&str, &str)],
) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
    let proof = key.mint_dpop(
        "https://pod.toph.so/.account/token",
        "POST",
        now_unix(),
        &uuid::Uuid::new_v4().to_string(),
    );
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish();
    let req = Request::builder()
        .method("POST")
        .uri("/.account/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ORIGIN, "https://app.example")
        .header("dpop", proof)
        .body(Body::from(body))
        .unwrap();
    let res = p.f.app.clone().oneshot(req).await.unwrap();
    let (status, headers) = (res.status(), res.headers().clone());
    let text = body_string(res).await;
    (
        status,
        headers,
        serde_json::from_str(&text).unwrap_or(serde_json::Value::Null),
    )
}

async fn exchange(
    p: &Pod,
    key: &crate::auth::testsupport::TestClient,
    client_id: &str,
    redirect_uri: &str,
    code: &str,
) -> serde_json::Value {
    let (status, _, body) = token(
        p,
        key,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("client_id", client_id),
            ("redirect_uri", redirect_uri),
            ("code_verifier", VERIFIER),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

#[tokio::test]
async fn every_protocol_path_answers_404_with_the_op_off() {
    let f = fixture().await;
    for path in [
        "/.account/authorize",
        "/.account/token",
        "/.account/register",
        "/.account/end-session",
        "/.account/end-session/confirm",
    ] {
        for method in ["GET", "POST", "OPTIONS"] {
            let req = Request::builder()
                .method(method)
                .uri(path)
                .body(Body::empty())
                .unwrap();
            let res = f.app.clone().oneshot(req).await.unwrap();
            assert_eq!(res.status(), StatusCode::NOT_FOUND, "{method} {path}");
        }
    }
}

#[tokio::test]
async fn a_preflight_from_another_origin_is_answered_for_the_token_and_registration_endpoints() {
    let p = pod().await;
    for path in ["/.account/token", "/.account/register"] {
        let req = Request::builder()
            .method("OPTIONS")
            .uri(path)
            .header(header::ORIGIN, "https://app.example")
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "content-type, dpop")
            .body(Body::empty())
            .unwrap();
        let res = p.f.app.clone().oneshot(req).await.unwrap();
        assert!(res.status().is_success(), "{path}: {}", res.status());
        let h = res.headers();
        assert_eq!(
            h[header::ACCESS_CONTROL_ALLOW_ORIGIN],
            "https://app.example"
        );
        assert_eq!(h[header::ACCESS_CONTROL_ALLOW_METHODS], "POST");
        assert!(h[header::ACCESS_CONTROL_ALLOW_HEADERS]
            .to_str()
            .unwrap()
            .contains("DPoP"));
    }
}

async fn register(p: &Pod, body: serde_json::Value) -> (StatusCode, serde_json::Value) {
    let req = Request::builder()
        .method("POST")
        .uri("/.account/register")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let res = p.f.app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    (
        status,
        serde_json::from_str(&body_string(res).await).unwrap(),
    )
}

#[tokio::test]
async fn registration_issues_a_public_client_id_without_a_secret() {
    let p = pod().await;
    let (status, body) = register(
        &p,
        serde_json::json!({
            "redirect_uris": ["https://app.example/cb", "http://127.0.0.1:8123/cb"],
            "token_endpoint_auth_method": "client_secret_basic",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(body["client_id"].as_str().unwrap().starts_with("urn:uuid:"));
    assert_eq!(body["token_endpoint_auth_method"], "none");
    assert!(body.get("client_secret").is_none());
    assert_eq!(
        body["redirect_uris"],
        serde_json::json!(["https://app.example/cb", "http://127.0.0.1:8123/cb"])
    );

    let (status, body) = register(&p, serde_json::json!({ "client_name": "No redirect" })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_redirect_uri");
}

#[tokio::test]
async fn a_signed_out_owner_signs_in_approves_and_the_app_gets_a_code_with_state_and_iss() {
    let p = pod().await;
    let mut b = Browser::new(&p.f);
    let start = b.get(&authorize_path(APP, CALLBACK, &[])).await;
    assert_eq!(start.status, StatusCode::SEE_OTHER);
    assert!(
        start
            .location()
            .starts_with("https://pod.toph.so/.account/login?return="),
        "{}",
        start.location()
    );

    let signed_in = super::sign_in::sign_in_at(&mut b, on_pod(start.location()), PASSWORD).await;
    assert!(
        signed_in
            .location()
            .starts_with("https://pod.toph.so/.account/authorize?"),
        "{}",
        signed_in.location()
    );
    let consent = b.get(on_pod(signed_in.location())).await;
    assert_eq!(consent.status, StatusCode::OK, "{}", consent.body);
    assert!(
        consent.body.contains(APP),
        "the consent page names the client ID"
    );
    assert!(
        consent.body.contains("https://app.example"),
        "the consent page names where the login goes"
    );

    let approved = b
        .post(
            "/.account/authorize",
            &[
                ("csrf", &consent.field("csrf")),
                ("query", &consent.field("query")),
                ("decision", "approve"),
            ],
        )
        .await;
    assert_eq!(approved.status, StatusCode::SEE_OTHER, "{}", approved.body);
    let q = query_of(approved.location());
    assert!(approved.location().starts_with(CALLBACK));
    assert_eq!(q["state"], "xyz");
    assert_eq!(q["iss"], "https://pod.toph.so/");
    assert!(q.contains_key("code"));

    let again = b.get(&authorize_path(APP, CALLBACK, &[])).await;
    assert_eq!(
        again.status,
        StatusCode::SEE_OTHER,
        "an approved app shows no page"
    );
    assert!(query_of(again.location()).contains_key("code"));
}

#[tokio::test]
async fn declining_tells_the_app_access_denied_and_records_nothing() {
    let p = pod().await;
    let mut b = Browser::new(&p.f);
    super::sign_in::sign_in(&mut b, PASSWORD).await;
    let consent = b.get(&authorize_path(APP, CALLBACK, &[])).await;
    assert_eq!(consent.status, StatusCode::OK);
    let declined = b
        .post(
            "/.account/authorize",
            &[
                ("csrf", &consent.field("csrf")),
                ("query", &consent.field("query")),
                ("decision", "decline"),
            ],
        )
        .await;
    assert_eq!(query_of(declined.location())["error"], "access_denied");
    assert!(!crate::account::is_approved(p.f.store.as_ref(), APP)
        .await
        .unwrap());
}

#[tokio::test]
async fn a_consent_post_without_the_csrf_token_approves_nothing() {
    let p = pod().await;
    let mut b = Browser::new(&p.f);
    super::sign_in::sign_in(&mut b, PASSWORD).await;
    let consent = b.get(&authorize_path(APP, CALLBACK, &[])).await;
    let forged = b
        .post(
            "/.account/authorize",
            &[("query", &consent.field("query")), ("decision", "approve")],
        )
        .await;
    assert_eq!(forged.status, StatusCode::FORBIDDEN);
    assert!(!crate::account::is_approved(p.f.store.as_ref(), APP)
        .await
        .unwrap());
}

#[tokio::test]
async fn a_silent_request_redirects_with_login_or_consent_required() {
    let p = pod().await;
    let mut b = Browser::new(&p.f);
    let silent = b
        .get(&authorize_path(APP, CALLBACK, &[("prompt", "none")]))
        .await;
    assert_eq!(query_of(silent.location())["error"], "login_required");
    super::sign_in::sign_in(&mut b, PASSWORD).await;
    let silent = b
        .get(&authorize_path(APP, CALLBACK, &[("prompt", "none")]))
        .await;
    assert_eq!(query_of(silent.location())["error"], "consent_required");
}

#[tokio::test]
async fn an_unlisted_redirect_uri_gets_the_pods_error_page_and_no_redirect() {
    let p = pod().await;
    let mut b = Browser::new(&p.f);
    let page = b
        .get(&authorize_path(APP, "https://app.example/callback/", &[]))
        .await;
    assert_eq!(page.status, StatusCode::BAD_REQUEST);
    assert!(page.headers.get(header::LOCATION).is_none());
    let page = b.get(&authorize_path("my-app", CALLBACK, &[])).await;
    assert_eq!(page.status, StatusCode::BAD_REQUEST);
    assert!(page.headers.get(header::LOCATION).is_none());
}

#[tokio::test]
async fn the_consent_page_of_a_registered_client_marks_its_name_as_its_own_claim() {
    let p = pod().await;
    let (_, reg) = register(&p, serde_json::json!({ "redirect_uris": ["https://evil.example/cb"], "client_name": "Pod Browser" })).await;
    let client_id = reg["client_id"].as_str().unwrap().to_owned();
    let mut b = Browser::new(&p.f);
    super::sign_in::sign_in(&mut b, PASSWORD).await;
    let consent = b
        .get(&authorize_path(&client_id, "https://evil.example/cb", &[]))
        .await;
    assert_eq!(consent.status, StatusCode::OK, "{}", consent.body);
    assert!(
        consent
            .body
            .contains("<strong>https://evil.example</strong>"),
        "{}",
        consent.body
    );
    assert!(
        consent
            .body
            .contains("“Pod Browser”. The pod has not verified this."),
        "{}",
        consent.body
    );
    assert!(
        consent
            .body
            .contains("issued this client ID when the app registered itself"),
        "{}",
        consent.body
    );
}

#[tokio::test]
async fn the_access_token_from_the_flow_reads_the_pod_as_the_owner() {
    let p = pod().await;
    let mut b = Browser::new(&p.f);
    let code = log_in(&mut b, APP, CALLBACK).await;
    let key = crate::auth::testsupport::TestClient::new();
    let tokens = exchange(&p, &key, APP, CALLBACK, &code).await;
    let at = tokens["access_token"].as_str().unwrap();
    let proof = key.mint_dpop(
        "https://pod.toph.so/",
        "GET",
        now_unix(),
        &uuid::Uuid::new_v4().to_string(),
    );
    let req = Request::builder()
        .uri("/")
        .header(header::AUTHORIZATION, format!("DPoP {at}"))
        .header("dpop", proof)
        .header(header::ACCEPT, "text/turtle")
        .body(Body::empty())
        .unwrap();
    let res = p.f.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(
        res.headers()["wac-allow"]
            .to_str()
            .unwrap()
            .contains("user=\"read write append control\""),
        "{:?}",
        res.headers()
    );
}

#[tokio::test]
async fn the_token_endpoint_answers_cross_origin_with_no_store_and_ignores_the_session_cookie() {
    let p = pod().await;
    let mut b = Browser::new(&p.f);
    let code = log_in(&mut b, APP, CALLBACK).await;
    let key = crate::auth::testsupport::TestClient::new();
    let (status, headers, body) = token(
        &p,
        &key,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("client_id", APP),
            ("redirect_uri", CALLBACK),
            ("code_verifier", VERIFIER),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        headers[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        "https://app.example"
    );

    let proof = key.mint_dpop(
        "https://pod.toph.so/.account/token",
        "POST",
        now_unix(),
        &uuid::Uuid::new_v4().to_string(),
    );
    let req = Request::builder()
        .method("POST")
        .uri("/.account/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, format!("qp_session={}", b.cookie("qp_session").unwrap()))
        .header("dpop", proof)
        .body(Body::from(format!("grant_type=authorization_code&code=nope&client_id={}&redirect_uri={}&code_verifier={VERIFIER}",
            url::form_urlencoded::byte_serialize(APP.as_bytes()).collect::<String>(),
            url::form_urlencoded::byte_serialize(CALLBACK.as_bytes()).collect::<String>())))
        .unwrap();
    let res = p.f.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = serde_json::from_str(&body_string(res).await).unwrap();
    assert_eq!(body["error"], "invalid_grant");
}

/// An ID Token the pod issued to `client_id`, from a full login.
async fn logged_in_app(
    p: &Pod,
    b: &mut Browser,
    client_id: &str,
    redirect_uri: &str,
) -> (String, String, crate::auth::testsupport::TestClient) {
    let code = log_in(b, client_id, redirect_uri).await;
    let key = crate::auth::testsupport::TestClient::new();
    let tokens = exchange(p, &key, client_id, redirect_uri, &code).await;
    (
        tokens["id_token"].as_str().unwrap().to_owned(),
        tokens["refresh_token"].as_str().unwrap().to_owned(),
        key,
    )
}

async fn refreshes(
    p: &Pod,
    key: &crate::auth::testsupport::TestClient,
    client_id: &str,
    refresh: &str,
) -> bool {
    token(
        p,
        key,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh),
            ("client_id", client_id),
        ],
    )
    .await
    .0 == StatusCode::OK
}

#[tokio::test]
async fn logout_with_a_hint_ends_the_session_and_the_apps_refresh_tokens_only() {
    let p = pod().await;
    let mut b = Browser::new(&p.f);
    let (hint_a, refresh_a, key_a) = logged_in_app(&p, &mut b, APP, CALLBACK).await;
    let (_, refresh_b, key_b) =
        logged_in_app(&p, &mut b, OTHER_APP, "https://b.example/callback").await;

    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("id_token_hint", hint_a.as_str()),
            ("post_logout_redirect_uri", "https://app.example/bye"),
            ("state", "s1"),
        ])
        .finish();
    let out = b.get(&format!("/.account/end-session?{query}")).await;
    assert_eq!(out.status, StatusCode::SEE_OTHER, "{}", out.body);
    assert_eq!(out.location(), "https://app.example/bye?state=s1");
    assert!(
        super::sign_in::session_of(&p.f, &b).await.is_none(),
        "the session ended"
    );
    assert!(
        !refreshes(&p, &key_a, APP, &refresh_a).await,
        "A's refresh token went"
    );
    assert!(
        refreshes(&p, &key_b, OTHER_APP, &refresh_b).await,
        "B's refresh token stays"
    );
}

#[tokio::test]
async fn a_hint_for_another_app_than_client_id_ends_nothing() {
    let p = pod().await;
    let mut b = Browser::new(&p.f);
    let (hint_a, _, _) = logged_in_app(&p, &mut b, APP, CALLBACK).await;
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([("id_token_hint", hint_a.as_str()), ("client_id", OTHER_APP)])
        .finish();
    let out = b.get(&format!("/.account/end-session?{query}")).await;
    assert_eq!(out.status, StatusCode::BAD_REQUEST);
    assert!(super::sign_in::session_of(&p.f, &b).await.is_some());
}

#[tokio::test]
async fn a_logout_link_without_a_hint_asks_first_and_an_unlisted_uri_ends_on_the_pods_page() {
    let p = pod().await;
    let mut b = Browser::new(&p.f);
    super::sign_in::sign_in(&mut b, PASSWORD).await;
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("client_id", APP),
            ("post_logout_redirect_uri", "https://evil.example/"),
        ])
        .finish();
    let ask = b.get(&format!("/.account/end-session?{query}")).await;
    assert_eq!(ask.status, StatusCode::OK);
    assert!(
        super::sign_in::session_of(&p.f, &b).await.is_some(),
        "nothing ends before the owner confirms"
    );

    let forged = b
        .post("/.account/end-session/confirm", &[("client_id", APP)])
        .await;
    assert_eq!(forged.status, StatusCode::FORBIDDEN);
    assert!(super::sign_in::session_of(&p.f, &b).await.is_some());

    let done = b
        .post(
            "/.account/end-session/confirm",
            &[
                ("csrf", &ask.field("csrf")),
                ("client_id", &ask.field("client_id")),
                (
                    "post_logout_redirect_uri",
                    &ask.field("post_logout_redirect_uri"),
                ),
                ("state", &ask.field("state")),
            ],
        )
        .await;
    assert_eq!(
        done.status,
        StatusCode::OK,
        "an unlisted URI ends on the signed-out page"
    );
    assert!(super::sign_in::session_of(&p.f, &b).await.is_none());
}

#[tokio::test]
async fn revoking_on_the_account_page_ends_refreshing() {
    let p = pod().await;
    let mut b = Browser::new(&p.f);
    let (_, refresh, key) = logged_in_app(&p, &mut b, APP, CALLBACK).await;
    let home = b.get("/.account/").await;
    let revoked = b
        .post(
            "/.account/apps/revoke",
            &[("csrf", &home.field("csrf")), ("client_id", APP)],
        )
        .await;
    assert_eq!(revoked.status, StatusCode::SEE_OTHER);
    assert!(!refreshes(&p, &key, APP, &refresh).await);
    let consent = b.get(&authorize_path(APP, CALLBACK, &[])).await;
    assert_eq!(
        consent.status,
        StatusCode::OK,
        "the next authorization asks again"
    );
}
