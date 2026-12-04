//! Account records stay out of every LDP response. The owner reads the
//! whole pod with full rights, in every RDF format the pod serves, and no
//! response carries the password hash, passkey material, anything of a
//! session, an app approval, a client registration or a refresh token.

use super::fixture::*;

/// Every format a GET can ask for. A dataset format names graphs, so it is
/// the one most likely to carry a graph the resource does not own.
const ACCEPTS: [&str; 5] = [
    "text/turtle",
    "application/trig",
    "application/n-quads",
    "application/ld+json",
    "*/*",
];

const PASSWORD: &str = "correct horse battery staple";

/// Every path on the pod reachable from the root: container members,
/// resources and the auxiliary resources their `Link` headers name, each
/// fetched as the owner in every format of [`ACCEPTS`]. Returns the visited
/// paths and the text of every response, headers included.
async fn crawl(f: &Fixture) -> (Vec<String>, String) {
    let base = "https://pod.toph.so";
    let mut queue = vec!["/".to_string()];
    let mut visited = Vec::new();
    let mut seen = String::new();
    while let Some(path) = queue.pop() {
        if visited.contains(&path) {
            continue;
        }
        assert!(visited.len() < 200, "the crawl does not end: {visited:?}");
        visited.push(path.clone());
        for accept in ACCEPTS {
            let req = f
                .owner_request("GET", &path)
                .header(header::ACCEPT, accept)
                .body(Body::empty())
                .unwrap();
            let res = f.app.clone().oneshot(req).await.unwrap();
            let mut text = format!("{path} {accept} {}\n{:?}\n", res.status(), res.headers());
            text.push_str(&body_string(res).await);
            for (at, _) in text.match_indices(base) {
                let rest = &text[at + base.len()..];
                let end = rest
                    .find(|c: char| "<>\"' \n\t#,;".contains(c))
                    .unwrap_or(rest.len());
                let found = rest[..end].to_string();
                if found.starts_with('/') && !visited.contains(&found) {
                    queue.push(found);
                }
            }
            seen.push_str(&text);
        }
    }
    (visited, seen)
}

#[tokio::test]
async fn a_full_read_of_the_pod_shows_no_credential() {
    let f = fixture().await;
    f.put_turtle("/notes/today.ttl", "<#it> <http://schema.org/name> \"x\" .")
        .await;
    f.put_blob("/pics/a.png", "image/png", b"\x89PNG not really")
        .await;

    crate::account::set_password(f.store.as_ref(), PASSWORD)
        .await
        .unwrap();
    let passkey = crate::account::test_passkey(7);
    crate::account::add_passkey(f.store.as_ref(), "laptop", &passkey)
        .await
        .unwrap();
    let app = "https://app.example/client-id-for-the-crawl";
    crate::account::approve(f.store.as_ref(), app, std::time::SystemTime::now())
        .await
        .unwrap();
    let registered = crate::account::register(
        f.store.as_ref(),
        &serde_json::json!({ "redirect_uris": ["https://registered.example/cb"] }),
        std::time::SystemTime::now(),
    )
    .await
    .unwrap();
    let grant = crate::account::RefreshGrant::start(
        app,
        "jkt-of-the-crawl",
        "openid webid offline_access",
        std::time::SystemTime::now(),
        std::time::SystemTime::now(),
    );
    let refresh = crate::account::issue_refresh(f.store.as_ref(), &grant)
        .await
        .unwrap();
    let refresh_hash = {
        use sha2::Digest as _;
        hex::encode(sha2::Sha256::digest(refresh.as_bytes()))
    };
    let mut browser = super::browser::Browser::new(&f);
    super::sign_in::sign_in(&mut browser, PASSWORD).await;
    let session_id = browser.cookie("qp_session").expect("signed in").to_owned();
    let session = super::sign_in::session_of(&f, &browser).await.unwrap();

    let phc = f
        .store
        .query_solutions(&format!(
        "SELECT ?o WHERE {{ GRAPH <{}> {{ ?s ?p ?o FILTER STRSTARTS(STR(?o), \"$argon2id$\") }} }}",
        crate::account::GRAPH,
    ))
        .await
        .unwrap();
    let phc = match phc.first().and_then(|s| s.get("o")) {
        Some(oxigraph::model::Term::Literal(l)) => l.value().to_owned(),
        other => panic!("no stored hash: {other:?}"),
    };
    let json = serde_json::to_value(&passkey).unwrap();
    let key = &json["cred"]["cred"]["key"]["EC_EC2"];
    let secrets = [
        ("password", PASSWORD.to_string()),
        ("password hash", phc.clone()),
        ("argon2 marker", "$argon2".to_string()),
        (
            "credential ID",
            json["cred"]["cred_id"].as_str().unwrap().to_string(),
        ),
        ("public key x", key["x"].as_str().unwrap().to_string()),
        ("public key y", key["y"].as_str().unwrap().to_string()),
        ("credential record", "webauthnCredential".to_string()),
        ("session ID", session_id),
        ("session ID hash", session.session_id_hash),
        ("session CSRF token", session.csrf),
        ("session record", "lastUse".to_string()),
        ("approved client ID", app.to_string()),
        ("approval record", "clientId".to_string()),
        ("registered client ID", registered.clone()),
        ("registered redirect URI", "registered.example".to_string()),
        ("registration record", "Registration".to_string()),
        ("refresh token", refresh),
        ("refresh token hash", refresh_hash),
        ("refresh token record", "RefreshToken".to_string()),
        ("refresh token key", "jkt-of-the-crawl".to_string()),
    ];

    let (visited, seen) = crawl(&f).await;
    for path in [
        "/",
        "/notes/",
        "/notes/today.ttl",
        "/pics/",
        "/pics/a.png",
        "/.aux/.acl",
    ] {
        assert!(
            visited.iter().any(|v| v == path),
            "the crawl missed {path}: {visited:?}"
        );
    }
    for (what, secret) in secrets {
        assert!(
            !seen.contains(&secret),
            "an LDP response carries the {what}"
        );
    }
}
