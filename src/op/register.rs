//! Dynamic client registration (RFC 7591): which metadata the pod accepts and
//! what it registers.
//!
//! Registration is open to any caller. What a caller can register is held
//! small: redirect URIs that are `https`, or `http` on a loopback host for a
//! native app, a body of at most [`MAX_METADATA_BYTES`], and no client
//! secret, since every Solid client is a public client.

/// The largest registration body the pod accepts.
pub const MAX_METADATA_BYTES: usize = 16 * 1024;

/// The metadata fields the pod keeps from a registration. Every other field
/// is dropped.
const KEPT: [&str; 7] = [
    "redirect_uris",
    "post_logout_redirect_uris",
    "client_name",
    "logo_uri",
    "scope",
    "grant_types",
    "response_types",
];

/// A refused registration: the RFC 7591 `error` and a description.
#[derive(Debug, PartialEq, Eq)]
pub struct RegistrationError {
    pub error: &'static str,
    pub description: String,
}

fn refuse(error: &'static str, description: &str) -> RegistrationError {
    RegistrationError {
        error,
        description: description.to_owned(),
    }
}

/// The metadata to store for the registration request `body`: the kept
/// fields, with `token_endpoint_auth_method` forced to `none`.
pub fn check(body: &[u8]) -> Result<serde_json::Value, RegistrationError> {
    if body.len() > MAX_METADATA_BYTES {
        return Err(refuse(
            "invalid_client_metadata",
            "the registration is larger than 16 KiB",
        ));
    }
    let request: serde_json::Value = serde_json::from_slice(body).map_err(|_| {
        refuse(
            "invalid_client_metadata",
            "the registration is no JSON object",
        )
    })?;
    let request = request.as_object().ok_or_else(|| {
        refuse(
            "invalid_client_metadata",
            "the registration is no JSON object",
        )
    })?;
    let uris = |k: &str| -> Result<Vec<&str>, RegistrationError> {
        match request.get(k) {
            None => Ok(Vec::new()),
            Some(v) => v
                .as_array()
                .and_then(|a| a.iter().map(|u| u.as_str()).collect::<Option<Vec<_>>>())
                .ok_or_else(|| {
                    refuse(
                        "invalid_redirect_uri",
                        &format!("{k} is no list of strings"),
                    )
                }),
        }
    };
    let redirect_uris = uris("redirect_uris")?;
    if redirect_uris.is_empty() {
        return Err(refuse("invalid_redirect_uri", "redirect_uris lists no URI"));
    }
    if !redirect_uris
        .iter()
        .chain(uris("post_logout_redirect_uris")?.iter())
        .all(|u| acceptable_redirect(u))
    {
        return Err(refuse(
            "invalid_redirect_uri",
            "a redirect URI is neither https nor http on a loopback host",
        ));
    }
    let mut kept: serde_json::Map<String, serde_json::Value> = KEPT
        .iter()
        .filter_map(|k| request.get(*k).map(|v| ((*k).to_owned(), v.clone())))
        .collect();
    kept.insert("token_endpoint_auth_method".into(), "none".into());
    Ok(serde_json::Value::Object(kept))
}

/// Whether `uri` may be registered as a redirect URI: an absolute `https`
/// URL, or an `http` URL on `localhost` or a loopback address, without a
/// fragment.
fn acceptable_redirect(uri: &str) -> bool {
    let Ok(url) = url::Url::parse(uri) else {
        return false;
    };
    if url.fragment().is_some() {
        return false;
    }
    match (url.scheme(), url.host()) {
        ("https", Some(_)) => true,
        ("http", Some(url::Host::Domain(d))) => d == "localhost",
        ("http", Some(url::Host::Ipv4(ip))) => ip.is_loopback(),
        ("http", Some(url::Host::Ipv6(ip))) => ip.is_loopback(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn check_json(v: serde_json::Value) -> Result<serde_json::Value, RegistrationError> {
        check(v.to_string().as_bytes())
    }

    #[test]
    fn a_registration_keeps_its_metadata_and_becomes_a_public_client() {
        let m = check_json(json!({
            "redirect_uris": ["https://app.example/cb"],
            "client_name": "App",
            "token_endpoint_auth_method": "client_secret_basic",
            "jwks_uri": "https://app.example/jwks",
        }))
        .unwrap();
        assert_eq!(m["token_endpoint_auth_method"], "none");
        assert_eq!(m["client_name"], "App");
        assert!(m.get("jwks_uri").is_none());
    }

    #[test]
    fn a_registration_without_redirect_uris_is_refused() {
        assert_eq!(
            check_json(json!({ "client_name": "App" }))
                .unwrap_err()
                .error,
            "invalid_redirect_uri"
        );
        assert_eq!(
            check_json(json!({ "redirect_uris": [] }))
                .unwrap_err()
                .error,
            "invalid_redirect_uri"
        );
        assert_eq!(
            check_json(json!({ "redirect_uris": "https://a.example/" }))
                .unwrap_err()
                .error,
            "invalid_redirect_uri"
        );
    }

    #[test]
    fn a_loopback_redirect_is_accepted_and_plain_http_elsewhere_is_not() {
        for ok in [
            "http://127.0.0.1:8123/cb",
            "http://localhost:3000/",
            "http://[::1]/cb",
            "https://app.example/cb",
        ] {
            assert!(check_json(json!({ "redirect_uris": [ok] })).is_ok(), "{ok}");
        }
        for bad in [
            "http://app.example/cb",
            "https://app.example/cb#x",
            "javascript:alert(1)",
            "/cb",
        ] {
            assert_eq!(
                check_json(json!({ "redirect_uris": [bad] }))
                    .unwrap_err()
                    .error,
                "invalid_redirect_uri",
                "{bad}"
            );
        }
        let bad_logout = json!({ "redirect_uris": ["https://a.example/"], "post_logout_redirect_uris": ["http://evil.example/"] });
        assert_eq!(
            check_json(bad_logout).unwrap_err().error,
            "invalid_redirect_uri"
        );
    }

    #[test]
    fn a_large_or_malformed_body_is_refused() {
        assert_eq!(
            check(&vec![b' '; MAX_METADATA_BYTES + 1])
                .unwrap_err()
                .error,
            "invalid_client_metadata"
        );
        assert_eq!(check(b"[1]").unwrap_err().error, "invalid_client_metadata");
        assert_eq!(
            check(b"not json").unwrap_err().error,
            "invalid_client_metadata"
        );
    }
}
