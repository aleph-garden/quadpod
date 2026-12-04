//! A browser for the pages under `/.account/`: it keeps the cookies the pod
//! sets and sends them back, the way a browser does for one origin.

use super::fixture::*;

/// One answer from the pod.
pub(super) struct Page {
    pub(super) status: StatusCode,
    pub(super) headers: axum::http::HeaderMap,
    pub(super) body: String,
}

impl Page {
    /// The value of the form field `name` in the page's HTML, with the
    /// character references the pages write decoded, as a browser submits it.
    pub(super) fn field(&self, name: &str) -> String {
        let marker = format!(r#"name="{name}" value=""#);
        let at = self
            .body
            .find(&marker)
            .unwrap_or_else(|| panic!("no field {name} in:\n{}", self.body));
        let rest = &self.body[at + marker.len()..];
        rest[..rest.find('"').unwrap()]
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&")
    }

    /// The `Location` header.
    pub(super) fn location(&self) -> &str {
        self.headers
            .get(header::LOCATION)
            .expect("a redirect")
            .to_str()
            .unwrap()
    }

    /// The `Set-Cookie` header that sets `name`.
    pub(super) fn set_cookie(&self, name: &str) -> Option<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .find(|c| c.starts_with(&format!("{name}=")))
    }
}

pub(super) struct Browser {
    app: axum::Router,
    jar: Vec<(String, String)>,
    peer: Option<std::net::SocketAddr>,
}

impl Browser {
    pub(super) fn new(f: &Fixture) -> Self {
        Self {
            app: f.app.clone(),
            jar: Vec::new(),
            peer: None,
        }
    }

    /// A browser whose requests arrive from `peer`, an `ip:port`.
    pub(super) fn from(f: &Fixture, peer: &str) -> Self {
        Self {
            peer: Some(peer.parse().unwrap()),
            ..Self::new(f)
        }
    }

    pub(super) fn cookie(&self, name: &str) -> Option<&str> {
        self.jar
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// Put `name=value` into the jar, as a page on the pod's origin could.
    pub(super) fn set(&mut self, name: &str, value: &str) {
        self.jar.retain(|(k, _)| k != name);
        self.jar.push((name.to_owned(), value.to_owned()));
    }

    pub(super) async fn get(&mut self, uri: &str) -> Page {
        let req = self.request("GET", uri).body(Body::empty()).unwrap();
        self.send(req).await
    }

    /// A form POST of `fields`, URL-encoded.
    pub(super) async fn post(&mut self, uri: &str, fields: &[(&str, &str)]) -> Page {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        let req = self
            .request("POST", uri)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap();
        self.send(req).await
    }

    fn request(&self, method: &str, uri: &str) -> axum::http::request::Builder {
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::USER_AGENT, "TestBrowser/1");
        if !self.jar.is_empty() {
            let cookies: Vec<String> = self.jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
            b = b.header(header::COOKIE, cookies.join("; "));
        }
        b
    }

    async fn send(&mut self, mut req: Request<Body>) -> Page {
        if let Some(peer) = self.peer {
            req.extensions_mut()
                .insert(axum::extract::ConnectInfo(peer));
        }
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        for c in headers.get_all(header::SET_COOKIE) {
            let c = c.to_str().unwrap();
            let (pair, attributes) = c.split_once(';').unwrap_or((c, ""));
            let (k, v) = pair.split_once('=').unwrap();
            self.jar.retain(|(name, _)| name != k);
            if !attributes.contains("Max-Age=0") {
                self.jar.push((k.to_owned(), v.to_owned()));
            }
        }
        Page {
            status,
            headers,
            body: body_string(res).await,
        }
    }
}
