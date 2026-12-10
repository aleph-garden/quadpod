# Notes: login with a real Solid client

On 2026-12-10, `@inrupt/solid-client-authn-browser` 5.0.3 logged the owner in to a running
pod in a browser, once through dynamic registration and once through a Client ID Document.
The pod ran with its own OP behind `tailscale serve`, which terminated TLS for its ts.net
name. The owner's WebID profile came from a static server on a second port and named the pod
as `solid:oidcIssuer`.

## What the client did, and how the pod answered

- **Dynamic registration.** The client sent a preflight and then registered: `201`. It
  started the authorization request, the owner signed in and approved, and the client
  exchanged the code: `200`. It then read the pod root with the access token: `200`, with
  `WAC-Allow: user="read write append control"`.
- **Client ID Document.** The pod fetched the document once, the owner approved, and the
  token exchange and the read succeeded as above.
- **Logout.** The client sent a valid `id_token_hint` each time, so the pod never showed
  its confirmation page. For the registered client the pod ended on its signed-out page;
  for the Client ID Document client it redirected to the declared
  `post_logout_redirect_uri` with `state`.
- **Second login of an approved app.** The pod issued the code without a consent page.
  The client sent no parameter that made it ask again.
- **Refresh.** The client exchanged its refresh token 5 seconds before the access token
  expired. A read 3 minutes after the first access token expired succeeded with the
  refreshed one.
- **Conditional requests.** The client sends `If-None-Match` on repeated reads and accepts
  `304`.

## What the client needed

Nothing beyond the specs. A browser needs a secure context for WebCrypto (DPoP) and for
the `Secure` session cookie, so a test over a tailnet needs TLS on the pod's name; plain
`http://` works only on `localhost`.

## Found on the way

A pod with its own OP cannot create its owner's WebID profile on itself: the pod
provisions no profile, the root ACL lets only the owner write, and the pod accepts the
owner's token only once that profile names the pod as issuer. The test kept the profile on
a separate server.
