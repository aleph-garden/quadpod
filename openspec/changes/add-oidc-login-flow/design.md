# Design

## Context

See proposal.md for the motivation and the specs for the behaviour. What the current code
provides and what shapes the approach:

- `op::KeySet` signs JWTs, and `op::mint_access_token` mints a DPoP-bound access token with
  `aud: ["solid"]`. The pod verifies its own tokens through the unmodified verification
  path (ADR-9).
- `account` owns the graph `urn:quadpod:account`; `docs/constraints.md` forbids any other
  module from naming it. It holds sessions, credentials and approvals, and offers
  `session()` for "who is signed in" and `is_approved`/`approve`/`revoke` for consent.
- The auth middleware passes every `/.account/` request through without a credential check,
  and the CORS layer reflects any `Origin` without `Access-Control-Allow-Credentials`.
- `auth::verify_dpop` checks a proof against an expected thumbprint (the access token's
  `cnf.jkt`). The token endpoint has no expected thumbprint: it learns the key from the proof.
- `safe_fetch::guarded_get` fetches with the SSRF guard; `auth::cache::insert_bounded` is
  the bounded cache that #14 asked for.
- The sign-in page takes a return target under `/.account/` with a query.

## Goals / Non-Goals

**Goals:**

- One place that decides "which client is this and what did it declare", used by the
  authorization, token and end-session endpoints alike.
- Every token-issuing decision reads its inputs from the code or refresh record, never from
  the request again, so a request cannot widen what the owner approved.

**Non-Goals:**

- Page layout and wording. The consent, error and logout pages ship as minimal HTML.
- Static client registration, `request` objects, `response_mode=fragment` or `form_post`,
  pairwise subjects, and token introspection or revocation endpoints.
- A DPoP server nonce (`DPoP-Nonce`). The token endpoint relies on `iat` freshness and the
  replay set, as the resource server does.

## Decisions

### Module split

- `op::client`: resolves a client ID into a `Client` (client ID, redirect URIs, post-logout
  redirect URIs, display name and logo as the app states them, kind: document or
  registered). It fetches documents through `guarded_get` and caches them with
  `insert_bounded`, and it reads registrations through `account`.
- `op::authorize`, `op::token`, `op::logout`: the protocol logic, independent of axum, each
  taking the store, the key set and the clock. HTTP handlers in `src/http/account.rs` parse
  the request, call these, and render the result. This keeps #46's problem (HTTP types in
  the decision layer) out of the new code.
- `account::grant`: registrations and refresh tokens, because both are rows in the account
  graph and only `account` may address it. `account::revoke` and `account::reset` delete
  refresh tokens there, which keeps "revoking deletes refresh tokens" a single store update.
- `op::mint` gains `mint_id_token` and takes the client ID for the access token's `aud` and
  `azp`.

### Client ID Documents read as plain JSON

The pod checks that `@context` contains the Solid-OIDC context URL and then reads the keys
as plain JSON. That context maps each RFC 7591 term to itself, so JSON-LD expansion would
yield the same values and would make the pod fetch a remote context on a caller's behalf, a
second outbound request the guard would have to cover.

Alternative: full JSON-LD processing with a pinned local copy of the context. Rejected for
now: it costs a JSON-LD processor on the hot path for no different result; a document that
relies on a different context is refused, which is the conservative direction.

### Registered client IDs are `urn:uuid:` IRIs

A registration gets the client ID `urn:uuid:<v4>`. It is an absolute IRI, so the existing
`account::approve` accepts it unchanged, and it can never be mistaken for a Client ID
Document, which is always `https`. The registration's metadata is one JSON literal in the
account graph, beside its creation time and, once revoked, the revocation time.

Expiry of unapproved registrations runs in the hourly sweep that already removes expired
sessions, plus a check at lookup time, so an expired registration never resolves even
between sweeps. The cap of 100 is enforced at registration time inside the same store
update that inserts the new one.

Alternative: refuse registrations at the cap instead of evicting. Rejected: refusing hands
any caller a switch that turns registration off for everyone, while evicting costs an
attacker's victim one re-registration.

### Codes in memory, refresh tokens in the store

Codes live 60 seconds and are redeemed once, so they stay in an in-memory map in
`AccountState` with at most 1024 entries; a restart drops pending codes, which costs one
retry. Each code records whether it was redeemed until it expires, so a second redemption
can find the refresh chain the first one started and delete it.

Refresh tokens survive restarts and are revocable from the account page, so they are rows in
the account graph: SHA-256 hash of the token, chain ID, client ID, `jkt`, scopes, owner
sign-in time, chain start, and a `rotated` flag. Rotation marks the presented row rotated and
inserts the successor in one store update. Presenting a rotated row deletes every row of its
chain. The rows of a chain expire 30 days after the chain start, and the hourly sweep
deletes them.

Alternative: stateless refresh tokens (signed JWTs). Rejected: neither reuse detection nor
revocation works without server state.

### DPoP at the token endpoint

`auth::dpop` gains `verify_dpop_proof(proof, htu, htm, now, replay) -> Result<Jkt, AuthError>`,
the existing check without the thumbprint comparison, and `verify_dpop` becomes that call
plus the comparison. The token endpoint uses the same `JtiReplayStore` instance the
middleware uses, so a proof spent on an LDP request cannot be spent at the token endpoint and
the reverse. `htu` is `{base_uri}.account/token`, built from `--base-uri` and never from the
`Host` header.

### The authorization request survives sign-in in the URL

When no session exists, the pod sends the browser to the sign-in page with the full
authorization URL as its return target. After sign-in, the endpoint validates the request
again from scratch. Nothing about a pending request is stored server-side, so there is no
pending-request table to bound. The consent form posts the original query back together with
the session's CSRF token, and the endpoint validates it once more before approving.

### Endpoint behaviour with the OP off

The routes are registered only when `--op-signing-keys` is set; otherwise the
`/.account/{*rest}` fallback answers `404`. The discovery document lists the endpoints under
the same condition, which keeps ADR-9's rule that the document advertises nothing that
nothing answers.

### CORS preflight

The token and registration endpoints answer `OPTIONS` with `Access-Control-Allow-Methods:
POST` and `Access-Control-Allow-Headers: Content-Type, DPoP`. The CORS layer keeps
reflecting the origin without the credentials flag; the token endpoint reads no cookie, so
nothing ambient is usable cross-origin.

### Reset deletes approvals

Reset is the recovery path after a compromised credential. An attacker who held the account
may have approved an app of their own, and that approval would let the app skip consent after
the owner sets the account up again. Deleting approvals with the refresh tokens costs the
owner one consent click per app.

### Open registration recorded as a decision

ADR-9 says the pod offers "no registration for anyone but the owner". That sentence is about
accounts. A new ADR records that client registration is open, that it grants nothing without
consent, and the bound on unapproved registrations. A later reader then finds both rules
stated with their scope and needs no guess about which one wins.

## Risks / Trade-offs

- [A malicious app registers with a convincing `client_name`] → The consent page shows the
  redirect origin as the fact and the name as the app's claim (spec `identity/app-consent`).
- [Registration flood evicts a legitimate pending registration] → The owner sees an
  unknown-client error and starts the login again, which registers anew. Whether
  solid-client-authn re-registers on its own after that error is unverified; the end-to-end
  test records what it does.
- [A Client ID Document host is slow] → `guarded_get` caps connect at 5 seconds; the
  authorization request fails with the pod's error page rather than hanging.
- [The return target carries the whole authorization query] → It stays under the length any
  browser accepts for ordinary Solid clients; the sign-in page's existing target rule
  (visible ASCII, no `#` or `\`) already admits a percent-encoded query.
- [A restart drops codes in flight] → The app's exchange fails with `invalid_grant` and it
  starts the login again; the owner's session survives, so the retry is silent.
- [The owner's profile does not name the pod as `solid:oidcIssuer`] → Tokens are issued but
  every verifier refuses them, including this pod. `docs/access.mdx` states the triple the
  profile needs; the pod does not edit the profile.

## Migration Plan

Nothing to migrate: no client, code or refresh token exists. The discovery document gains
fields, which clients that read it before ignored. Rollback is the previous binary; it
ignores the new rows in the account graph, and refresh tokens issued meanwhile stop working.

## Open Questions

- Whether solid-client-authn-browser needs `prompt=consent` handled as more than "ask
  again". The end-to-end test against a real client answers it; handling it would add a
  branch in the consent check and change no spec here.
