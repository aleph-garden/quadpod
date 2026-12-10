# Tasks

## 1. Groundwork

- [x] 1.1 Split `auth::dpop::verify_dpop` into `verify_dpop_proof`, which returns the proof key's thumbprint, and the thumbprint comparison on top; verify the existing DPoP tests pass unchanged and a new test shows `verify_dpop_proof` returns the RFC 7638 thumbprint of the embedded key
- [x] 1.2 Register the new `/.account/` routes only while `--op-signing-keys` is set, behind the existing fallback; verify by test that each new path answers `404` with the OP off
- [x] 1.3 Answer `OPTIONS` on the token and registration endpoints with `POST` and the headers `Content-Type, DPoP`; verify by test that a preflight from another origin succeeds

## 2. Client identification

- [x] 2.1 Store, look up and delete registrations in the account graph (`urn:uuid:` client ID, metadata as one JSON literal, creation and revocation time); verify by tests that a registration round-trips and that an LDP read of the whole pod contains none of it
- [x] 2.2 Serve `POST /.account/register` per RFC 7591: require `redirect_uris` (`https`, or `http` on a loopback host), force `token_endpoint_auth_method: none`, answer `201`; verify by tests for each scenario in `identity/client-identification` under "Open dynamic registration" and "Registration metadata rules"
- [x] 2.3 Enforce the bound on unapproved registrations: 24-hour expiry at lookup and in the hourly sweep, at most 100, oldest evicted in the insert's update; verify by tests for an expired registration, the 101st registration, and an approved one 30 days old
- [x] 2.4 Fetch Client ID Documents through `guarded_get` with `Accept: application/ld+json` and check context, `client_id` and `redirect_uris`; verify by tests for a private-address client ID, a non-200 answer, a mismatching `client_id` and a missing context
- [x] 2.5 Cache documents for 10 minutes in a cache bounded at 1024 entries; verify by tests that an 11-minute-old entry is fetched again and 5000 distinct client IDs leave at most 1024 entries
- [x] 2.6 Resolve any client ID into one client description (document or registration) and match request parameters against it, `redirect_uri` character for character; verify by tests for a trailing-slash mismatch and an exact match

## 3. Authorization endpoint

- [x] 3.1 Validate an authorization request in the order the spec fixes: client and redirect URI first (own error page, no redirect), then `response_type`, scopes and PKCE (redirect with `error`, `state` and `iss`); verify by tests for every error scenario in `identity/authorization-flow`
- [x] 3.2 Send a signed-out owner to the sign-in page with the full authorization URL as return target and continue it after sign-in; verify by test that the request completes after a password sign-in
- [x] 3.3 Render the consent page (client ID, redirect origin, app-stated name and logo marked as such, document or registered), approve with the session's CSRF token and the original query, and decline with `access_denied`; verify by tests for first visit, approved app, decline, and the registered-client scenario in `identity/app-consent`
- [x] 3.4 Handle `prompt=none` with `login_required` and `consent_required`; verify by tests for both
- [x] 3.5 Issue single-use codes (128 bits, 60 seconds, at most 1024 held in memory) bound to client, redirect URI, challenge, nonce, scopes and sign-in time; verify by test that a code past 60 seconds is refused

## 4. Token endpoint

- [x] 4.1 Add `op::mint_id_token` and give the access token `aud: ["solid", client_id]` and `azp`; verify by tests on the decoded claims, and that the pod's own verifier still accepts the access token
- [x] 4.2 Serve `POST /.account/token` for `authorization_code`: DPoP proof via the shared replay set with `htu` from `--base-uri`, PKCE check, client and redirect URI match, `Cache-Control: no-store`; verify by tests for a missing proof, a replayed proof, a wrong verifier, a code redeemed by another client, and an unsupported grant type
- [x] 4.3 Store refresh tokens in the account graph (hash, chain, client, `jkt`, scopes, sign-in time, chain start, rotated flag) and issue one only for `offline_access`; verify by tests that no refresh token comes without the scope and that the store holds only the hash
- [x] 4.4 Serve `grant_type=refresh_token`: same key, same client, current approval, rotation in one update, chain end after 30 days, and deletion of the whole chain on reuse; verify by tests for each scenario under the refresh requirements of `identity/token-issuance`
- [x] 4.5 Delete the chain a code started when the code is redeemed a second time; verify by test that the first refresh token stops working
- [x] 4.6 Add the endpoints and supported values to the discovery document, only with the OP on, and replace the test that asserts their absence; verify by the scenarios under "Discovery advertises the flow"

## 5. Logout

- [x] 5.1 Serve `/.account/end-session`: with a valid (expired allowed) `id_token_hint` end the session and delete the hinted app's refresh tokens; refuse when `client_id` names another app; verify by tests for the two-app scenario and the mismatch
- [x] 5.2 Without a valid hint, show the confirmation page and act only on its CSRF-protected POST; verify by test that a cross-site link leaves the session in place
- [x] 5.3 Redirect to a listed `post_logout_redirect_uri` with `state`, and show the signed-out page otherwise; verify by tests for a listed and an unlisted URI

## 6. Revocation and reset

- [x] 6.1 Make `account::revoke` delete the client's refresh tokens in the same update; verify by test that a refresh after revocation fails with `invalid_grant`
- [x] 6.2 Make `quadpod owner reset` delete refresh tokens and approvals as well; verify by test that after reset and new setup the app's refresh fails and its next authorization shows consent

## 7. Documentation

- [x] 7.1 Update `docs/uri-space.md`: `/.account/` holds the pod's pages and its OIDC protocol endpoints, with the reason; verify `prose-check` passes
- [x] 7.2 Document in `docs/access.mdx` how an app logs in, that the owner's profile must name the pod as `solid:oidcIssuer`, and what revoking and logout end; verify `prose-check` passes
- [x] 7.3 Add an ADR to `docs/decisions.md`: client registration is open, grants nothing without consent, and is bounded; ADR-9's "no registration" means accounts; verify `prose-check` passes
- [x] 7.4 Comment on issues #58, #59 and #62 with what landed, and close #58 and #59; verify the comments exist and both issues are closed

## 8. Integration

- [x] 8.1 Run one end-to-end test in `tests/` against an in-process pod: register, authorize with a password sign-in and consent, exchange the code with DPoP, read a resource with the access token, refresh, log out; verify it passes on the in-memory and the RocksDB store
- [x] 8.2 Log in with a real Solid client (solid-client-authn-browser via a local app) against a running pod, once with a Client ID Document and once with dynamic registration; record the result and anything the client needed in the change's notes, and resolve the open question on `prompt=consent`
- [x] 8.3 Run `just check`; verify it passes
