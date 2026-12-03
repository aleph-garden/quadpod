# Tasks

## 1. Groundwork

- [x] 1.1 Add `argon2`, `webauthn-rs` and a CSPRNG crate to `Cargo.toml`; verify `just check` passes and `cargo audit` reports no new advisory
- [x] 1.2 Create the account module that owns `urn:quadpod:account` and add the matching rule to `docs/constraints.md`; verify `arch-check` passes and fails when the IRI is written outside the module
- [x] 1.3 Move `Config` under a top-level parser with an optional subcommand, no subcommand starting the pod as today; verify the existing config tests and `tests/configuration_reference.rs` pass unchanged

## 2. The `/.account/` segment

- [x] 2.1 Route `/.account` and `/.account/{*rest}` ahead of the LDP catch-all and exempt them from the DPoP layer; verify by test that `PUT /.account/notes` with root `acl:Write` creates nothing and the root listing has no `/.account` member
- [x] 2.2 Add `Cache-Control: no-store` and `frame-ancestors 'none'` to every `/.account/` response; verify by test on each route
- [x] 2.3 Add the CSRF extractor (session token, double-submit before sign-in) and use it on every POST; verify by test that a POST without the token changes nothing
- [x] 2.4 Add `/.account/` as the third reserved segment to `docs/uri-space.md` with its reason; verify `prose-check` passes

## 3. Credentials

- [x] 3.1 Store and read the password hash (Argon2id, OWASP baseline, blocking pool) and enforce the 15 to 128 code point rule; verify by tests for length bounds, a 40-character passphrase, and that the store holds a PHC string and never the password
- [x] 3.2 Store, list and delete passkey records (serialised credential, label, creation time); verify by test that records round-trip and that removing the last credential is refused
- [x] 3.3 Verify by test that an owner reading every resource through LDP with full rights sees no hash, passkey material or session ID

## 4. Setup

- [x] 4.1 Generate the setup token at start when no credential exists, keep it in `AppState` with its 60-minute expiry, and log the setup URL; verify by tests that a start without an account logs one URL, a start with an account logs none, and nothing is written to the store
- [x] 4.2 Serve the setup page: valid token plus a password creates the account, consumes the token and signs in, under one mutex with a constant-time compare; verify by tests for success, expired token, reused token, a token from a previous start, and two concurrent submissions
- [x] 4.3 Document first access in `docs/run.mdx` and `docs/access.mdx`, including that `--rdf-store memory` starts with setup every time; verify `prose-check` passes

## 5. Sessions and sign-in

- [x] 5.1 Create, look up and delete session records (hashed ID, sign-in time, last use written at most once per minute, user agent, CSRF token) with the 7-day idle and 30-day absolute expiry and an hourly sweep; verify by tests for each expiry and for survival across a store reopen
- [x] 5.2 Serve the sign-in page for the password: a new session ID on success, one uniform message on failure, cookie attributes `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/.account/`; verify by tests including the fixation scenario
- [x] 5.3 Add sign-out of the current session; verify by test that the record is gone and the cookie cleared
- [x] 5.4 Restrict post-sign-in redirects to paths under `/.account/`; verify by test with `https://evil.example/` as return target
- [x] 5.5 Add the per-IP throttle (1 s doubling, 15-minute cap, reset on success, global bucket for a loopback peer); verify by tests for the refusal window and that another IP still signs in

## 6. Passkeys

- [x] 6.1 Configure the WebAuthn relying party from `--base-uri` and keep challenges single-use (session, or the 5-minute pre-session map); verify by test that a replayed challenge is refused
- [x] 6.2 Add passkey registration to the setup page; verify by test with a software authenticator that setup completes with a passkey
- [x] 6.3 Add passkey sign-in; verify by tests for a known passkey and for an assertion from an unknown credential

## 7. Account page

- [x] 7.1 Serve the account page with its four sections and send a client without a session to sign-in and back; verify by test
- [x] 7.2 Add password set and change, and passkey add and remove, behind the 10-minute fresh sign-in rule and the last-credential guard; verify by tests for a 2-hour-old session and for removing the only credential
- [x] 7.3 List active sessions and end any one of them; verify by test that the other session's next request is signed out

## 8. Consent

- [x] 8.1 Store, check and delete approvals keyed on the exact client ID, with the approval time; verify by tests including a second client ID on the same host
- [x] 8.2 List approved apps on the account page and revoke them; verify by test that a revoked app reports as not approved
- [x] 8.3 Expose the consent check and the approve and decline actions as the interface the authorization flow calls, and note in issue #58 that it renders the consent page; verify the issue comment exists

## 9. Reset from the host

- [x] 9.1 Implement `quadpod owner reset`: delete every credential and session, refuse with exit code 1 when the store is locked, refuse for `--rdf-store memory`; verify by tests against a stopped and a running RocksDB store
- [x] 9.2 Document recovery in `docs/run.mdx`; verify `prose-check` passes and the documented commands match `quadpod owner reset --help`

## 10. Integration

- [x] 10.1 End-to-end test on a RocksDB store: start, read the setup URL from the log, set a password, sign out, sign in, add a passkey, approve a client ID, revoke it, run `owner reset` with the pod stopped, restart and see a new setup URL
- [x] 10.2 Record in ADR-12 that a SPARQL query endpoint excludes every `urn:quadpod:` graph, `urn:quadpod:account` included; the endpoint has no issue, ADR-12 holds its shape
- [x] 10.3 Run `just check`; verify it passes

## Workflow follow-up

- Design the page layout and wording with Toph before the minimal pages are replaced.
- Archive the change after review.
