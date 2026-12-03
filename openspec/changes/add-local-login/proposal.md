# Proposal

## Why

The pod signs access tokens, and no human can sign in to receive one. Before it can replace
the current pod's identity provider, it needs its own login for the owner: accounts,
credentials, sessions and consent (issue #60). This change builds the `local` backend that
issue #60 settled. The authorization and token endpoints (#58) build on top of it.

## What Changes

- The pod serves a third reserved first-level segment, `/.account/`, for server pages that
  belong to no resource: setup, sign-in, consent and the account page. `docs/uri-space.md`
  promises two reserved segments today and gets a third, with the reason.
- The owner signs in with a password or a passkey. Both are pod state, stored where no LDP
  request can reach them. The owner can hold any number of each.
- First access: a pod that starts without an account logs a one-time setup URL. The token
  is held in process memory only, is replaced on every start and expires 60 minutes after it.
  Creating one credential through it ends setup.
- Recovery: `quadpod owner reset`, run on the host while the pod is stopped, deletes every
  credential and every session. The next start logs a setup URL.
- Server-side sessions behind a cookie, with sign-out and a list of active sessions.
- Failed sign-ins slow down per client IP; the account never locks.
- Consent: the pod records an approval per client ID. The account page lists approved apps
  and revokes them. The consent screen appears inside the authorization flow, which #58
  adds; this change provides the record, the check and the revocation.
- The account page: change the password, add and remove passkeys, list and end sessions,
  list and revoke apps.
- `quadpod` gains subcommands. Running it without one starts the pod, as today.

Page layout and wording are out of scope: this change specifies what each page does, and
the pages get designed separately before they are built. The `upstream` backend from #60
stays a planned option behind the same seam and is out of scope here.

## Capabilities

### New Capabilities

- `identity/owner-credentials`: the owner's credentials, how the first one is created
  (setup token), how they are changed, and how they are reset from the host.
- `identity/owner-sessions`: signing in, the session cookie, its lifetime, sign-out, and the
  throttle on failed attempts.
- `identity/app-consent`: the per-client approval record, its check, and revocation.
- `identity/account-surface`: the `/.account/` segment, which pages it serves, and the
  protections every page there shares (CSRF, no LDP access, caching).

### Modified Capabilities

None. No capability has a spec yet.

## Impact

- New module for accounts, credentials, sessions and consent records, stored in a reserved
  graph of the quad store; a new constraint names the one module allowed to address it.
- `src/http.rs`: routes under `/.account/`, ahead of the catch-all LDP route.
- `src/main.rs`, `src/config.rs`: subcommand parsing, the setup token at start, `owner reset`.
- New dependencies: Argon2 for password hashing, a WebAuthn implementation for passkeys,
  and a CSPRNG source for tokens and session IDs.
- Docs: `docs/uri-space.md` (third reserved segment), `docs/access.mdx` and `docs/run.mdx`
  (setup and reset), `docs/constraints.md` (the new storage rule).
- With `--rdf-store memory` the account vanishes on restart, so every start begins with
  setup. Acceptable for development, worth one sentence in the docs.
