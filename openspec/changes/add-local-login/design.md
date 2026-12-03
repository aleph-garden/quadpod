# Design

## Context

See proposal.md for the motivation and the specs for the behaviour. Three facts about the
current code shape the approach:

- One quad store holds all persistent state behind `SparqlStore`, either in memory or in
  RocksDB. Server bookkeeping is kept in `urn:quadpod:` graphs, which no request path can
  name, and `docs/constraints.md` allows exactly one module to build each such IRI.
- The router sends every path that is not `/` or `/.well-known/…` to the LDP handlers, with
  the DPoP authentication layer wrapped around everything.
- `quadpod` is a single `clap` parser with no subcommands; `main` loads the config, opens the
  stores and serves.

## Goals / Non-Goals

**Goals:**

- One storage location for every account record, unreachable from LDP by construction
  rather than by a check in a handler.
- The session layer ends in one place that answers "which WebID is signed in", so the
  authorization endpoint (#58) and a later `upstream` backend attach there.

**Non-Goals:**

- Page layout, wording and styling. Pages ship as minimal HTML that exercises the behaviour
  and get replaced once their design is settled.
- The authorization and token endpoints. The consent page is reachable only from them, so
  this change builds the consent record and check, and #58 renders the page in its flow.
- A generic account system. Everything assumes one account.

## Decisions

### Account records in a reserved graph of the quad store

Credentials, sessions and consent records are triples in one named graph,
`urn:quadpod:account`, and a single module builds that IRI and every query against it. A
new entry in `docs/constraints.md` enforces it the way the system graph rule does.

Alternatives: a separate SQLite file or a JSON file next to the store. Both add a second
storage location with its own backup, locking and durability story. The quad store already
gives atomic updates, and keeping the records there means `owner reset` meets the same
RocksDB lock the running pod holds, which is the mechanism the reset relies on.

Every literal goes through `sparql::Literal`; no value is interpolated by hand.

### Setup token in memory only

The token is generated at start when the account graph holds no credential, kept in an
`Arc` inside `AppState` together with its expiry instant, and logged with `tracing::warn!`
as the full setup URL derived from `--base-uri`. Consuming it and creating the first
credential happen under one mutex, so two concurrent setup submissions cannot both succeed.
The token is compared in constant time.

Alternative: store a hash of the token in the account graph. Rejected because a restart
replaces the token anyway, so persisting it gains nothing and adds one more secret to the
store.

### Passwords: Argon2id via the RustCrypto `argon2` crate

Parameters are the OWASP baseline (19 MiB, 2 iterations, 1 lane) and are encoded in the PHC
hash string, so changing them later leaves old hashes verifiable. Hashing runs on the
blocking pool, since one hash takes tens of milliseconds.

### Passkeys: `webauthn-rs`

The relying party ID is the host of `--base-uri` and the expected origin is its origin.
WebAuthn requires a secure context, so passkeys work on `https://` and on `localhost`. The
crate's serialised credential is stored as one JSON literal per passkey, with a
user-chosen label and a creation time beside it. Registration and authentication
challenges are kept in the session (or, before sign-in, in an in-memory map with a 5-minute expiry, keyed
by a pre-session cookie) and are single-use.

Alternative: hand-rolled WebAuthn verification. Rejected: attestation formats and CBOR
parsing are where implementations get it wrong.

### Sessions

A session record holds the session ID's SHA-256 hash, the sign-in time, the last-use time,
a user-agent string for the session list, and the CSRF token. Storing the hash means a
leaked store yields no usable cookie. Last-use is written at most once per minute per
session, which keeps a burst of page loads from turning into a burst of store updates.

Expiry (7 days idle, 30 days absolute) is checked on every lookup. A background sweep
every hour deletes expired records so they do not accumulate.

The session layer exposes one lookup: request in, `Option<SignedIn { webid, signed_in_at }>`
out. The fresh-sign-in rule reads `signed_in_at`. A later `upstream` backend creates
sessions through the same constructor after its own callback, and everything downstream
stays unchanged.

### Throttle in memory

A map from client IP to (consecutive failures, retry-after instant). A restart clears it,
which costs at most one fresh 15-minute window to an attacker and needs no storage. The
client IP comes from the socket address. Behind the reverse proxy that is the proxy's
address, so the pod reads `X-Forwarded-For` only from proxies the operator lists; until
such a setting exists, the throttle falls back to a single global bucket when the peer is
loopback, which still caps the attempt rate and never locks the account.

### CSRF

Signed-in pages carry the session's CSRF token in a hidden field. Before sign-in, the
setup and sign-in forms use a double-submit token: a random value in a short-lived
cookie and the same value in the form. Every POST handler checks the token before touching
state, through one extractor so no handler can forget it.

### Routing

`/.account` and `/.account/{*rest}` are routed before the catch-all, the same way
`/.well-known` is. The DPoP layer passes these paths through unauthenticated, since they
authenticate by cookie. A write to `/.account/…` through LDP never reaches an LDP handler,
which makes the reservation a routing fact. `docs/uri-space.md` gains `/.account/` as the
third reserved segment, with the reason: server pages that belong to no resource need a
place, and CSS uses the same name.

### Subcommands

`Config` moves under a top-level parser with an optional subcommand. No subcommand starts
the pod with today's flags, so existing invocations and the NixOS unit keep working.
`quadpod owner reset` takes the same `--config` and `--rdf-store` flags, opens the store,
and deletes every credential and session. A RocksDB lock error becomes the message
"the pod is running on this store; stop it first" and exit code 1. With `--rdf-store
memory` the command refuses, since there is nothing to reset.

## Risks / Trade-offs

- [A future SPARQL query endpoint could expose `urn:quadpod:account`] → The endpoint is
  designed as a read-only projection (ADR-12). The constraint added here names the graph,
  and the endpoint's design has to exclude every `urn:quadpod:` graph; the tasks add that
  requirement to the endpoint's issue.
- [Anyone who can read the journal can read the setup URL] → Accepted in #60: journal
  access means host access on a single-owner pod. The token expires after 60 minutes.
- [Global throttle bucket behind a proxy lets an attacker slow the owner's own sign-ins] →
  The delay caps at 15 minutes and passkey sign-in goes through the same path; a trusted
  proxy setting removes the shared bucket and is a small follow-up.
- [`--rdf-store memory` loses the account on every restart] → Documented; development only.
- [New dependencies `argon2` and `webauthn-rs` enter the audit] → `cargo audit` runs in CI
  and covers them.

## Migration Plan

Nothing to migrate: no account exists anywhere. The first start after deployment logs a
setup URL. Rollback is the previous binary; it ignores the account graph.
