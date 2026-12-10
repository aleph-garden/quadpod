# Proposal

## Why

The pod signs tokens and the owner can sign in, but no Solid app can log the owner in yet:
nothing identifies the app asking, and no endpoint hands a token out over HTTP. Until both
exist, the pod cannot replace the current pod's identity provider (tophcodes/infra#51), because
every browser Solid app would lose its login. This change builds the client identification
from issue #59 and the authorization and token endpoints from issue #58 as one flow, since
neither is usable without the other.

## What Changes

- The pod identifies an app by its client ID in one of two ways. If the client ID is an
  `https` URL, the pod fetches it as a Client ID Document through the SSRF-guarded fetcher
  and checks every request parameter against it, `redirect_uri` first. Any other client ID
  must be one the pod issued through dynamic registration.
- Dynamic client registration (RFC 7591) is open to any caller. A registration grants
  nothing: consent still decides every login. The pod keeps at most 100 registrations that
  no consent covers, and deletes such a registration 24 hours after it was created or its
  approval was revoked.
- An authorization endpoint runs the Authorization Code flow with PKCE (`S256` only). It
  sends a signed-out owner to the sign-in page, shows the consent page for an app the owner
  has not approved, and redirects back with a single-use code.
- A token endpoint exchanges the code for a DPoP-bound access token and a DPoP-bound ID Token
  carrying `webid`, and, when the app asked for `offline_access`, a refresh token. Refresh
  tokens are bound to the app's DPoP key, rotate on every use, and a reused one ends its
  whole chain.
- The access token's `aud` names the app's client ID next to `solid` (Solid-OIDC §8.1,
  carried over from issue #62).
- RP-initiated logout ends the owner's pod session and deletes the calling app's refresh
  tokens. Other apps keep theirs.
- The discovery document advertises the endpoints it now serves.
- The pod serves every protocol endpoint under `/.account/`. The CSRF rule there narrows to requests a
  cookie authenticates, and the same-origin redirect rule gains one exception: a redirect to
  a `redirect_uri` the app's registration lists.
- Revoking an app also deletes its refresh tokens. `quadpod owner reset` also deletes every
  refresh token and every approval.

Page layout and wording stay out of scope, as in `add-local-login`: the consent page ships as
minimal HTML and gets designed separately. Static client registration and the `upstream`
login backend are out of scope.

## Capabilities

### New Capabilities

- `identity/client-identification`: how the pod knows which app is asking: Client ID
  Documents, dynamic registration, parameter matching, and the bounds on both.
- `identity/authorization-flow`: the authorization endpoint: request validation, PKCE,
  sign-in and consent inside the flow, codes, and how errors reach the app.
- `identity/token-issuance`: the token endpoint: code and refresh grants, DPoP binding, the
  ID Token and access token claims, refresh rotation, and the discovery document.
- `identity/app-logout`: RP-initiated logout and what it ends.

### Modified Capabilities

- `identity/account-surface`: the segment also serves protocol endpoints; CSRF applies to
  cookie-authenticated requests; redirects to a registered `redirect_uri` are allowed.
- `identity/app-consent`: revoking an approval also deletes the app's refresh tokens; the
  consent page separates what the pod verified about the app from what the app states about
  itself.
- `identity/owner-credentials`: reset also deletes refresh tokens and approvals; refresh
  tokens and registrations join the records LDP cannot reach.

## Impact

- `src/op/`: ID Token minting, the access token's audience, the discovery document.
- `src/account/`: registrations and refresh tokens, stored in the account graph, which only
  this module may address.
- `src/auth/dpop.rs`: a proof check that returns the key thumbprint instead of comparing it
  against one, for the token endpoint.
- `src/auth/safe_fetch.rs`: a second caller (Client ID Documents); no change to the guard.
- `src/http/account.rs`: the new routes and the consent page.
- Docs: `docs/uri-space.md` (what `/.account/` holds), `docs/access.mdx` (how an app logs
  in, what the owner's profile must say), `docs/decisions.md` (open client registration).
- No new dependency: `josekit` signs and verifies, `reqwest` fetches, `sha2` hashes.
