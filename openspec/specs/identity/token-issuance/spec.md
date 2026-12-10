# identity/token-issuance Specification

## Purpose
Defines the token endpoint, which turns an authorization code or a refresh token into the
DPoP-bound tokens a Solid app presents, the claims those tokens carry, how refresh tokens
rotate, and how the discovery document advertises the endpoints.

## Requirements

### Requirement: Token endpoint
The pod SHALL serve the token endpoint at `/.account/token` while the OP is on. It SHALL
accept form-encoded POSTs from any origin without a cookie or CSRF token, and SHALL support
the grant types `authorization_code` and `refresh_token` only.

#### Scenario: Cross-origin request
- **WHEN** a browser app on `https://app.example` posts a valid code exchange
- **THEN** the pod answers `200` with headers that let the app read the response

#### Scenario: Password grant
- **WHEN** a client posts `grant_type=password`
- **THEN** the pod answers `400` with `unsupported_grant_type`

### Requirement: Responses are not stored
Every token endpoint response SHALL carry `Cache-Control: no-store`.

#### Scenario: Successful exchange
- **WHEN** the pod issues tokens
- **THEN** the response carries `Cache-Control: no-store`

### Requirement: DPoP proof required
Every token request SHALL carry a valid DPoP proof for `POST` and the token endpoint URL.
The pod SHALL bind every token it issues to the proof key's thumbprint.

#### Scenario: Request without a proof
- **WHEN** a client posts a valid code exchange without a `DPoP` header
- **THEN** the pod answers `400` with `invalid_dpop_proof` and redeems nothing

#### Scenario: Replayed proof
- **GIVEN** a proof the pod already accepted
- **WHEN** a client sends it again with another request
- **THEN** the pod refuses the request

### Requirement: Code exchange
The pod SHALL issue tokens for a code only when the request names the code's client ID and
redirect URI and carries a `code_verifier` whose S256 hash equals the code's challenge.

#### Scenario: Wrong verifier
- **WHEN** a client redeems a valid code with a wrong `code_verifier`
- **THEN** the pod answers `400` with `invalid_grant`

#### Scenario: Code redeemed by another client
- **GIVEN** a code issued to `https://a.example/id`
- **WHEN** a request with `client_id=https://b.example/id` redeems it
- **THEN** the pod answers `400` with `invalid_grant`

### Requirement: A code redeemed twice
A second redemption of a code SHALL fail, and the pod SHALL then delete every refresh token
issued from that code.

#### Scenario: Stolen code replayed
- **GIVEN** a code already exchanged for tokens including a refresh token
- **WHEN** any client redeems the same code again
- **THEN** the pod answers `400` with `invalid_grant` and the first refresh token no longer works

### Requirement: Access token claims
The access token SHALL be a JWT signed by the pod's signing key with `iss` the issuer,
`sub` and `webid` the owner's WebID, `aud` the array of `solid` and the client ID, `azp` the
client ID, `cnf.jkt` the proof key's thumbprint, a random `jti`, and `exp` 600 seconds after
`iat`.

#### Scenario: Token from a code exchange
- **WHEN** the pod issues an access token to `https://app.example/id`
- **THEN** its `aud` is `["solid", "https://app.example/id"]` and its `azp` is `https://app.example/id`

#### Scenario: The pod accepts its own token
- **GIVEN** the owner's profile names the pod as `solid:oidcIssuer`
- **WHEN** the app presents the access token with a matching DPoP proof to an LDP request
- **THEN** the pod authenticates the request as the owner's WebID

### Requirement: ID Token claims
The pod SHALL issue an ID Token with every code exchange. It SHALL carry `iss`, `sub` and
`webid` set to the owner's WebID, `aud` the client ID, `azp` the client ID, the request's
`nonce` when one was sent, `auth_time` the owner's sign-in time, `cnf.jkt`, `iat`, and `exp`
600 seconds after `iat`.

#### Scenario: Nonce round trip
- **GIVEN** an authorization request with `nonce=n-0S6`
- **WHEN** the app exchanges the resulting code
- **THEN** the ID Token carries `nonce` `n-0S6` and `webid` equal to the owner's WebID

### Requirement: Refresh token issued on request
The pod SHALL issue a refresh token only when the granted scopes include `offline_access`. A
refresh token SHALL carry at least 128 random bits, and the pod SHALL store only its hash.

#### Scenario: No offline access
- **GIVEN** an authorization request with `scope=openid webid`
- **WHEN** the app exchanges the code
- **THEN** the response carries no `refresh_token`

### Requirement: Refresh tokens bound to the DPoP key
A refresh request SHALL carry a DPoP proof from the key the refresh token was issued to, and
the client ID the token was issued to.

#### Scenario: Refresh token used with another key
- **GIVEN** a refresh token issued to key A
- **WHEN** a client presents it with a proof signed by key B
- **THEN** the pod answers `400` with `invalid_grant` and the token stays valid for key A

### Requirement: Refresh rotation
Every successful refresh SHALL issue a new refresh token and invalidate the presented one. A
refresh token SHALL stop working 30 days after the code exchange that started its chain,
however often it rotated.

#### Scenario: Rotation
- **WHEN** a client refreshes with token R1
- **THEN** the response carries a new access token, a new ID Token and a refresh token R2, and R1 no longer works

#### Scenario: End of the chain
- **GIVEN** a chain started 31 days ago and rotated daily
- **WHEN** the client refreshes with the latest token
- **THEN** the pod answers `400` with `invalid_grant`

### Requirement: Reuse detection
When a client presents a refresh token that was already rotated away, the pod SHALL refuse it
and SHALL delete every refresh token of that chain.

#### Scenario: Stolen refresh token
- **GIVEN** the client rotated R1 into R2
- **WHEN** anyone presents R1
- **THEN** the pod answers `400` with `invalid_grant`, and R2 no longer works either

### Requirement: Refresh requires a current approval
A refresh SHALL succeed only while the owner's approval of the client exists.

#### Scenario: Refresh after revocation
- **GIVEN** the owner revoked the app's approval
- **WHEN** the app presents a refresh token issued before the revocation
- **THEN** the pod answers `400` with `invalid_grant`

### Requirement: Discovery advertises the flow
While the OP is on, the discovery document SHALL name the authorization, token, registration
and end-session endpoints, and SHALL declare exactly the response types, grant types, PKCE
methods, client authentication methods and scopes the pod supports.

#### Scenario: Endpoints
- **WHEN** a client reads `/.well-known/openid-configuration`
- **THEN** `authorization_endpoint`, `token_endpoint`, `registration_endpoint` and `end_session_endpoint` name `{issuer}.account/authorize`, `{issuer}.account/token`, `{issuer}.account/register` and `{issuer}.account/end-session`

#### Scenario: Declared support
- **WHEN** a client reads `/.well-known/openid-configuration`
- **THEN** it declares `response_types_supported: ["code"]`, `grant_types_supported: ["authorization_code", "refresh_token"]`, `code_challenge_methods_supported: ["S256"]` and `token_endpoint_auth_methods_supported: ["none"]`
- **AND** `scopes_supported` is `["openid", "webid", "offline_access"]`, `dpop_signing_alg_values_supported` lists the proof algorithms the pod verifies, and `authorization_response_iss_parameter_supported` is `true`
