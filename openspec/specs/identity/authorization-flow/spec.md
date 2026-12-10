# identity/authorization-flow Specification

## Purpose
Defines the authorization endpoint: how an app sends the owner to the pod to log in, what the
pod checks before it shows anything, how sign-in and consent happen inside the flow, and how
the result or an error gets back to the app.

## Requirements

### Requirement: Endpoint exists only with the OP on
The pod SHALL serve the authorization endpoint at `/.account/authorize` while it runs as an
identity provider (`--op-signing-keys` set), and SHALL answer `404` there otherwise.

#### Scenario: OP off
- **GIVEN** the pod started without `--op-signing-keys`
- **WHEN** a browser opens `/.account/authorize`
- **THEN** the pod answers `404`

### Requirement: Code flow only
The pod SHALL accept `response_type=code` and nothing else, and SHALL put the code or the
error into the redirect URI's query.

#### Scenario: Implicit flow requested
- **GIVEN** a valid client and redirect URI
- **WHEN** an app requests `response_type=id_token token`
- **THEN** the pod redirects to the redirect URI with `error=unsupported_response_type`

### Requirement: Client and redirect checked before anything else
The pod SHALL identify the client and match `redirect_uri` before it reads any other
parameter. While either check fails, the pod SHALL answer on its own error page and SHALL NOT
redirect.

#### Scenario: Bad redirect with an otherwise bad request
- **WHEN** a request names an unlisted `redirect_uri` and omits `scope`
- **THEN** the pod answers on its own error page and sends the browser nowhere

### Requirement: Required scopes
A request SHALL include the scopes `openid` and `webid`. The pod SHALL ignore scopes it does
not know. `offline_access` SHALL be the only scope that changes what the pod issues.

#### Scenario: Missing webid scope
- **GIVEN** a valid client and redirect URI
- **WHEN** an app requests `scope=openid`
- **THEN** the pod redirects with `error=invalid_scope`

#### Scenario: Unknown scope
- **WHEN** an app requests `scope=openid webid profile`
- **THEN** the pod continues as if `profile` were absent

### Requirement: PKCE with S256
A request SHALL carry `code_challenge` with `code_challenge_method=S256`. The pod SHALL refuse
a request without a challenge and SHALL refuse the method `plain`.

#### Scenario: No challenge
- **GIVEN** a valid client and redirect URI
- **WHEN** an app sends a request without `code_challenge`
- **THEN** the pod redirects with `error=invalid_request`

#### Scenario: Plain method
- **WHEN** an app sends `code_challenge_method=plain`
- **THEN** the pod redirects with `error=invalid_request`

### Requirement: Sign-in inside the flow
When no owner session exists, the pod SHALL send the browser to the sign-in page and, after a
successful sign-in, back to the same authorization request.

#### Scenario: Signed-out owner
- **GIVEN** no owner session
- **WHEN** an app sends the browser to a valid authorization request
- **THEN** the pod shows the sign-in page, and after sign-in continues that request

### Requirement: Consent inside the flow
After sign-in, the pod SHALL show the consent page when the owner has not approved the
client, and SHALL skip it when the owner has.

#### Scenario: Approved client
- **GIVEN** a signed-in owner who approved the client
- **WHEN** the app sends a valid authorization request
- **THEN** the pod redirects to the redirect URI with a code and shows no page

#### Scenario: Declined
- **GIVEN** a signed-in owner on the consent page
- **WHEN** the owner declines
- **THEN** the pod redirects with `error=access_denied`

### Requirement: Silent requests
With `prompt=none`, the pod SHALL show no page. It SHALL redirect with `login_required` when
no owner session exists and with `consent_required` when the client is not approved.

#### Scenario: Silent request without a session
- **GIVEN** no owner session
- **WHEN** an app sends a valid request with `prompt=none`
- **THEN** the pod redirects with `error=login_required`

#### Scenario: Silent request for an unapproved client
- **GIVEN** a signed-in owner who has not approved the client
- **WHEN** the app sends a valid request with `prompt=none`
- **THEN** the pod redirects with `error=consent_required`

### Requirement: Response parameters
Every redirect back to the app SHALL carry the request's `state` unchanged and an `iss`
parameter naming the pod's issuer (RFC 9207).

#### Scenario: Successful response
- **GIVEN** a request with `state=xyz`
- **WHEN** the pod redirects with a code
- **THEN** the redirect URI's query carries `code`, `state=xyz` and `iss` equal to the issuer

#### Scenario: Error response
- **GIVEN** a request with `state=xyz`
- **WHEN** the pod redirects with an error
- **THEN** the query carries `error`, `state=xyz` and `iss`

### Requirement: Authorization codes
A code SHALL carry at least 128 random bits, SHALL be valid for 60 seconds, and SHALL be
redeemable once. It SHALL be bound to the client ID, the redirect URI, the PKCE challenge, the
`nonce`, the granted scopes and the time of the owner's sign-in.

#### Scenario: Late code
- **GIVEN** a code issued 61 seconds ago
- **WHEN** the app redeems it
- **THEN** the token endpoint answers `400` with `invalid_grant`
