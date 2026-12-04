# Spec Delta

## ADDED Requirements

### Requirement: Protocol endpoints in the segment
While the OP is on, the segment SHALL also serve the OIDC protocol endpoints: authorization,
token, client registration and end-session. The token and registration endpoints SHALL
authenticate no cookie and SHALL answer cross-origin requests.

#### Scenario: Token endpoint ignores the session cookie
- **GIVEN** a signed-in owner
- **WHEN** the browser posts to `/.account/token` with the session cookie and no valid code
- **THEN** the pod answers `400` with `invalid_grant`, and the cookie changes nothing

## MODIFIED Requirements

### Requirement: CSRF protection on state changes
Every request under `/.account/` that changes state and is authenticated by the session
cookie, or that runs before sign-in on a page the pod issued, SHALL be a POST carrying a CSRF
token tied to the session, or, before sign-in, to the page that issued it. The pod SHALL refuse
such a POST without a valid token. The token and registration endpoints authenticate no
cookie and SHALL carry no CSRF token.

#### Scenario: Cross-site form post
- **GIVEN** a signed-in owner
- **WHEN** a page on another origin submits a form that ends a session, without the CSRF token
- **THEN** the pod refuses it and the session remains

#### Scenario: App posts to the token endpoint
- **WHEN** an app on another origin posts a code exchange to `/.account/token` without a CSRF token
- **THEN** the pod processes the exchange

### Requirement: Same-origin redirects only
A page under `/.account/` that redirects after completion SHALL only redirect to a path under
`/.account/` on the pod's own origin. The authorization and end-session endpoints SHALL
additionally redirect to a URI the requesting app's Client ID Document or registration lists
for that purpose, and to no other.

#### Scenario: Open redirect attempt
- **WHEN** a client opens the sign-in page with a return target of `https://evil.example/`
- **THEN** after sign-in the pod redirects to the account page instead

#### Scenario: Redirect to a registered app
- **GIVEN** an app whose registration lists `https://app.example/cb` as redirect URI
- **WHEN** the owner completes its authorization request
- **THEN** the pod redirects to `https://app.example/cb`
