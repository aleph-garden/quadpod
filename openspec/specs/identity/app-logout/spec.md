# identity/app-logout Specification

## Purpose
Defines RP-initiated logout: what ends when an app logs the owner out, how the pod tells a
request from the app apart from a forged one, and where the browser goes afterwards.

## Requirements

### Requirement: Logout endpoint
The pod SHALL serve RP-initiated logout at `/.account/end-session` while the OP is on,
accepting `GET` and `POST` with the parameters `id_token_hint`, `client_id`,
`post_logout_redirect_uri` and `state`.

#### Scenario: OP off
- **GIVEN** the pod started without `--op-signing-keys`
- **WHEN** a browser opens `/.account/end-session`
- **THEN** the pod answers `404`

### Requirement: What a logout ends
A confirmed logout SHALL end the owner's current pod session and SHALL delete every refresh
token issued to the calling app. Refresh tokens of other apps SHALL stay valid.

#### Scenario: Logout from one app
- **GIVEN** a signed-in owner and apps A and B, both holding refresh tokens
- **WHEN** app A logs the owner out with a valid `id_token_hint`
- **THEN** the owner's session is gone, A's refresh tokens no longer work, and B's still do

### Requirement: Logout without confirmation needs a valid hint
The pod SHALL log out without asking only when `id_token_hint` is an ID Token the pod signed;
an expired one SHALL count. The token's `aud` SHALL identify the calling app, and a
`client_id` parameter that names another app SHALL make the pod refuse.

#### Scenario: Valid hint
- **GIVEN** a signed-in owner
- **WHEN** a browser opens the logout endpoint with an expired ID Token the pod issued to app A
- **THEN** the pod logs out without showing a page

#### Scenario: Hint and client ID disagree
- **WHEN** the hint was issued to app A and `client_id` names app B
- **THEN** the pod refuses on its own error page and ends nothing

### Requirement: Confirmation otherwise
Without a valid hint, the pod SHALL show a confirmation page naming the app from `client_id`,
if any, and SHALL end nothing until the owner confirms with a CSRF-protected POST.

#### Scenario: Cross-site logout link
- **GIVEN** a signed-in owner
- **WHEN** a page on another site sends the browser to the logout endpoint without a hint
- **THEN** the pod shows the confirmation page and the session remains until the owner confirms

### Requirement: Redirect after logout
After a logout, the pod SHALL redirect to `post_logout_redirect_uri` with `state` only when
the app's registration lists that URI in `post_logout_redirect_uris`, and SHALL otherwise show
its own signed-out page.

#### Scenario: Listed URI
- **GIVEN** app A lists `https://a.example/bye` in `post_logout_redirect_uris`
- **WHEN** A logs out with `post_logout_redirect_uri=https://a.example/bye&state=s1`
- **THEN** the pod redirects to `https://a.example/bye?state=s1`

#### Scenario: Unlisted URI
- **WHEN** an app logs out with a `post_logout_redirect_uri` its registration does not list
- **THEN** the pod ends the session as requested and shows its own signed-out page
