# Spec Delta

## ADDED Requirements

### Requirement: What the consent page states
The consent page SHALL name the client ID and the origin of the redirect URI the browser will
return to. It SHALL show an app name or logo from the app's document or registration only
marked as stated by the app, and SHALL state whether the client ID is a published document or
an ID the pod issued at registration.

#### Scenario: Registered client with a name
- **GIVEN** a client that registered with `client_name: "Pod Browser"` and redirect URI `https://evil.example/cb`
- **WHEN** the owner reaches its consent page
- **THEN** the page shows `https://evil.example` as where the login goes, and shows "Pod Browser" only as the name the app gives itself

## MODIFIED Requirements

### Requirement: Revoking an approval
The account page SHALL list every approved app with the time of approval, and SHALL let the
owner revoke each one. Revoking SHALL delete the record and every refresh token issued to
that client ID, so the app can no longer refresh and its next authorization asks for consent
again.

#### Scenario: Revoke
- **GIVEN** an approved app
- **WHEN** the owner revokes it on the account page
- **THEN** the app is no longer listed and its next authorization shows the consent page

#### Scenario: Revoke ends refreshing
- **GIVEN** an approved app holding a refresh token
- **WHEN** the owner revokes it on the account page
- **THEN** the app's next refresh fails with `invalid_grant`
