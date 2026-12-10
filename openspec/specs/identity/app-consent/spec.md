# identity/app-consent Specification

## Purpose
Defines how the pod remembers which apps the owner approved to sign in as the owner, and how
the owner withdraws that approval, so that each app asks once and stays revocable.

## Requirements

### Requirement: Approval per client ID
The pod SHALL record an approval per client ID, the URL that identifies an app. An app SHALL
count as approved exactly when a record for its client ID exists.

#### Scenario: Approved app
- **GIVEN** the owner approved client ID `https://app.example/id`
- **WHEN** the authorization flow checks `https://app.example/id`
- **THEN** the check reports the app as approved

#### Scenario: Different client ID on the same host
- **GIVEN** the owner approved `https://app.example/id`
- **WHEN** the authorization flow checks `https://app.example/other-id`
- **THEN** the check reports the app as not approved

### Requirement: Consent asked once per app
When a signed-in owner reaches the authorization flow for an app that is not approved, the
pod SHALL show a consent page naming the app's client ID. Approving SHALL create the record;
declining SHALL create none.

#### Scenario: First visit of an app
- **GIVEN** a signed-in owner and an app that is not approved
- **WHEN** the app sends the owner into the authorization flow
- **THEN** the pod shows the consent page before issuing anything

#### Scenario: Second visit of an approved app
- **GIVEN** a signed-in owner and an approved app
- **WHEN** the app sends the owner into the authorization flow
- **THEN** the pod shows no consent page

#### Scenario: Decline
- **WHEN** the owner declines on the consent page
- **THEN** the pod creates no record and the app is told the request was denied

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

### Requirement: What the consent page states
The consent page SHALL name the client ID and the origin of the redirect URI the browser will
return to. It SHALL show an app name or logo from the app's document or registration only
marked as stated by the app, and SHALL state whether the client ID is a published document or
an ID the pod issued at registration.

#### Scenario: Registered client with a name
- **GIVEN** a client that registered with `client_name: "Pod Browser"` and redirect URI `https://evil.example/cb`
- **WHEN** the owner reaches its consent page
- **THEN** the page shows `https://evil.example` as where the login goes, and shows "Pod Browser" only as the name the app gives itself
