# identity/client-identification Specification

## Purpose
Defines how the pod's identity provider knows which app is asking for a login, by a Client ID
Document the app publishes or by a client ID the pod issued, and how it holds the app to what
that identification declares.

## Requirements

### Requirement: Two kinds of client ID
The pod SHALL treat a client ID that is an `https` URL as a Client ID Document and SHALL
treat every other client ID as a registered client. A registered client ID SHALL be one the
pod issued; the pod SHALL refuse any other.

#### Scenario: Unknown non-URL client ID
- **WHEN** an app starts a login with client ID `my-app`, which the pod never issued
- **THEN** the pod refuses the request on its own error page and redirects nowhere

#### Scenario: Plain http client ID
- **WHEN** an app starts a login with client ID `http://app.example/id`
- **THEN** the pod refuses the request on its own error page

### Requirement: Client ID Document fetch
The pod SHALL fetch a Client ID Document from the client ID URL, requesting
`application/ld+json`, through the same outbound guard that token verification uses: no
private, loopback or link-local address, and a response of at most 1 MiB.

#### Scenario: Client ID pointing into the private network
- **WHEN** an app starts a login with client ID `https://10.0.0.5/id`
- **THEN** the pod sends no request to `10.0.0.5` and refuses the login on its own error page

#### Scenario: Document unreachable
- **WHEN** the client ID URL answers with a status other than 200
- **THEN** the pod refuses the login on its own error page and redirects nowhere

### Requirement: Client ID Document validity
The pod SHALL accept a Client ID Document only when its `@context` includes
`https://www.w3.org/ns/solid/oidc-context.jsonld`, its `client_id` equals the URL it was
fetched from, and it lists at least one `redirect_uris` entry.

#### Scenario: Document naming another client ID
- **GIVEN** `https://app.example/id` serves a document whose `client_id` is `https://other.example/id`
- **WHEN** an app starts a login with client ID `https://app.example/id`
- **THEN** the pod refuses the login on its own error page

#### Scenario: Document without the Solid-OIDC context
- **GIVEN** `https://app.example/id` serves a JSON document without the Solid-OIDC context
- **WHEN** an app starts a login with that client ID
- **THEN** the pod refuses the login on its own error page

### Requirement: Parameters match the identification
The pod SHALL compare every request parameter that the client's document or registration also
declares, and SHALL refuse on any mismatch. A `redirect_uri` SHALL match one listed entry
character for character.

#### Scenario: Unlisted redirect URI
- **GIVEN** a client whose `redirect_uris` lists `https://app.example/callback`
- **WHEN** a login request names `https://app.example/callback/` as `redirect_uri`
- **THEN** the pod refuses the login on its own error page and redirects nowhere

#### Scenario: Listed redirect URI
- **GIVEN** a client whose `redirect_uris` lists `https://app.example/callback`
- **WHEN** a login request names `https://app.example/callback`
- **THEN** the pod continues the login

### Requirement: Client ID Document cache
The pod SHALL keep a fetched Client ID Document for at most 10 minutes and SHALL hold at most
1024 documents at once, evicting when full, so that no caller can grow the cache by naming
new client IDs.

#### Scenario: Changed document
- **GIVEN** the pod fetched the document for `https://app.example/id` 11 minutes ago
- **WHEN** a login request names that client ID again
- **THEN** the pod fetches the document again before checking the request

#### Scenario: Flood of client IDs
- **WHEN** callers start logins with 5000 distinct client ID URLs
- **THEN** the pod holds at most 1024 documents afterwards

### Requirement: Open dynamic registration
The pod SHALL accept an RFC 7591 registration from any caller without authentication and
SHALL answer with a client ID the pod generated. A registration SHALL grant no access: the
owner's consent decides every login of a registered client.

#### Scenario: Registration
- **WHEN** a caller posts a registration with `redirect_uris: ["https://app.example/cb"]`
- **THEN** the pod answers `201` with a new `client_id` and the registered metadata

#### Scenario: Registered client still needs consent
- **GIVEN** a client registered a minute ago
- **WHEN** it sends the signed-in owner into the login flow
- **THEN** the pod shows the consent page

### Requirement: Registration metadata rules
A registration SHALL list at least one `redirect_uris` entry, each an `https` URL or an
`http` URL on a loopback host. The pod SHALL register every client as a public client: it
SHALL issue no client secret and SHALL answer with `token_endpoint_auth_method: none`.

#### Scenario: Registration without redirect URIs
- **WHEN** a caller posts a registration without `redirect_uris`
- **THEN** the pod answers `400` with `invalid_redirect_uri` and registers nothing

#### Scenario: Client asks for a secret
- **WHEN** a caller posts a registration with `token_endpoint_auth_method: client_secret_basic`
- **THEN** the pod registers the client with `token_endpoint_auth_method: none` and issues no secret

#### Scenario: Loopback redirect for a native app
- **WHEN** a caller registers `http://127.0.0.1:8123/cb` as redirect URI
- **THEN** the pod accepts the registration

### Requirement: Bound on unapproved registrations
A registration SHALL count as unapproved while the owner holds no approval for its client ID.
The pod SHALL delete an unapproved registration 24 hours after it was created or its approval
was revoked, and SHALL hold at most 100 unapproved registrations, deleting the oldest when a
new one arrives.

#### Scenario: Abandoned registration
- **GIVEN** a client registered 25 hours ago and never approved
- **WHEN** it starts a login
- **THEN** the pod treats its client ID as unknown

#### Scenario: Registration flood
- **GIVEN** 100 unapproved registrations
- **WHEN** a caller posts another registration
- **THEN** the pod registers it and deletes the oldest unapproved one

#### Scenario: Approved registration persists
- **GIVEN** a client registered 30 days ago and approved by the owner
- **WHEN** it starts a login
- **THEN** the pod recognises its client ID
