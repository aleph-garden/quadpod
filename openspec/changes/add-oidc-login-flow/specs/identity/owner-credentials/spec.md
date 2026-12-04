# Spec Delta

## MODIFIED Requirements

### Requirement: Credentials are unreachable through LDP
No credential, password hash, passkey record, setup token, session, consent record, client
registration, authorization code or refresh token SHALL be readable or writable through any
LDP request, SPARQL access or auxiliary resource.

#### Scenario: LDP read of the whole space
- **GIVEN** an account with a password and a passkey exists
- **WHEN** the owner reads every resource in the pod through LDP with full rights
- **THEN** no response contains the password hash, a passkey public key or credential ID, or a session ID

#### Scenario: LDP read after an app logged in
- **GIVEN** a registered app holds a refresh token
- **WHEN** the owner reads every resource in the pod through LDP with full rights
- **THEN** no response contains the registration, the refresh token or its hash

### Requirement: Reset from the host
`quadpod owner reset` SHALL delete every credential, every session, every refresh token and
every app approval of the account and exit. It SHALL refuse to run while another process
holds the store, and SHALL change nothing in that case.

#### Scenario: Reset with the pod stopped
- **GIVEN** the pod is stopped and the store holds an account
- **WHEN** the operator runs `quadpod owner reset` against that store
- **THEN** the store holds no credential and no session
- **AND** the next start logs a setup URL

#### Scenario: Reset with the pod running
- **GIVEN** the pod is running on the store
- **WHEN** the operator runs `quadpod owner reset` against that store
- **THEN** the command exits non-zero with a message that the pod must be stopped first
- **AND** the store is unchanged

#### Scenario: Reset ends app access
- **GIVEN** an approved app holding a refresh token
- **WHEN** the operator resets the account and the owner sets it up again
- **THEN** the app's refresh token no longer works and its next authorization shows the consent page
