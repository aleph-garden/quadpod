# identity/owner-credentials Specification

## Purpose
Defines how the pod owner's sign-in credentials come into existence, change, and are reset,
so that exactly one human, the owner, can sign in to the pod's own identity provider.

## Requirements

### Requirement: Only the owner holds an account
The pod SHALL hold at most one account, and that account SHALL sign in as the WebID given by
`--owner-webid`. The pod SHALL offer no registration for anyone else.

#### Scenario: No registration route
- **WHEN** any client requests a page or endpoint that would create a second account
- **THEN** no such page or endpoint exists, and the request is answered as an unknown path

#### Scenario: Account signs in as the owner WebID
- **GIVEN** the pod was started with `--owner-webid https://alice.example/card#me`
- **WHEN** the owner signs in successfully
- **THEN** the session belongs to `https://alice.example/card#me`

### Requirement: Password and passkey credentials
The account SHALL accept two kinds of credential: a password and a passkey (WebAuthn). The
account SHALL hold any number of passkeys and at most one password.

#### Scenario: Owner with only a passkey
- **GIVEN** the account holds one passkey and no password
- **WHEN** the owner signs in with that passkey
- **THEN** sign-in succeeds

#### Scenario: Owner with password and passkeys
- **GIVEN** the account holds a password and two passkeys
- **WHEN** the owner signs in with any one of the three
- **THEN** sign-in succeeds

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

### Requirement: Setup token on a start without an account
When the pod starts and no account exists, it SHALL generate a setup token of at least 128
random bits, keep it in process memory only, and log one line containing the setup URL with
the token.

#### Scenario: First start
- **GIVEN** a store with no account
- **WHEN** the pod starts
- **THEN** the log contains exactly one setup URL under `/.account/` carrying a token
- **AND** the token is not written to the store or any file

#### Scenario: Start with an account
- **GIVEN** a store with an account
- **WHEN** the pod starts
- **THEN** no setup token exists and no setup URL is logged
- **AND** the setup page answers every request with a refusal

### Requirement: Setup token lifetime
A setup token SHALL be valid for 60 minutes after the start that generated it. A restart SHALL
invalidate it and generate a new one. The pod SHALL NOT generate a replacement while running.

#### Scenario: Expired token
- **GIVEN** the pod started 61 minutes ago without an account and setup did not happen
- **WHEN** a client opens the setup URL from the log
- **THEN** the pod refuses it and states that a restart issues a new token

#### Scenario: Token from before a restart
- **GIVEN** the pod restarted without an account
- **WHEN** a client opens the setup URL logged before the restart
- **THEN** the pod refuses it

### Requirement: Setup creates the first credential
The setup page SHALL accept the valid token and let the owner create one credential, a
password or a passkey, the owner's choice. Creating it SHALL create the account, consume the
token, and sign the owner in.

#### Scenario: Setup with a password
- **GIVEN** a valid setup token
- **WHEN** the owner submits a password that meets the password rules
- **THEN** the account exists with that password, the token is consumed, and the owner is signed in

#### Scenario: Setup with a passkey
- **GIVEN** a valid setup token
- **WHEN** the owner completes a passkey registration
- **THEN** the account exists with that passkey, the token is consumed, and the owner is signed in

#### Scenario: Token reuse
- **GIVEN** setup completed with a token
- **WHEN** a client opens the same setup URL again
- **THEN** the pod refuses it

### Requirement: Password rules
A password SHALL be at least 15 characters and at most 128 characters long, counted as
Unicode code points. The pod SHALL impose no composition rules and no expiry.

#### Scenario: Too short
- **WHEN** the owner submits a 14-character password at setup or on password change
- **THEN** the pod refuses it and states the minimum length

#### Scenario: Long passphrase
- **WHEN** the owner submits a 40-character passphrase of lowercase words and spaces
- **THEN** the pod accepts it

### Requirement: Password storage
The pod SHALL store a password only as an Argon2id hash with a per-password random salt.

#### Scenario: Stored form
- **WHEN** the owner sets a password
- **THEN** the store holds an Argon2id hash string and not the password

### Requirement: Changing credentials requires a fresh sign-in
Setting or changing the password and adding or removing a passkey SHALL require that the
owner signed in within the last 10 minutes; otherwise the pod SHALL ask the owner to sign in
again first.

#### Scenario: Old session changes the password
- **GIVEN** a session that signed in 2 hours ago
- **WHEN** the owner submits a password change
- **THEN** the pod asks for a sign-in before applying it

### Requirement: The last credential cannot be removed
The pod SHALL refuse to remove the account's last remaining credential.

#### Scenario: Removing the only passkey
- **GIVEN** the account holds one passkey and no password
- **WHEN** the owner removes that passkey
- **THEN** the pod refuses and the passkey remains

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
