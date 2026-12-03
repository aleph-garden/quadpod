# identity/owner-sessions Specification

## Purpose
Defines how the owner signs in to the pod's identity provider, how the resulting session is
carried and ended, and how failed attempts are slowed down without locking the owner out.

## Requirements

### Requirement: Sign-in with a password or a passkey
The sign-in page SHALL accept the account's password or any of its passkeys. A successful
sign-in SHALL create a new session; a failed one SHALL create none and SHALL NOT reveal
which part was wrong.

#### Scenario: Wrong password
- **WHEN** a client submits a wrong password
- **THEN** the pod creates no session and answers with the same message it uses for every failed sign-in

#### Scenario: Unknown passkey
- **WHEN** a client presents a passkey assertion for a credential the account does not hold
- **THEN** the pod creates no session

### Requirement: Session cookie
The pod SHALL carry a session as a random session ID of at least 128 bits in a cookie marked
`HttpOnly`, `Secure` and `SameSite=Lax`, scoped to the path `/.account/`.

#### Scenario: Cookie attributes
- **WHEN** a sign-in succeeds
- **THEN** the response sets a cookie with `HttpOnly`, `Secure`, `SameSite=Lax` and `Path=/.account/`

#### Scenario: Cookie on a top-level redirect from an app
- **GIVEN** a signed-in owner
- **WHEN** an app on another origin navigates the browser to a page under `/.account/` with a top-level GET
- **THEN** the browser sends the session cookie and the pod recognises the session

### Requirement: New session ID on every sign-in
Every successful sign-in SHALL issue a new session ID and SHALL NOT reuse an ID the client
presented before signing in.

#### Scenario: Fixation attempt
- **GIVEN** a client holding a session ID it obtained before signing in
- **WHEN** that client signs in successfully
- **THEN** the pod issues a different session ID and the earlier one does not identify the new session

### Requirement: Server-side sessions
The pod SHALL store each session server-side, and a session SHALL exist only while its
record exists. Deleting the record SHALL end the session at the next request.

#### Scenario: Session survives a restart
- **GIVEN** a signed-in owner and a persistent store
- **WHEN** the pod restarts
- **THEN** the session cookie still identifies a valid session

#### Scenario: Session deleted by reset
- **GIVEN** a signed-in owner
- **WHEN** the operator runs `quadpod owner reset` and starts the pod again
- **THEN** the old session cookie identifies no session

### Requirement: Session lifetime
A session SHALL end 7 days after its last use and 30 days after its sign-in, whichever comes
first.

#### Scenario: Idle session
- **GIVEN** a session last used 8 days ago
- **WHEN** the client presents its cookie
- **THEN** the pod treats the client as signed out

#### Scenario: Active but old session
- **GIVEN** a session signed in 31 days ago and used daily
- **WHEN** the client presents its cookie
- **THEN** the pod treats the client as signed out

### Requirement: Sign-out
The owner SHALL be able to end the current session, and from the account page any other
listed session. Ending a session SHALL delete its record.

#### Scenario: Sign out of the current session
- **WHEN** the owner signs out
- **THEN** the session record is deleted and the cookie is cleared

#### Scenario: End another session
- **GIVEN** the owner is signed in on two devices
- **WHEN** the owner ends the other device's session from the account page
- **THEN** the other device's next request is treated as signed out

### Requirement: Throttle on failed sign-ins
After each failed sign-in, the pod SHALL refuse further attempts from the same client IP for
a delay that starts at 1 second and doubles per consecutive failure, capped at 15 minutes. A
successful sign-in from that IP SHALL reset the delay. The account SHALL never lock.

#### Scenario: Repeated failures
- **GIVEN** a client IP with 5 consecutive failed sign-ins
- **WHEN** it submits another attempt within 16 seconds of the last failure
- **THEN** the pod refuses the attempt without checking the credential and states when to retry

#### Scenario: Attack from one IP does not lock the owner out
- **GIVEN** one IP has reached the 15-minute cap
- **WHEN** the owner signs in from a different IP with a correct credential
- **THEN** sign-in succeeds
