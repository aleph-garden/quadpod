# distribution/nixos-service Specification

## Purpose
Defines how the flake's NixOS module runs quadpod as a service: what an operator must set,
where the pod keeps its state, how the process is confined, and how the owner's account is
reset on the host.

## Requirements

### Requirement: Enabling the service
With `services.quadpod.enable`, the module SHALL run the pod as a systemd service that
starts at boot and restarts after a failure. The operator SHALL set `settings.base_uri` and
`settings.owner_webid`; evaluation SHALL fail with a message naming the missing option
otherwise.

#### Scenario: Missing owner
- **WHEN** a host enables the service without `settings.owner_webid`
- **THEN** evaluating the host fails and the message names `services.quadpod.settings.owner_webid`

### Requirement: Settings become the configuration file
The module SHALL render `services.quadpod.settings` into a TOML file and start the pod with
`--config` naming it. A key the pod does not know SHALL make the start fail, as the pod
refuses unknown keys.

#### Scenario: A setting reaches the pod
- **GIVEN** `settings.listen = "127.0.0.1:3080"`
- **WHEN** the service starts
- **THEN** the pod accepts connections on port 3080

### Requirement: Persistent state by default
Unless the operator overrides them, the module SHALL set `rdf_store` to RocksDB and
`blob_store` to local storage, both under the service's state directory
`/var/lib/quadpod/`, and SHALL create both directories before the first start.

#### Scenario: Restart keeps the data
- **GIVEN** the owner created the account through the setup page of the running service
- **WHEN** the service restarts
- **THEN** the pod logs no new setup URL, since the account is still in the store

### Requirement: The OP is opt-in
The module SHALL leave the OP off unless `settings.op_signing_keys` is set. When the
operator sets `services.quadpod.op.enable`, the module SHALL set `op_signing_keys` to a file
in the state directory, which the pod generates at its first start.

#### Scenario: OP on
- **GIVEN** `services.quadpod.op.enable = true`
- **WHEN** the service starts for the first time
- **THEN** `/var/lib/quadpod/` holds the signing key file and the pod serves `/.well-known/openid-configuration`

### Requirement: Confined process
The service SHALL run as its own system user `quadpod`, SHALL be able to write only its
state directory, and SHALL get no new privileges.

#### Scenario: Writing elsewhere
- **WHEN** the pod's process tries to write outside `/var/lib/quadpod/`
- **THEN** the write fails

### Requirement: Owner reset on the host
The module SHALL install a `quadpod-owner-reset` command that runs `quadpod owner reset`
against the service's configuration as the service user. While the service runs, the
command SHALL fail with the pod's own message that the pod must be stopped first.

#### Scenario: Reset with the service stopped
- **GIVEN** the operator stopped the service
- **WHEN** the operator runs `quadpod-owner-reset` and starts the service
- **THEN** the journal shows a new setup URL

#### Scenario: Reset with the service running
- **WHEN** the operator runs `quadpod-owner-reset` while the service runs
- **THEN** the command exits non-zero and the store is unchanged
