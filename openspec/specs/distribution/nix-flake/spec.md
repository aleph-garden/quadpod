# distribution/nix-flake Specification

## Purpose
Defines what the repository's flake builds and checks: the `quadpod` package, the checks
behind `nix flake check`, and the commands a developer and CI run, so that one command
decides whether a change is ready and the same build serves development and deployment.

## Requirements

### Requirement: The flake builds the binary
`nix build` SHALL produce the `quadpod` binary as `packages.default` for `x86_64-linux` and
`aarch64-linux`, from a fresh clone, with no tool installed on the host besides Nix.

#### Scenario: Fresh clone
- **GIVEN** a fresh clone on a host with Nix and nothing else
- **WHEN** the operator runs `nix build`
- **THEN** `result/bin/quadpod --help` prints the pod's usage

### Requirement: One gate
`nix flake check` SHALL fail when clippy reports a warning, a test fails, `arch-check`
reports a broken constraint, a file is not formatted, typos reports a word, prose-check
reports an error-level alert, or the justfile lacks a standard recipe.

#### Scenario: A clippy warning
- **WHEN** a change introduces an unused variable
- **THEN** `nix flake check` fails and names the clippy finding

#### Scenario: A broken architecture constraint
- **WHEN** a module outside `src/account/` names `urn:quadpod:account`
- **THEN** `nix flake check` fails and names the rule from `docs/constraints.md`

#### Scenario: Unformatted code
- **WHEN** a `.rs` file differs from what rustfmt writes
- **THEN** `nix flake check` fails, and `just fmt` rewrites the file

### Requirement: Tests run without network
The test suite SHALL pass inside the Nix build sandbox, which has no network access.

#### Scenario: Sandbox run
- **WHEN** `nix flake check` builds the test check
- **THEN** every test passes without resolving or reaching any host outside the sandbox

### Requirement: Local and CI run the same check
`just check` SHALL run `nix flake check`, and CI SHALL run `nix flake check` as its build and
test job. The advisory check (`cargo audit`) SHALL stay a separate CI job, because it fetches
the advisory database.

#### Scenario: A change passes locally
- **WHEN** `just check` passes on a commit
- **THEN** CI's check job runs the same command on that commit

### Requirement: The test loop evaluates no flake
`just test` SHALL run `cargo test` in the dev shell that direnv loads, without evaluating the
flake, and SHALL pass its arguments to `cargo test`.

#### Scenario: One test by name
- **WHEN** a developer runs `just test op::token` in the direnv shell
- **THEN** cargo runs the tests matching `op::token` and no flake is evaluated
