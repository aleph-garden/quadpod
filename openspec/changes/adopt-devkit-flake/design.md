# Design

## Context

See proposal.md for the motivation and the specs for the behaviour. What shapes the
approach:

- The flake is `flake-utils` with one dev shell. It imports `rust-overlay` but takes `cargo`
  and `rustc` from nixpkgs, so the overlay does nothing; `rust-toolchain.toml` says `stable`
  and only rustup reads it.
- Oxigraph builds RocksDB through bindgen, which needs libclang at build time. The dev shell
  sets `LIBCLANG_PATH` by hand in a `shellHook`.
- CI runs `nix develop -c` for clippy, the tests and `arch-check`, and caches `target/` with
  `rust-cache` keyed on the shell's rustc. `cargo audit` is a separate job.
- devkit's module owns `devShells.default`, `formatter`, and the checks `treefmt`, `prose`
  and `recipes`. It adds tools to the shell through `devkit.packages` and leaves
  `devkit.testCommand` null when the tests need their own derivation, which cargo's do.
- The pod reads a TOML file with snake_case keys and refuses unknown keys. It writes its OP
  key file itself when the file is missing, and `local:<dir>` blob storage refuses a
  directory that does not exist (#36).

## Goals / Non-Goals

**Goals:**

- One derivation graph for the dependencies, shared by the package, clippy and the tests,
  so `nix flake check` compiles the crates once.
- A NixOS module infra can enable with two settings and get a persistent pod.

**Non-Goals:**

- Moving the crate into `packages/quadpod/`. The crate stays at the root; devkit's rule
  gets amended in devkit.
- The reverse proxy, TLS, DNS and the cutover of `pod.toph.so`. Those belong to infra.
- A cache for CI builds beyond what the Nix installer action offers.

## Decisions

### crane, with nixpkgs' Rust toolchain

`nix/package.nix` builds with crane: `buildDepsOnly` once, then `buildPackage`,
`cargoClippy` (`--all-targets -- -D warnings`) and `cargoTest` on top of the same
dependency artifacts. The toolchain is nixpkgs' `rustc` and `cargo`, the same the dev shell
gets, so a local build and the check use one compiler. `rust-overlay` and `flake-utils`
leave the inputs.

Alternative: `rustPlatform.buildRustPackage`. It rebuilds every dependency for the package,
for clippy and for the tests, three times per check, and has no clippy builder.

### bindgen through `rustPlatform.bindgenHook`

The hook sets `LIBCLANG_PATH` and the clang arguments bindgen needs. It goes into crane's
`nativeBuildInputs` and into `devkit.packages`; a package in a `mkShell` runs its setup
hook, so the dev shell needs no `shellHook` of its own.

### `arch-check` as a check

`nix/checks.nix` defines `checks.arch` as a `runCommand` that runs the script from
`nix/arch-check` against the source, with the tools it already names (jq, yq-go, ripgrep,
fd, coreutils). The dev shell keeps the `arch-check` command for local runs.

### One formatting commit first

rustfmt has never run over the tree. The change formats everything in one commit that
changes nothing else, and lists that commit in `.git-blame-ignore-revs`, which GitHub's blame
view reads. The typos findings get their own commit. Two are deliberate and go into `_typos.toml`: the
first bytes of a percent-encoded `café` in the DPoP and path tests, and a near-miss of the
`validate` query parameter in the shape tests. The rest are spellings in comments, which
get rewritten.

### The NixOS module

`nix/nixos-module.nix` exports `flake.nixosModules.default`, which takes the package from
the flake through `withSystem`, so a host gets the binary this flake built without an
overlay.

- `services.quadpod.settings` is a freeform TOML attribute set (`pkgs.formats.toml`) with
  `base_uri` and `owner_webid` declared without defaults, so a missing one fails evaluation
  with its option name. `rdf_store` and `blob_store` default to `rocksdb:` and `local:`
  paths under `/var/lib/quadpod/`.
- `services.quadpod.op.enable` sets `op_signing_keys` to `/var/lib/quadpod/op-keys.json`.
- A static system user `quadpod` with `StateDirectory=quadpod`, `ProtectSystem=strict`,
  `NoNewPrivileges`, `PrivateTmp`, `ProtectHome`, and `ReadWritePaths` limited to the state
  directory. A `tmpfiles` rule creates the blob directory.
- `quadpod-owner-reset` is a `writeShellApplication` that runs
  `setpriv --reuid=quadpod --regid=quadpod --init-groups quadpod owner reset --config <file>`.

Alternative: `DynamicUser`. It allocates a fresh UID per start, so a reset run by an operator
needs `systemd-run` with the same properties to own the files it touches. A static user
makes the reset one `setpriv`.

### The module is tested in a VM

`checks.nixos-service` (x86_64-linux only) boots a NixOS test VM with the module enabled,
writes a resource, restarts the service and reads it back, checks that the process cannot
write `/etc`, and runs `quadpod-owner-reset` against the running and the stopped service.
It needs KVM, which GitHub's Linux runners provide.

### CI

The check job becomes `nix flake check` after the Nix installer and the magic-nix-cache
action. The `rust-cache` step and its toolchain key go, since crane caches through the Nix
store. The audit job stays as it is. `docs.yml` keeps `nix develop -c`; the shell still
provides cargo and bun.

## Risks / Trade-offs

- [The 1485-hunk formatting commit buries history] → One commit, no other change, listed in
  `.git-blame-ignore-revs`.
- [A test reaches the network and fails in the sandbox] → The suite is meant to be
  hermetic; the task that adds the test check runs it in the sandbox and fixes or reports
  any test that is not.
- [The VM test makes `nix flake check` slow] → It runs on x86_64-linux only, and only
  rebuilds when the package or the module changes.
- [This change and devkit's rule disagree until devkit's amendment lands] → The amendment is
  a small spec change in devkit; the tasks file it before this change is archived.

## Migration Plan

No deployment uses the flake today. After this change, infra adds the quadpod flake as an
input and enables the module on the host that takes over `pod.toph.so`. Rollback for a
developer is the previous commit; the dev shell keeps the same tools.

## Open Questions

- Whether `cargo doc` in `docs.yml` should become a flake output too. It changes no spec
  here and can follow when the docs workflow is touched next.
