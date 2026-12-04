# Proposal

## Why

The flake defines a dev shell and nothing else. Nothing can build quadpod with Nix, so
`~/infra` cannot deploy it, and the cutover of `pod.toph.so` (tophcodes/infra#51) has no
package and no service to point at. The quality gate also exists twice: CI and `just check`
each list clippy, the tests and `arch-check` by hand, and the devkit gates every other own
repository runs (formatting, typos, prose-check, the recipe check) do not run here at all.

## What Changes

- The flake moves onto devkit: flake-parts with import-tree, the devkit module for the dev
  shell, the formatter and the shared checks. `rust-overlay` and `flake-utils` leave.
- `packages.default` builds the `quadpod` binary with crane, with libclang for Oxigraph's
  bindgen. `nix build` from a fresh clone produces it.
- `nix flake check` runs clippy with warnings as errors, the test suite, `arch-check`, and
  devkit's checks (treefmt with rustfmt, alejandra, statix, deadnix, shellcheck and typos;
  prose-check; the required recipes). `just check` runs `nix flake check`, and so does CI.
  The `cargo audit` job stays a separate CI job, since it needs the network.
- `nixosModules.default` runs quadpod as a systemd service: a TOML configuration rendered
  from module options, RocksDB and local blob storage under the service's state directory,
  and the OP signing keys kept there too.
- The justfile gets the five devkit recipes, with `test` and `dev` running cargo directly
  inside the direnv shell. `.envrc` loads the flake.
- **One formatting commit**: the tree is not rustfmt-formatted today (`cargo fmt --check`
  reports 1485 hunks). devkit requires `nix fmt` to change nothing, so the change starts
  with a commit that only runs rustfmt over the tree, and fixes the 12 findings typos
  reports.
- The crate stays at the repository root. devkit's "Directory roles" asks for
  `packages/<name>/`; this change depends on amending that rule in devkit so a repository
  with one product keeps it at the root, as devkit's own Python template already does.

## Capabilities

### New Capabilities

- `distribution/nix-flake`: what the flake builds and checks: the package, the checks
  behind `nix flake check`, and the commands a developer and CI run.
- `distribution/nixos-service`: how the NixOS module runs the pod: configuration, state,
  process isolation, and what an operator must set.

### Modified Capabilities

None.

## Impact

- `flake.nix`, `flake.lock`, new `nix/*.nix` modules; `nix/arch-check` stays a shell script
  the flake reads.
- `justfile`, `.envrc`, `.github/workflows/ci.yml` (the check job), and the dev-shell
  invocations in `.github/workflows/docs.yml`.
- Every `.rs` file, once, through rustfmt; a few comments for typos.
- Docs: `README.md` and `docs/run.mdx` (building, the NixOS module), `docs/deployment.md`.
- devkit: the "Directory roles" amendment, as its own change in that repository.
