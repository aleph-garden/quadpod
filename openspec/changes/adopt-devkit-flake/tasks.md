# Tasks

## 1. Clean tree

- [x] 1.1 Run rustfmt over the whole tree in a commit that changes nothing else, and add that commit to `.git-blame-ignore-revs`; verify `cargo fmt --check` passes and `cargo test` still passes
- [x] 1.2 Resolve the 12 typos findings: allow the deliberate ones (percent-encoded `café`, the near-miss query parameter) in `_typos.toml` and rewrite the comments; verify `typos` reports nothing beyond devkit's base list
- [x] 1.3 Rewrite the 50 lines that prose-check refuses at error level (em dashes, en dashes, antitheses, hedging adverbs, one rhetorical setup) in comments, scripts and docs; verify the `prose` check passes

## 2. Flake on devkit

- [x] 2.1 Replace `flake.nix` with devkit's shape (nixpkgs, flake-parts, import-tree, devkit, crane; no `flake-utils`, no `rust-overlay`) and move the dev shell into `nix/devkit.nix` with `devkit.packages` (cargo, rustc, clippy, rustfmt, cargo-audit, bun, `rustPlatform.bindgenHook`, the `arch-check` command) and `treefmt.programs.rustfmt`; verify `nix develop -c cargo build` works and `nix fmt` changes no file
- [x] 2.2 Add `packages.default` with crane (`buildDepsOnly`, `buildPackage`) in `nix/package.nix`; verify `nix build` and `result/bin/quadpod --help` on a fresh clone
- [x] 2.3 Add `checks.clippy` and `checks.test` on the shared dependency artifacts; verify both pass, that an unused variable fails `checks.clippy`, and that every test passes in the sandbox
- [x] 2.4 Add `checks.arch` running `nix/arch-check` against the source; verify it passes and fails when `urn:quadpod:account` is written outside `src/account/`
- [x] 2.5 Replace the justfile with the five devkit recipes (`test *args` as `cargo test {{ args }}`, `dev` as a watchexec loop, `fmt` as `treefmt`, `check` as `nix flake check`) and add `.envrc`; verify `nix flake check` passes the `recipes` check and `just test op::token` runs without evaluating the flake

## 3. NixOS module

- [x] 3.1 Add `nixosModules.default` in `nix/nixos-module.nix`: options `enable`, `package`, `settings` (freeform TOML, `base_uri` and `owner_webid` required, store paths under `/var/lib/quadpod/`) and `op.enable`; the service with a static user, the state directory, the blob directory and the confinement settings; verify a host evaluation without `owner_webid` fails naming the option
- [x] 3.2 Add the `quadpod-owner-reset` command; verify by the VM test below
- [x] 3.3 Add `checks.nixos-service` (x86_64-linux): write a resource, restart, read it back; a write to `/etc` from the service fails; with `op.enable` the key file appears and discovery answers; `quadpod-owner-reset` fails while the service runs and succeeds after it stops, with a new setup URL in the journal; verify the test passes

## 4. CI and docs

- [x] 4.1 Make CI's check job run `nix flake check` with the magic-nix-cache action, drop `rust-cache`, keep the audit job; verify the job passes on a pushed branch
- [x] 4.2 Update `README.md` and `docs/run.mdx` (build with `nix build`, run with the NixOS module, the reset command) and `docs/deployment.md`; verify `prose-check` passes
- [x] 4.3 Propose the devkit amendment to "Directory roles" (one product stays at the root; `packages/<name>/` from the second product on) as a change in the devkit repository; verify the change exists there

## 5. Integration

- [x] 5.1 Run `just check` from a fresh clone; verify it passes
