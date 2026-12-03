# The flake defines no checks yet, so `check` runs the steps of the CI job
# directly. Once the flake moves onto devkit, `check` becomes `nix flake check`.

default:
    @just --list

# Run the pod; arguments go to the binary (`just dev --help`)
dev *args:
    nix develop -c cargo run -- {{ args }}

test:
    nix develop -c cargo test

fmt:
    nix develop -c cargo fmt

# What CI's check job runs: clippy, the tests, the architecture constraints
check:
    nix develop -c cargo clippy --all-targets -- -D warnings
    nix develop -c cargo test
    nix develop -c arch-check
