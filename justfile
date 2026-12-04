# list recipes
default:
    @just --list

# rerun the tests on every change
dev:
    watchexec -e rs,toml -- cargo test -q

# run the tests; arguments go to cargo test (`just test op::token`)
test *args:
    cargo test {{ args }}

# run the pod; arguments go to the binary (`just run --help`)
run *args:
    cargo run -- {{ args }}

# format all files
fmt:
    treefmt

# everything CI checks
check:
    nix flake check
