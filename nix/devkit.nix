{inputs, ...}: {
  imports = [inputs.devkit.flakeModules.default];

  perSystem = {
    config,
    pkgs,
    ...
  }: {
    devkit.packages = [
      pkgs.cargo
      pkgs.rustc
      # clippy and rustfmt come from the same nixpkgs as rustc. A clippy driver
      # built by another rustc than the one that compiled the dependencies
      # fails the whole tree with E0514.
      pkgs.clippy
      pkgs.rustfmt
      # The advisory check CI runs, pinned by flake.lock like every other tool.
      pkgs.cargo-audit
      # The documentation site under site/ builds with bun (ADR-15).
      pkgs.bun
      # Sets LIBCLANG_PATH and the clang arguments Oxigraph's bindgen needs.
      pkgs.rustPlatform.bindgenHook
      # josekit links OpenSSL, which openssl-sys finds through pkg-config.
      pkgs.pkg-config
      pkgs.openssl
      config.packages.arch-check
    ];
    # cargo's tests need the crates, which the sandbox cannot fetch, so the
    # test check is crane's (nix/package.nix).
    devkit.testCommand = null;
    treefmt.programs.rustfmt = {
      enable = true;
      # The crate's edition, so treefmt formats what `cargo fmt` formats.
      edition = "2021";
    };
  };
}
