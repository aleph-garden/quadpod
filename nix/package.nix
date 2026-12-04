{inputs, ...}: {
  perSystem = {
    lib,
    pkgs,
    ...
  }: let
    craneLib = inputs.crane.mkLib pkgs;

    # What the build and the tests read: the crate, its tests, and the
    # generated configuration reference one test compares against.
    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions [
        ../Cargo.toml
        ../Cargo.lock
        ../src
        ../tests
        ../docs/reference
      ];
    };

    common = {
      inherit src;
      strictDeps = true;
      nativeBuildInputs = [pkgs.rustPlatform.bindgenHook pkgs.pkg-config];
      # josekit signs and verifies through OpenSSL.
      buildInputs = [pkgs.openssl];
      # rustemo-compiler (a build dependency of rudof_lib) runs `git rev-parse`
      # in its build script unless GIT_HASH is set, and the sandbox has no git.
      GIT_HASH = "";
    };

    # Built once; the package, clippy and the tests all start from it.
    cargoArtifacts = craneLib.buildDepsOnly common;
  in {
    packages.default = craneLib.buildPackage (common
      // {
        inherit cargoArtifacts;
        # The tests run as their own check.
        doCheck = false;
        meta.mainProgram = "quadpod";
      });

    checks = {
      clippy = craneLib.cargoClippy (common
        // {
          inherit cargoArtifacts;
          cargoClippyExtraArgs = "--all-targets -- -D warnings";
        });
      test = craneLib.cargoTest (common
        // {
          inherit cargoArtifacts;
          # reqwest loads the system's CA certificates when it builds a client,
          # and the sandbox has none.
          SSL_CERT_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
        });
    };
  };
}
