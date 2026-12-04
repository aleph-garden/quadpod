{
  description = "quadpod - SPARQL-authoritative Solid pod";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    flake-parts.url = "github:hercules-ci/flake-parts";
    import-tree.url = "github:vic/import-tree";
    devkit = {
      url = "github:tophcodes/devkit";
      inputs.nixpkgs.follows = "nixpkgs";
      inputs.flake-parts.follows = "flake-parts";
    };
    crane.url = "github:ipetkov/crane";
  };

  # Every .nix file under nix/, tools/ and packages/ is a flake-parts module.
  outputs = inputs:
    inputs.flake-parts.lib.mkFlake {inherit inputs;}
    (inputs.import-tree (builtins.filter builtins.pathExists [./nix ./tools ./packages]));
}
