{
  perSystem = {pkgs, ...}: let
    arch-check = pkgs.writeShellApplication {
      name = "arch-check";
      runtimeInputs = with pkgs; [jq yq-go ripgrep fd coreutils gawk];
      text = builtins.readFile ./arch-check;
    };
  in {
    packages.arch-check = arch-check;

    # Every rule in docs/constraints.md, run against the committed source.
    checks.arch = pkgs.runCommand "arch-check" {nativeBuildInputs = [arch-check];} ''
      cp -r ${../.} src
      chmod -R u+w src
      cd src
      arch-check
      touch $out
    '';
  };
}
