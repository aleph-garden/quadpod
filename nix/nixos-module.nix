{withSystem, ...}: {
  flake.nixosModules.default = {
    config,
    lib,
    pkgs,
    ...
  }: let
    cfg = config.services.quadpod;
    toml = pkgs.formats.toml {};
    configFile = toml.generate "quadpod.toml" cfg.settings;
    state = "/var/lib/quadpod";

    # `quadpod owner reset` opens the store the service writes, so it runs as
    # the service's user; the pod refuses while the service holds the store.
    ownerReset = pkgs.writeShellApplication {
      name = "quadpod-owner-reset";
      runtimeInputs = [pkgs.util-linux];
      text = ''
        exec setpriv --reuid=quadpod --regid=quadpod --init-groups \
          ${lib.getExe cfg.package} owner reset --config ${configFile}
      '';
    };
  in {
    options.services.quadpod = {
      enable = lib.mkEnableOption "quadpod, a SPARQL-authoritative Solid pod";

      package = lib.mkOption {
        type = lib.types.package;
        default = withSystem pkgs.stdenv.hostPlatform.system ({config, ...}: config.packages.default);
        defaultText = lib.literalMD "the package this flake builds";
        description = "The quadpod package to run.";
      };

      op.enable = lib.mkEnableOption ''
        the pod's own OpenID Provider. Sets `settings.op_signing_keys` to a key
        file in the state directory, which the pod generates at its first start
      '';

      settings = lib.mkOption {
        description = ''
          The pod's configuration file, one key per flag of `quadpod --help`
          in snake_case. The pod refuses to start on a key it does not know.
        '';
        default = {};
        type = lib.types.submodule {
          freeformType = toml.type;
          options = {
            base_uri = lib.mkOption {
              type = lib.types.str;
              example = "https://pod.example/";
              description = "Public base URI of the pod, with a trailing slash.";
            };
            owner_webid = lib.mkOption {
              type = lib.types.str;
              example = "https://pod.example/profile/card#me";
              description = "WebID of the pod owner.";
            };
            rdf_store = lib.mkOption {
              type = lib.types.str;
              default = "rocksdb:${state}/rdf";
              description = "Where the RDF lives.";
            };
            blob_store = lib.mkOption {
              type = lib.types.str;
              default = "local:${state}/blobs";
              description = "Where non-RDF resource bytes live.";
            };
          };
        };
      };
    };

    config = lib.mkIf cfg.enable {
      services.quadpod.settings.op_signing_keys = lib.mkIf cfg.op.enable (lib.mkDefault "${state}/op-keys.json");

      users.users.quadpod = {
        isSystemUser = true;
        group = "quadpod";
        home = state;
      };
      users.groups.quadpod = {};

      environment.systemPackages = [ownerReset];

      # Local blob storage refuses a directory that does not exist; RocksDB
      # creates its own.
      systemd.tmpfiles.rules = ["d ${state}/blobs 0750 quadpod quadpod -"];

      systemd.services.quadpod = {
        description = "quadpod Solid pod";
        wantedBy = ["multi-user.target"];
        wants = ["network-online.target"];
        after = ["network-online.target"];
        serviceConfig = {
          ExecStart = "${lib.getExe cfg.package} --config ${configFile}";
          User = "quadpod";
          Group = "quadpod";
          StateDirectory = "quadpod";
          StateDirectoryMode = "0750";
          Restart = "on-failure";
          NoNewPrivileges = true;
          ProtectSystem = "strict";
          ProtectHome = true;
          PrivateTmp = true;
          PrivateDevices = true;
          ProtectKernelTunables = true;
          ProtectKernelModules = true;
          ProtectControlGroups = true;
          RestrictSUIDSGID = true;
        };
      };
    };
  };
}
