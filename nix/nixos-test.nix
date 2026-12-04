{self, ...}: {
  perSystem = {
    lib,
    pkgs,
    system,
    ...
  }: {
    # A VM boots the module, so the check needs KVM; x86_64-linux only.
    checks = lib.optionalAttrs (system == "x86_64-linux") {
      nixos-service = pkgs.testers.runNixOSTest {
        name = "quadpod-service";
        nodes.machine = {
          imports = [self.nixosModules.default];
          services.quadpod = {
            enable = true;
            op.enable = true;
            settings = {
              base_uri = "http://localhost:3080/";
              owner_webid = "http://localhost:3080/profile/card#me";
              # Not the default port, so an open 3080 shows the settings reach the pod.
              listen = "127.0.0.1:3080";
            };
          };
        };

        testScript = ''
          import re

          BASE = "http://localhost:3080"

          def setup_urls():
              out = machine.succeed("journalctl -u quadpod --no-pager -o cat")
              return re.findall(BASE + r"/\.account/setup\?token=[A-Za-z0-9_-]+", out)

          def capture(pattern, text):
              m = re.search(pattern, text, re.I)
              assert m is not None, f"no match for {pattern} in {text}"
              return m.group(1)

          def started():
              machine.wait_for_unit("quadpod.service")
              machine.wait_for_open_port(3080)

          started()

          with subtest("the OP key file is generated and discovery answers"):
              machine.succeed("test -s /var/lib/quadpod/op-keys.json")
              machine.succeed(f"curl -sf {BASE}/.well-known/openid-configuration | grep -q '\"issuer\"'")

          with subtest("setup creates the account"):
              urls = setup_urls()
              assert len(urls) == 1, urls
              page = machine.succeed(f"curl -s -D /tmp/headers '{urls[0]}'")
              headers = machine.succeed("cat /tmp/headers")
              csrf = capture(r'name="csrf" value="([^"]+)"', page)
              token = capture(r'name="token" value="([^"]+)"', page)
              cookie = capture(r"set-cookie: csrf=([^;]+)", headers)
              status = machine.succeed(
                  f"curl -s -o /dev/null -w '%{{http_code}}' -H 'Cookie: csrf={cookie}' "
                  f"--data-urlencode 'csrf={csrf}' --data-urlencode 'token={token}' "
                  f"--data-urlencode 'password=correct horse battery staple' {BASE}/.account/setup"
              )
              assert status == "303", status

          with subtest("a restart keeps the account"):
              machine.succeed("systemctl restart quadpod")
              started()
              assert len(setup_urls()) == 1, "the restart found no account"

          with subtest("the service can write its state directory and nothing else"):
              pid = machine.succeed("systemctl show -p MainPID --value quadpod").strip()
              enter = f"nsenter -t {pid} -m -S $(id -u quadpod) -G $(id -g quadpod) --"
              machine.succeed(f"{enter} touch /var/lib/quadpod/probe")
              machine.fail(f"{enter} touch /etc/quadpod-probe")

          with subtest("the reset refuses while the service runs"):
              machine.fail("quadpod-owner-reset")

          with subtest("the reset with the service stopped leads to a new setup"):
              machine.succeed("systemctl stop quadpod")
              machine.succeed("quadpod-owner-reset")
              machine.succeed("systemctl start quadpod")
              started()
              assert len(setup_urls()) == 2, "the start after the reset logged no setup URL"
        '';
      };
    };
  };
}
