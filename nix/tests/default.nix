# The service in virtual machines: `machine` has it, `server` is the rest of the world.
# Each part is a test of its own, so that they can run at the same time.
{
  pkgs,
  module,
  package,
}:

let
  inherit (pkgs) lib;

  # Connects and is gone at once. Two names, to see whether they are told apart.
  quick = pkgs.runCommandCC "quick" { } ''
    mkdir -p "$out/bin"
    $CC -O2 -o "$out/bin/quick-a" ${./quick.c}
    cp "$out/bin/quick-a" "$out/bin/quick-b"
    cp "$out/bin/quick-a" "$out/bin/quick-self"
    cp "$out/bin/quick-a" "$out/bin/other-route"
  '';

  server =
    { pkgs, ... }:
    {
      networking.firewall.enable = false;
      networking.interfaces.eth1.ipv6.addresses = [
        {
          address = "fd00::2";
          prefixLength = 64;
        }
        # Without a name.
        {
          address = "fd00::3";
          prefixLength = 64;
        }
      ];
      # One that counts as being on the internet.
      networking.interfaces.eth1.ipv4.addresses = [
        {
          address = "198.51.100.2";
          prefixLength = 32;
        }
      ];
      services.dnsmasq = {
        enable = true;
        resolveLocalQueries = false;
        settings = {
          no-resolv = true;
          no-hosts = true;
          host-record = [
            "www.example.test,192.168.1.2,fd00::2"
            "other.example.test,192.168.1.2"
          ];
        };
      };
      systemd.services.answer = {
        wantedBy = [ "multi-user.target" ];
        script = "exec ${lib.getExe pkgs.python3} ${./server.py}";
      };
      environment.systemPackages = [
        pkgs.curl
        pkgs.iperf3
        pkgs.python3 # for the benchmark
      ];
    };

  test =
    name:
    {
      script,
      config ? { },
      kernel ? pkgs.linuxPackages,
      # More for `server`, and other machines. Their names come after `server`, as that
      # gives the addresses.
      world ? { },
      others ? { },
    }:
    pkgs.testers.runNixOSTest {
      name = "linux-snitch-${name}";
      nodes = {
        server.imports = [
          server
          world
        ];
        machine = {
          imports = [
            module
            config
          ];
          boot.kernelPackages = kernel;
          virtualisation.cores = 2;
          virtualisation.memorySize = 1536;
          services.linux-snitch = {
            enable = true;
            inherit package;
            users = [ "alice" ];
            background = false;
          };
          users.users.alice.isNormalUser = true;
          networking.interfaces.eth1.ipv6.addresses = [
            {
              address = "fd00::1";
              prefixLength = 64;
            }
          ];
          networking.interfaces.eth1.ipv4.routes = [
            {
              address = "198.51.100.0";
              prefixLength = 24;
              via = "192.168.1.2";
            }
          ];
          networking.nameservers = [ "192.168.1.2" ];
          services.resolved.enable = true;
          environment.systemPackages = [
            pkgs.iperf3
            pkgs.python3
            pkgs.socat
            quick
          ];
        };
      }
      // others;
      testScript = builtins.readFile ./common.py + script;
    };

  # What depends on the kernel most, on the oldest, the usual and the newest one.
  onKernels =
    name: script:
    lib.mapAttrs'
      (
        suffix: kernel:
        lib.nameValuePair "${name}${suffix}" (test "${name}${suffix}" { inherit script kernel; })
      )
      {
        "" = pkgs.linuxPackages;
        "-oldest" = pkgs.linuxPackages_6_12;
        "-newest" = pkgs.linuxPackages_latest;
      };
in
onKernels "decide" (builtins.readFile ./decide.py)
// onKernels "attribution" (builtins.readFile ./attribution.py)
// {
  incoming = test "incoming" {
    config = {
      networking.firewall.allowedTCPPorts = [ 8000 ];
      # Two services that differ only in whether the firewall lets someone in.
      systemd.services = lib.genAttrs [ "open" "closed" ] (name: {
        wantedBy = [ "multi-user.target" ];
        script = "exec ${lib.getExe pkgs.python3} -m http.server ${
          if name == "open" then "8000" else "8001"
        } -d /var/empty";
      });
    };
    script = builtins.readFile ./incoming.py;
  };

  dns = test "dns" (import ./dns.nix { inherit pkgs module package; });

  # Package managers, and programs for Windows.
  helpers = test "helpers" {
    config = {
      virtualisation.memorySize = lib.mkForce 2048;
      environment.systemPackages = [
        pkgs.wine64
        pkgs.bubblewrap
        (pkgs.writeShellScriptBin "makepkg" ''
          ${lib.getExe pkgs.curl} -sf --max-time 5 "$1"
          exit $?
        '')
        (pkgs.pkgsCross.mingwW64.runCommandCC "connect" { } ''
          mkdir -p "$out/bin"
          $CC -o "$out/bin/connect.exe" ${./connect.c} -lws2_32
        '')
      ];
    };
    script = builtins.readFile ./helpers.py;
  };

  recovery = test "recovery" { script = builtins.readFile ./recovery.py; };

  sandbox = test "sandbox" {
    config = {
      virtualisation.docker.enable = true;
      environment.systemPackages = [
        pkgs.passt
        (pkgs.makeDesktopItem {
          name = "com.sandboxed.demo";
          desktopName = "Demo in a sandbox";
          exec = "demo";
        })
      ];
      environment.etc."image.tar.gz".source = pkgs.dockerTools.buildImage {
        name = "web";
        tag = "1";
        copyToRoot = [ pkgs.curl ];
      };
    };
    script = builtins.readFile ./sandbox.py;
  };

  routing = test "routing" {
    config.networking.firewall.checkReversePath = false;
    script = builtins.readFile ./routing.py;
  };

  module = test "module" {
    config = {
      services.linux-snitch = {
        users = [ "bob" ];
        mode = "silent-deny";
        home = [
          30.04
          31.24
        ];
        rules = [
          {
            action = "allow";
            remote.domains = [ "example.test" ];
            ports = 80;
            notes = "From the configuration";
          }
        ];
        background = lib.mkForce true;
      };
      users.users.bob.isNormalUser = true;
      environment.systemPackages = [
        pkgs.jq
        (pkgs.writeShellScriptBin "terminal" ''exec ${lib.getExe pkgs.python3} ${./terminal.py} "$@"'')
      ];
      security.polkit.extraConfig = ''
        polkit.addRule(function (action, subject) {
          if (action.id.startsWith("io.github.abdulrahman1s.LinuxSnitch.") && subject.user == "bob")
            return polkit.Result.YES;
        });
      '';
    };
    script = builtins.readFile ./module.py;
  };

  # Not a check, as its result is numbers: see packages.benchmark in flake.nix.
  benchmark = test "benchmark" {
    kernel = pkgs.linuxPackages_latest;
    script = builtins.readFile ./benchmark.py;
  };
}
