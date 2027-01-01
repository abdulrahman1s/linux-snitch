# A virtual machine to try a build of `cargo build` in, as the service and with its
# limits: `nix run .#vm`, then `ssh -p 2222 root@localhost`.
{
  nixpkgs,
  pkgs,
  module,
}:

let
  # Runs what is in the shared folder at that moment.
  local = pkgs.runCommand "linux-snitch-local" { meta.mainProgram = "linux-snitch"; } ''
    mkdir -p "$out/bin" "$out/share"
    for program in snitchd snitchctl snitch-dns linux-snitch; do
      printf '#!%s\nexec /build/%s "$@"\n' ${pkgs.runtimeShell} "$program" > "$out/bin/$program"
    done
    chmod +x "$out"/bin/*
    install -Dm644 ${../packaging/io.github.abdulrahman1s.LinuxSnitch.policy} \
      "$out/share/polkit-1/actions/io.github.abdulrahman1s.LinuxSnitch.policy"
  '';

  machine = nixpkgs.lib.nixosSystem {
    modules = [
      module
      "${nixpkgs}/nixos/modules/virtualisation/qemu-vm.nix"
      (
        { config, lib, ... }:
        {
          nixpkgs.pkgs = pkgs;
          system.stateVersion = lib.trivial.release;
          networking.hostName = "snitch-vm";
          boot.kernelPackages = pkgs.linuxPackages_latest;
          virtualisation = {
            cores = 4;
            memorySize = 2048;
            graphics = false;
            diskImage = null; # everything is gone afterwards
            sharedDirectories.build = {
              source = "$LINUX_SNITCH_BUILD";
              target = "/build";
            };
          };

          services.linux-snitch = {
            enable = true;
            package = local;
            users = [ "alice" ];
            background = false;
          };
          # It does not exist until someone builds it.
          systemd.services.linux-snitch.unitConfig.RequiresMountsFor = "/build";

          users.users.root.initialHashedPassword = lib.mkForce "";
          users.users.alice = {
            isNormalUser = true;
            initialHashedPassword = "";
          };
          services.getty.autologinUser = "root";
          services.openssh = {
            enable = true;
            settings = {
              PermitRootLogin = "yes";
              PermitEmptyPasswords = "yes";
            };
          };
          security.pam.services.sshd.allowNullPassword = true;
          services.resolved.enable = true;
          environment.systemPackages = with pkgs; [
            bpftools
            config.boot.kernelPackages.perf
            conntrack-tools
            dig
            iperf3
            jq
            nftables
            python3
            socat
            strace
            tcpdump
          ];
        }
      )
    ];
  };
in
pkgs.writeShellScriptBin "linux-snitch-vm" ''
  # The folder with the programs: an argument, or that of `cargo build`.
  LINUX_SNITCH_BUILD=$(realpath "''${1:-target/debug}") || exit
  export LINUX_SNITCH_BUILD
  shift || true
  # Another port for a second one at the same time.
  port=''${LINUX_SNITCH_VM_PORT:-2222}
  export QEMU_NET_OPTS="hostfwd=tcp:127.0.0.1:$port-:22"
  cat >&2 <<END
  /build is $LINUX_SNITCH_BUILD
    ssh -p $port -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@localhost
    systemctl restart linux-snitch; journalctl -fu linux-snitch
  Ctrl+A X ends it.
  END
  exec ${machine.config.system.build.vm}/bin/run-snitch-vm-vm "$@"
''
