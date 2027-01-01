# Encrypted DNS: options, and the units of the resolver. Imported by module.nix.
#
# Nothing here touches resolv.conf, resolved or NetworkManager: that the system asks the
# resolver is changed while it runs, in /run, as in every other system. So it can be turned on,
# off and to another provider in the window without a new build, and nothing else of the
# configuration has to know.
{
  config,
  lib,
  ...
}:

let
  inherit (lib) mkOption types;
  cfg = config.services.linux-snitch;
  program = lib.getExe' cfg.package "snitch-dns";

  server = types.submodule {
    options = {
      provider = mkOption {
        type = types.str;
        default = "custom";
        example = "quad9";
        description = "One of `snitchctl dns providers`, or `custom` with `server`.";
      };
      protocol = mkOption {
        type = types.enum [
          "https"
          "http3"
          "tls"
          "quic"
          "dnscrypt"
          "udp"
          "tcp"
        ];
        default = "https";
        description = "How to ask it. `udp` and `tcp` are not encrypted. An own server says it itself.";
      };
      id = mkOption {
        type = types.str;
        default = "";
        description = "The ID of your settings at NextDNS.";
      };
      server = mkOption {
        type = types.str;
        default = "";
        example = "tls://dns.example.org 192.0.2.1";
        description = "An own server: `https://`, `tls://`, `quic://`, `sdns://` or an IP address. After it, the addresses of its name.";
      };
    };
  };
in
{
  options.services.linux-snitch.dns = {
    enable = lib.mkEnableOption "encrypted DNS. This and the servers are what counts until they are changed in the window";

    servers = mkOption {
      type = types.listOf server;
      default = [
        {
          provider = "quad9";
          protocol = "https";
        }
        {
          provider = "cloudflare-security";
          protocol = "tls";
        }
      ];
      example = lib.literalExpression ''[ { provider = "adguard"; protocol = "quic"; } { provider = "quad9"; } ]'';
      description = "One server, and another one that answers while the first does not.";
    };

    local = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "corp.example" ];
      description = "Domains that only the network knows, besides those that it announces. They are looked up there, without encryption.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = lib.elem (lib.length cfg.dns.servers) [
          1
          2
        ];
        message = "services.linux-snitch.dns.servers needs one or two servers.";
      }
    ];

    users.users.linux-snitch-dns = {
      isSystemUser = true;
      group = "linux-snitch-dns";
    };
    users.groups.linux-snitch-dns = { };

    systemd.services.linux-snitch-dns = {
      description = "Encrypted DNS of Linux Snitch";
      documentation = [ "https://github.com/abdulrahman1s/linux-snitch" ];
      wantedBy = [ "multi-user.target" ];
      wants = [ "nss-lookup.target" ];
      after = [
        "linux-snitch.service"
        "resolvconf.service"
        "systemd-resolved.service"
      ];
      before = [
        "network-online.target"
        "nss-lookup.target"
      ];
      # snitchd writes the first while it is turned on, and the second for a moment to test a
      # server without that.
      unitConfig.ConditionPathExists = [
        "|/var/lib/linux-snitch/dns.on"
        "|/run/linux-snitch/dns-test"
      ];
      startLimitIntervalSec = 60;
      startLimitBurst = 5;
      onFailure = [ "linux-snitch-dns-undo.service" ];
      path = lib.optional config.networking.resolvconf.enable config.networking.resolvconf.package;

      serviceConfig = {
        Type = "notify";
        ExecStart = program;
        # These change the system, so they are not the user of the resolver.
        ExecStartPost = "+${program} apply";
        ExecReload = "+${program} apply";
        ExecStopPost = "+${program} undo --unless-it-comes-back";
        # It may not read the folder of snitchd.
        LoadCredential = "dns.json:/var/lib/linux-snitch/dns.json";
        # Programs cannot look up anything meanwhile.
        Restart = "on-failure";
        RestartSec = "200ms";
        # Otherwise each crash counts as a failure for good: the old servers would be asked
        # until it is back, without encryption.
        RestartMode = "direct";
        TimeoutStartSec = 20;
        WatchdogSec = 20;
        User = "linux-snitch-dns";
        Group = "linux-snitch-dns";
        RuntimeDirectory = "linux-snitch-dns";
        # /etc/resolv.conf can be a link to a file in there, also while it restarts.
        RuntimeDirectoryMode = "0755";
        RuntimeDirectoryPreserve = true;
        UMask = "0022";

        AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
        CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
        LimitCORE = 0; # the names that were looked up
        NoNewPrivileges = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        MemoryMax = "256M";
        PrivateDevices = true;
        PrivateTmp = true;
        ProtectClock = true;
        ProtectControlGroups = true;
        ProtectHome = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectProc = "invisible";
        ProtectSystem = "strict";
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_NETLINK" # to see that the network changed
          "AF_UNIX"
        ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [
          "@system-service"
          "~@privileged @resources"
        ];
      };
    };

    systemd.services.linux-snitch-dns-undo = {
      description = "Give the DNS settings back that Linux Snitch changed";
      documentation = [ "https://github.com/abdulrahman1s/linux-snitch" ];
      path = lib.optional config.networking.resolvconf.enable config.networking.resolvconf.package;
      # The computer has no names until this ran.
      startLimitIntervalSec = 0;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${program} undo";
      };
    };
  };
}
