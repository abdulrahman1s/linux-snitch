{ self }:
{
  config,
  lib,
  pkgs,
  ...
}:

let
  inherit (lib) mkOption types;
  cfg = config.services.linux-snitch;

  orNull =
    type: description:
    mkOption {
      type = types.nullOr type;
      default = null;
      inherit description;
    };

  # The same names as in the JSON of `snitchctl rules --json`.
  rule = types.submodule {
    options = {
      action = mkOption {
        type = types.enum [
          "allow"
          "deny"
          "ask"
        ];
        description = "What to do with connections that this rule is about.";
      };
      direction = orNull (types.enum [
        "out"
        "in"
      ]) "Only connections in this direction.";
      app = orNull types.str "Only this app, such as `service:nginx`. `snitchctl connections --json` shows them.";
      process = orNull types.str "Only this program file of the app.";
      user = orNull types.ints.unsigned "Only programs of the user with this number.";
      remote = mkOption {
        type =
          types.either
            (types.enum [
              "any"
              "local-network"
              "multicast"
              "broadcast"
            ])
            (
              types.attrTag (
                lib.genAttrs [ "addresses" "hosts" "domains" ] (_: mkOption { type = types.listOf types.str; })
              )
            );
        default = "any";
        example = {
          domains = [ "example.com" ];
        };
        description = "The other side. Domains include everything below them.";
      };
      protocol = orNull (types.enum [
        "tcp"
        "udp"
        "icmp"
        "other"
      ]) "Only this protocol.";
      ports = mkOption {
        type = types.nullOr (
          types.coercedTo types.port (port: [
            port
            port
          ]) (types.addCheck (types.listOf types.port) (ports: lib.length ports == 2))
        );
        default = null;
        example = 443;
        description = "One port, or the first and the last of a range.";
      };
      profile = orNull types.str "Only while this profile is active.";
      priority = mkOption {
        type = types.bool;
        default = false;
        description = "Goes before all rules without it, however specific they are.";
      };
      notes = mkOption {
        type = types.str;
        default = "";
        description = "Shown with the rule.";
      };
    };
  };

  list = types.submodule {
    options = {
      name = mkOption {
        type = types.str;
        description = "Shown in the window.";
      };
      url = mkOption {
        type = types.strMatching "https://.*";
        description = "Where the list is.";
      };
      names = mkOption {
        type = types.enum [
          "hosts"
          "domains"
        ];
        default = "domains";
        description = "Whether a name in the list also stands for everything below it.";
      };
      hours = mkOption {
        type = types.ints.positive;
        default = 24;
        description = "Time between updates.";
      };
    };
  };

  # What is not set is left out.
  configuration = lib.filterAttrs (_: value: value != null) {
    inherit (cfg) mode home;
    rules = map (lib.filterAttrs (_: value: value != null)) cfg.rules;
    lists = map (list: list // { enabled = true; }) cfg.lists;
    dns = {
      on = cfg.dns.enable;
      inherit (cfg.dns) servers local;
    };
  };
in
{
  imports = [ ./dns.nix ];

  options.services.linux-snitch = {
    enable = lib.mkEnableOption "Linux Snitch, which shows what programs connect to, and can ask before they do";

    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "linux-snitch.packages.\${system}.default";
      description = "The package to use.";
    };

    users = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "alice" ];
      description = ''
        Who may see all connections, change rules and answer alerts. Every program of these users may, too.
      '';
    };

    mode = orNull (types.enum [
      "alert"
      "silent-allow"
      "silent-deny"
    ]) "The mode until it is changed in the window. Without it: `silent-allow`, which blocks nothing.";

    home = mkOption {
      type = types.nullOr (types.addCheck (types.listOf types.float) (home: lib.length home == 2));
      default = null;
      example = [
        30.04
        31.24
      ];
      description = "Latitude and longitude of this computer on the map. Without it: about there, from the time zone.";
    };

    rules = mkOption {
      type = types.listOf rule;
      default = [ ];
      example = lib.literalExpression ''
        [ { action = "allow"; app = "service:nginx"; direction = "in"; ports = 443; } ]
      '';
      description = "Rules that can only be changed here. The window shows them, next to its own.";
    };

    lists = mkOption {
      type = types.listOf list;
      default = [ ];
      description = "Block lists that are always there.";
    };

    geoDatabase = mkOption {
      type = types.nullOr types.path;
      default = pkgs.dbip-city-lite.mmdb;
      defaultText = lib.literalExpression "pkgs.dbip-city-lite.mmdb";
      description = "Where addresses are, in the MMDB format. `null`: the map stays empty.";
    };

    background = mkOption {
      type = types.bool;
      default = true;
      description = "Start the app, without its window, with the desktop. Without it nobody sees alerts.";
    };

    transparent = mkOption {
      type = types.bool;
      default = false;
      description = "Show the desktop behind the window, for users who chose nothing else in its settings. Best with a compositor that blurs it.";
    };

    noctaliaPlugins = mkOption {
      type = types.path;
      readOnly = true;
      default = "${cfg.package}/share/noctalia-plugins";
      defaultText = lib.literalExpression ''"''${package}/share/noctalia-plugins"'';
      description = "A source of plugins for Noctalia (`kind = \"path\"`) that has the widget.";
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ cfg.package ];
    # A source of plugins that stays in its place after an update.
    environment.pathsToLink = [ "/share/noctalia-plugins" ];
    environment.etc."linux-snitch/config.json".text = builtins.toJSON configuration;
    environment.etc."xdg/linux-snitch/window.json" = lib.mkIf cfg.transparent {
      text = builtins.toJSON { transparent = true; };
    };

    # Asks for the password before what lets more through.
    security.polkit.enable = true;

    users.groups.linux-snitch.members = cfg.users;

    # The service may not load them.
    boot.kernelModules = [
      "nf_conntrack_netlink"
      "nfnetlink_queue"
      "nft_ct"
      "nft_queue"
      "nft_reject_inet"
    ];

    systemd.services.linux-snitch = {
      description = "Linux Snitch";
      documentation = [ "https://github.com/abdulrahman1s/linux-snitch" ];
      wantedBy = [ "multi-user.target" ];
      # As early as it can, but nothing waits for it, not even the target that wants it.
      unitConfig.DefaultDependencies = false;
      after = [
        "sysinit.target"
        "systemd-modules-load.service"
      ];
      requires = [ "sysinit.target" ];
      conflicts = [ "shutdown.target" ];
      before = [ "shutdown.target" ];
      restartTriggers = [ config.environment.etc."linux-snitch/config.json".source ];

      path = [
        pkgs.conntrack-tools
        pkgs.nftables
        pkgs.polkit # pkcheck
      ];
      environment = lib.optionalAttrs (cfg.geoDatabase != null) {
        LINUX_SNITCH_GEO = toString cfg.geoDatabase;
      };

      serviceConfig = {
        Type = "notify";
        ExecStart = lib.getExe' cfg.package "snitchd";
        # Without the table there is nothing that could hold a packet.
        ExecStopPost = "-${lib.getExe pkgs.nftables} destroy table inet linux_snitch";
        Restart = "on-failure";
        RestartSec = 2;
        TimeoutStartSec = 30;
        # A service that hangs is the one thing that the queue does not get past.
        WatchdogSec = 10;
        # The socket belongs to the group.
        Group = "linux-snitch";
        RuntimeDirectory = "linux-snitch";
        RuntimeDirectoryMode = "0750";
        StateDirectory = "linux-snitch";
        StateDirectoryMode = "0700";
        UMask = "0077";
        LimitMEMLOCK = "infinity";

        CapabilityBoundingSet = [
          "CAP_BPF" # the eBPF program…
          "CAP_PERFMON" # …that looks into the kernel
          "CAP_NET_ADMIN" # the queue, the rules of nftables and the end of connections
          "CAP_SYS_PTRACE" # which program file a process of another user runs
          "CAP_DAC_READ_SEARCH"
        ];
        NoNewPrivileges = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        PrivateDevices = true;
        PrivateTmp = true;
        ProtectClock = true;
        ProtectControlGroups = true; # they are only read
        ProtectHome = "read-only"; # apps that a user installed
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectSystem = "strict";
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_NETLINK"
          "AF_UNIX"
        ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [
          "@system-service"
          "bpf"
          "perf_event_open"
        ];
      };
    };

    systemd.user.services.linux-snitch = lib.mkIf cfg.background {
      description = "Alerts of Linux Snitch";
      wantedBy = [ "graphical-session.target" ];
      partOf = [ "graphical-session.target" ];
      after = [ "graphical-session.target" ];
      unitConfig.ConditionGroup = "linux-snitch";
      serviceConfig = {
        ExecStart = "${lib.getExe cfg.package} --background";
        Restart = "on-failure";
        RestartSec = 5;
      };
    };
  };
}
