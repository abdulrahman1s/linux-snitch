# Encrypted DNS: a provider of our own with its own authority for certificates, and computers that
# keep their DNS settings in different ways.
{
  pkgs,
  module,
  package,
}:

let
  inherit (pkgs) lib;

  # Made anew for each build, so nobody has to keep a secret.
  provider =
    pkgs.runCommand "provider"
      {
        nativeBuildInputs = [
          pkgs.openssl
          pkgs.python3
        ];
      }
      ''
        mkdir "$out" && cd "$out"
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
          -subj "/CN=Test authority" -keyout ca.key -out ca.pem
        certificate() {
          openssl req -x509 -CA ca.pem -CAkey ca.key -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
            -nodes -days 3650 -subj "/CN=$2" -addext "subjectAltName=DNS:$2" \
            -addext basicConstraints=critical,CA:FALSE -keyout "$1.key" -out "$1.pem"
        }
        certificate first dns.example.com
        certificate second backup.example.com
        openssl genpkey -algorithm ed25519 -outform DER -out long.der
        openssl genpkey -algorithm x25519 -outform DER -out short.der
        openssl pkey -in long.der -pubout -outform DER -out long.pub
        openssl pkey -in short.der -pubout -outform DER -out short.pub
        python3 ${pkgs.writeText "dnscrypt.py" ''
          import base64
          last = lambda name: open(name, "rb").read()[-32:]
          name = b"2.dnscrypt-cert.example.com"
          with open("dnscrypt.yaml", "w") as file:
              file.write(f"""provider_name: {name.decode()}
          public_key: "{last('long.pub').hex()}"
          private_key: "{(last('long.der') + last('long.pub')).hex()}"
          resolver_secret: "{last('short.der').hex()}"
          resolver_public: "{last('short.pub').hex()}"
          es_version: 1
          certificate_ttl: 8760h
          """)
          part = lambda value: bytes([len(value)]) + value
          stamp = b"\1" + bytes(8) + part(b"192.168.1.2:5443") + part(last("long.pub")) + part(name)
          open("stamp", "w").write("sdns://" + base64.urlsafe_b64encode(stamp).decode().rstrip("="))
        ''}
        rm *.der *.pub
      '';

  # Answers with what dnsmasq knows.
  encrypted = name: address: more: {
    wantedBy = [ "multi-user.target" ];
    after = [ "network-online.target" ];
    wants = [ "network-online.target" ];
    serviceConfig.Restart = "on-failure";
    script = ''
      exec ${lib.getExe pkgs.dnsproxy} --listen ${address} --port 0 --upstream 127.0.0.1 \
        --tls-crt ${provider}/${name}.pem --tls-key ${provider}/${name}.key \
        --tls-port 853 --https-port 443 ${more}
    '';
  };

  common = {
    security.pki.certificateFiles = [ "${provider}/ca.pem" ];
    environment.systemPackages = [
      pkgs.dig
      pkgs.jq
      pkgs.tcpdump
    ];
  };
  small = {
    imports = [
      module
      common
    ];
    services.linux-snitch = {
      enable = true;
      inherit package;
      background = false;
    };
    virtualisation.memorySize = 1024;
    networking.nameservers = [ "192.168.1.2" ];
  };
in
{
  config = {
    imports = [ common ];
    environment.etc."provider/stamp".source = "${provider}/stamp";
    security.polkit.extraConfig = ''
      polkit.addRule(function (action, subject) {
        if (action.id == "io.github.abdulrahman1s.LinuxSnitch.dns" && subject.user == "bob")
          return polkit.Result.YES;
      });
    '';
    services.linux-snitch.users = [ "bob" ];
    users.users.bob.isNormalUser = true;
  };

  world = {
    services.dnsmasq.settings = {
      host-record = [
        # What a test asks for.
        "example.com,192.168.1.2"
        "www.example.com,192.168.1.2,fd00::2"
        "nas.home.arpa,192.168.1.7"
      ];
      # It knows all of this domain.
      local = "/example.com/";
      # Everything below it.
      address = "/wild.example.com/192.168.1.2";
      txt-record = ''large.example.com,"${lib.concatStrings (lib.genList (_: "0123456789") 20)}","${
        lib.concatStrings (lib.genList (_: "abcdefghij") 20)
      }","${lib.concatStrings (lib.genList (_: "klmnopqrst") 20)}"'';
    };
    systemd.services.first =
      encrypted "first" "192.168.1.2"
        "--quic-port 853 --http3 --dnscrypt-port 5443 --dnscrypt-config ${provider}/dnscrypt.yaml";
    systemd.services.second = encrypted "second" "198.51.100.2" "";
  };

  others = {
    # As in many other systems: a file that nobody manages.
    with_a_file = {
      imports = [ small ];
      networking.resolvconf.enable = false;
      environment.etc."resolv.conf".enable = false;
      systemd.tmpfiles.rules = [ "f /etc/resolv.conf 0664 root users - nameserver 192.168.1.2" ];
    };
    with_resolvconf = {
      imports = [ small ];
      # From the configuration, without anyone at the window.
      services.linux-snitch.dns = {
        enable = true;
        servers = [ { server = "tls://dns.example.com 192.168.1.2"; } ];
      };
    };
  };

  script = builtins.readFile ./dns.py;
}
