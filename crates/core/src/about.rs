//! What a program or a server is for, in a sentence from `locales/<language>/about.ftl`.
//! It explains a name, and proves nothing: a program that could have taken the name of
//! another gets no explanation, and that of a server is shown with the name it is about.

use crate::identity::Kind;
use crate::net::{Direction, Protocol, in_domain};
use crate::protocol::Entry;

/// The key of the text, and the apps it is about, as rules name them. For a command it is
/// the name of its file, or the end of the path.
const PROGRAMS: &[(&str, &[&str])] = &[
    (
        "about-program-names",
        &[
            "service:systemd-resolved",
            "service:dnsmasq",
            "service:unbound",
            "service:named",
            "service:dnsproxy",
            "service:dnscrypt-proxy",
        ],
    ),
    (
        "about-program-clock",
        &[
            "service:systemd-timesyncd",
            "service:chronyd",
            "service:chrony",
            "service:ntpd",
            "service:ntp",
            "service:ntpsec",
            "service:openntpd",
        ],
    ),
    (
        "about-program-network",
        &["service:networkmanager", "service:systemd-networkd", "service:dhcpcd", "service:iwd"],
    ),
    ("about-program-discovery", &["service:avahi-daemon", "service:wsdd"]),
    ("about-program-printing", &["service:cups", "service:cups-browsed"]),
    ("about-program-firmware", &["service:fwupd", "service:fwupd-refresh", "command:fwupdmgr"]),
    ("about-program-packagekit", &["packages:packagekit"]),
    (
        "about-program-updates",
        &[
            "service:apt-daily",
            "service:apt-daily-upgrade",
            "service:unattended-upgrades",
            "service:dnf-makecache",
            "service:dnf5-makecache",
            "service:dnf-automatic",
            "service:dnf5-automatic",
        ],
    ),
    (
        "about-program-packages",
        &[
            "packages:apt",
            "packages:dnf",
            "packages:eopkg",
            "packages:homebrew",
            "packages:pacman",
            "packages:pamac",
            "packages:portage",
            "packages:rpm-ostree",
            "packages:zypper",
        ],
    ),
    ("about-program-aur", &["packages:makepkg", "packages:paru", "packages:yay"]),
    ("about-program-wine", &["wine"]),
    ("about-program-game", &["steam:"]),
    ("about-program-store", &["app:org.gnome.software", "app:org.kde.discover"]),
    ("about-program-snap", &["packages:snap"]),
    ("about-program-flatpak", &["packages:flatpak"]),
    ("about-program-nix", &["packages:nix"]),
    ("about-program-location", &["service:geoclue"]),
    ("about-program-tailscale", &["service:tailscaled", "command:tailscale"]),
    ("about-program-vpn", &["service:openvpn", "service:openvpn-client", "service:mullvad-daemon"]),
    (
        "about-program-containers",
        &["service:docker", "service:containerd", "service:podman", "command:podman"],
    ),
    ("about-program-ssh-server", &["service:sshd", "service:ssh"]),
    ("about-program-motd", &["service:motd-news"]),
    ("about-program-crash-reports", &["service:whoopsie", "service:apport-autoreport"]),
    (
        "about-program-web-server",
        &["service:nginx", "service:apache2", "service:httpd", "service:caddy", "service:lighttpd"],
    ),
    (
        "about-program-file-server",
        &["service:smbd", "service:smb", "service:nmbd", "service:nmb", "service:samba-smbd"],
    ),
    ("about-program-certificates", &["service:certbot"]),
    ("about-program-sound", &["service:pipewire"]),
    ("about-program-kernel", &["kernel"]),
    ("about-program-transfer", &["command:curl", "command:wget", "command:wget2"]),
    ("about-program-git", &["command:git", "command:git-remote-http", "command:git-remote-https"]),
    ("about-program-ssh", &["command:ssh"]),
    ("about-program-rsync", &["command:rsync"]),
    ("about-program-ping", &["command:ping"]),
    ("about-program-lookup", &["command:dig", "command:nslookup", "command:host"]),
    (
        "about-program-interpreter",
        &[
            "command:python",
            "command:node",
            "command:java",
            "command:perl",
            "command:ruby",
            "command:php",
            "command:bun",
            "command:deno",
            "command:bash",
            "command:sh",
        ],
    ),
    (
        "about-program-browser",
        &[
            "app:firefox",
            "app:firefox_firefox",
            "app:firefox-esr",
            "app:org.mozilla.firefox",
            "app:google-chrome",
            "app:com.google.chrome",
            "app:chromium",
            "app:chromium-browser",
            "app:chromium_chromium",
            "app:org.chromium.chromium",
            "app:brave",
            "app:brave-browser",
            "app:com.brave.browser",
            "app:vivaldi-stable",
            "app:com.vivaldi.vivaldi",
            "app:microsoft-edge",
            "app:com.microsoft.edge",
            "app:librewolf",
            "app:io.gitlab.librewolf-community",
            "app:app.zen_browser.zen",
            "app:org.gnome.epiphany",
            "app:org.kde.falkon",
        ],
    ),
    (
        "about-program-mail",
        &[
            "app:thunderbird",
            "app:net.thunderbird.thunderbird",
            "app:org.mozilla.thunderbird",
            "app:org.gnome.evolution",
            "app:org.gnome.geary",
            "app:org.kde.kmail2",
        ],
    ),
    (
        "about-program-chat",
        &[
            "app:org.telegram.desktop",
            "app:discord",
            "app:com.discordapp.discord",
            "app:signal-desktop",
            "app:signal",
            "app:org.signal.signal",
            "app:slack",
            "app:com.slack.slack",
            "app:im.riot.riot",
            "app:element-desktop",
            "app:org.gnome.fractal",
        ],
    ),
    ("about-program-steam", &["app:steam", "app:com.valvesoftware.steam"]),
    ("about-program-spotify", &["app:spotify", "app:spotify_spotify", "app:com.spotify.client"]),
    (
        "about-program-code",
        &["app:code", "app:code_code", "app:com.visualstudio.code", "app:visual-studio-code"],
    ),
    (
        "about-program-office",
        &[
            "app:org.libreoffice.libreoffice",
            "app:libreoffice-startcenter",
            "app:libreoffice-writer",
            "app:libreoffice-calc",
            "app:libreoffice-impress",
        ],
    ),
    ("about-program-weather", &["app:org.gnome.weather", "app:org.kde.kweather"]),
    ("about-program-maps", &["app:org.gnome.maps", "app:org.kde.marble"]),
    (
        "about-program-phone",
        &[
            "app:org.kde.kdeconnect.daemon",
            "app:org.kde.kdeconnect.app",
            "app:org.kde.kdeconnect.nonplasma",
        ],
    ),
    ("about-program-cloud", &["app:com.nextcloud.desktopclient.nextcloud"]),
    (
        "about-program-syncthing",
        &["service:syncthing", "command:syncthing", "app:syncthing-start", "app:syncthing-ui"],
    ),
    (
        "about-program-torrent",
        &[
            "app:org.qbittorrent.qbittorrent",
            "app:transmission-gtk",
            "app:transmission-qt",
            "app:com.transmissionbt.transmission",
            "app:org.kde.ktorrent",
            "app:deluge",
            "app:de.haeckerfelix.fragments",
            "service:transmission",
            "service:transmission-daemon",
        ],
    ),
    ("about-program-tor", &["service:tor", "command:tor"]),
];

/// The key of the text, and the domains it is about, with everything below them. The
/// longest one that fits counts.
const SERVERS: &[(&str, &[&str])] = &[
    (
        "about-server-connectivity",
        &[
            "connectivity-check.ubuntu.com",
            "network-test.debian.org",
            "nmcheck.gnome.org",
            "networkcheck.kde.org",
            "ping.archlinux.org",
            "ping.manjaro.org",
            "detectportal.firefox.com",
            "connectivitycheck.gstatic.com",
        ],
    ),
    (
        "about-server-distribution",
        &[
            "ubuntu.com",
            "launchpadcontent.net",
            "debian.org",
            "fedoraproject.org",
            "opensuse.org",
            "archlinux.org",
            "pkgbuild.com",
            "manjaro.org",
            "cachyos.org",
            "linuxmint.com",
            "nixos.org",
            "gentoo.org",
            "alpinelinux.org",
            "voidlinux.org",
            "centos.org",
            "rockylinux.org",
            "almalinux.org",
        ],
    ),
    ("about-server-ubuntu-news", &["motd.ubuntu.com"]),
    (
        "about-server-ubuntu-reports",
        &["daisy.ubuntu.com", "metrics.ubuntu.com", "popcon.ubuntu.com"],
    ),
    ("about-server-firmware", &["fwupd.org"]),
    ("about-server-snap", &["snapcraft.io", "snapcraftcontent.com"]),
    ("about-server-flathub", &["flathub.org"]),
    (
        "about-server-debug",
        &[
            "debuginfod.elfutils.org",
            "debuginfod.archlinux.org",
            "debuginfod.debian.net",
            "debuginfod.ubuntu.com",
            "debuginfod.fedoraproject.org",
            "debuginfod.opensuse.org",
        ],
    ),
    ("about-server-reviews", &["odrs.gnome.org"]),
    ("about-server-gnome-extensions", &["extensions.gnome.org"]),
    (
        "about-server-browser-updates",
        &[
            "aus5.mozilla.org",
            "update.googleapis.com",
            "gvt1.com",
            "go-updater.brave.com",
            "componentupdater.brave.com",
            "update.vivaldi.com",
        ],
    ),
    ("about-server-safe-browsing", &["safebrowsing.googleapis.com", "safebrowsing.brave.com"]),
    (
        "about-server-mozilla-services",
        &["services.mozilla.com", "accounts.firefox.com", "firefoxusercontent.com"],
    ),
    ("about-server-mozilla-addons", &["addons.mozilla.org"]),
    (
        "about-server-browser-reports",
        &["telemetry.mozilla.org", "crash-reports.mozilla.com", "p3a.brave.com"],
    ),
    (
        "about-server-akamai",
        &[
            "akamai.net",
            "akamaiedge.net",
            "akamaized.net",
            "akamaihd.net",
            "edgekey.net",
            "edgesuite.net",
        ],
    ),
    ("about-server-cloudflare", &["cloudflare.com", "cloudflare.net"]),
    (
        "about-server-cloudflare-hosting",
        &["pages.dev", "workers.dev", "r2.dev", "trycloudflare.com"],
    ),
    ("about-server-fastly", &["fastly.net", "fastlylb.net"]),
    ("about-server-cloudfront", &["cloudfront.net"]),
    ("about-server-aws", &["amazonaws.com"]),
    (
        "about-server-azure",
        &["windows.net", "azurewebsites.net", "azurefd.net", "azureedge.net", "cloudapp.azure.com"],
    ),
    ("about-server-google-network", &["1e100.net"]),
    ("about-server-google-content", &["googleusercontent.com"]),
    ("about-server-google-static", &["gstatic.com"]),
    ("about-server-google-services", &["googleapis.com"]),
    ("about-server-google-push", &["mtalk.google.com"]),
    ("about-server-fonts", &["fonts.googleapis.com", "fonts.gstatic.com"]),
    (
        "about-server-script-library",
        &["jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com", "code.jquery.com"],
    ),
    ("about-server-captcha", &["challenges.cloudflare.com", "hcaptcha.com", "recaptcha.net"]),
    (
        "about-server-analytics",
        &[
            "google-analytics.com",
            "analytics.google.com",
            "app-measurement.com",
            "cloudflareinsights.com",
            "hotjar.com",
            "clarity.ms",
            "scorecardresearch.com",
            "quantserve.com",
            "mixpanel.com",
            "amplitude.com",
            "segment.io",
            "posthog.com",
            "appsflyer.com",
            "plausible.io",
        ],
    ),
    ("about-server-tag-manager", &["googletagmanager.com"]),
    (
        "about-server-advertising",
        &[
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
            "amazon-adsystem.com",
            "adnxs.com",
            "criteo.com",
            "criteo.net",
            "taboola.com",
            "outbrain.com",
            "pubmatic.com",
            "rubiconproject.com",
        ],
    ),
    ("about-server-error-reports", &["sentry.io", "bugsnag.com", "crashlytics.com", "nr-data.net"]),
    (
        "about-server-microsoft-telemetry",
        &["events.data.microsoft.com", "vortex.data.microsoft.com", "dc.services.visualstudio.com"],
    ),
    ("about-server-steam", &["steampowered.com", "steamcommunity.com", "steamserver.net"]),
    (
        "about-server-steam-downloads",
        &["steamcontent.com", "steamstatic.com", "steamusercontent.com"],
    ),
    ("about-server-spotify", &["spotify.com", "scdn.co", "spotifycdn.com"]),
    (
        "about-server-vscode-updates",
        &["update.code.visualstudio.com", "vscode.download.prss.microsoft.com"],
    ),
    (
        "about-server-vscode-extensions",
        &[
            "marketplace.visualstudio.com",
            "gallery.vsassets.io",
            "gallerycdn.vsassets.io",
            "open-vsx.org",
        ],
    ),
    ("about-server-vscode-experiments", &["default.exp-tas.com"]),
    ("about-server-github", &["github.com"]),
    ("about-server-github-content", &["githubusercontent.com", "githubassets.com", "github.io"]),
    ("about-server-github-copilot", &["githubcopilot.com"]),
    (
        "about-server-code-hosting",
        &["gitlab.com", "codeberg.org", "bitbucket.org", "gitlab.gnome.org", "invent.kde.org"],
    ),
    (
        "about-server-developer-packages",
        &[
            "npmjs.org",
            "yarnpkg.com",
            "pypi.org",
            "pythonhosted.org",
            "crates.io",
            "static.rust-lang.org",
            "proxy.golang.org",
            "sum.golang.org",
            "rubygems.org",
            "repo.maven.apache.org",
            "repo1.maven.org",
            "packagist.org",
        ],
    ),
    ("about-server-container-images", &["docker.io", "docker.com", "quay.io", "ghcr.io"]),
    (
        "about-server-chat",
        &[
            "telegram.org",
            "t.me",
            "discord.com",
            "discord.gg",
            "discord.media",
            "discordapp.com",
            "discordapp.net",
            "slack.com",
            "slack-edge.com",
            "signal.org",
            "whatsapp.com",
            "whatsapp.net",
            "matrix.org",
        ],
    ),
    ("about-server-youtube", &["youtube.com", "googlevideo.com", "ytimg.com"]),
    ("about-server-facebook", &["fbcdn.net", "cdninstagram.com"]),
    ("about-server-facebook-buttons", &["connect.facebook.net"]),
    ("about-server-netflix", &["nflxvideo.net"]),
    ("about-server-wikimedia", &["upload.wikimedia.org"]),
    ("about-server-gravatar", &["gravatar.com"]),
    ("about-server-openstreetmap", &["openstreetmap.org"]),
    ("about-server-weather", &["api.met.no", "open-meteo.com", "openweathermap.org", "wttr.in"]),
    ("about-server-location", &["beacondb.net"]),
    (
        "about-server-own-address",
        &["ipify.org", "ipinfo.io", "ip-api.com", "ifconfig.me", "icanhazip.com", "ipapi.co"],
    ),
    ("about-server-libreoffice", &["libreoffice.org"]),
    ("about-server-nextcloud", &["nextcloud.com"]),
    ("about-server-thunderbird", &["thunderbird.net"]),
    ("about-server-microsoft-login", &["login.microsoftonline.com", "login.live.com"]),
    ("about-server-payment", &["stripe.com", "paypal.com"]),
    ("about-server-ai", &["openai.com", "chatgpt.com", "anthropic.com", "claude.ai"]),
    ("about-server-tailscale", &["tailscale.com"]),
    ("about-server-tailscale-logs", &["log.tailscale.com", "log.tailscale.io"]),
    (
        "about-server-certificates",
        &[
            "lencr.org",
            "pki.goog",
            "ocsp.digicert.com",
            "crl3.digicert.com",
            "crl4.digicert.com",
            "ocsp.sectigo.com",
            "crl.sectigo.com",
            "ocsp.usertrust.com",
            "crl.usertrust.com",
            "ocsp.globalsign.com",
            "crl.globalsign.com",
            "amazontrust.com",
        ],
    ),
    ("about-server-certificate-issuer", &["api.letsencrypt.org"]),
    (
        "about-server-names",
        &[
            "one.one.one.one",
            "cloudflare-dns.com",
            "dns.google",
            "dns.quad9.net",
            "dns.nextdns.io",
            "dns.adguard-dns.com",
            "dns.mullvad.net",
        ],
    ),
    (
        "about-server-clock",
        &[
            "pool.ntp.org",
            "ntp.ubuntu.com",
            "time.cloudflare.com",
            "time.google.com",
            "time.windows.com",
            "time.apple.com",
        ],
    ),
];

const TCP: &[Protocol] = &[Protocol::Tcp];
const UDP: &[Protocol] = &[Protocol::Udp];
const BOTH: &[Protocol] = &[Protocol::Tcp, Protocol::Udp];

/// Only a habit, as every program can use every port. For servers that are not known.
const PORTS: &[(&str, &[Protocol], &[u16])] = &[
    ("about-port-names", BOTH, &[53, 853]),
    ("about-port-clock", UDP, &[123]),
    ("about-port-dhcp", UDP, &[67, 547]),
    ("about-port-discovery", UDP, &[1900, 3702, 5353, 5355]),
    ("about-port-ssh", TCP, &[22]),
    ("about-port-mail-out", TCP, &[25, 465, 587]),
    ("about-port-mail-in", TCP, &[110, 143, 993, 995]),
    ("about-port-printing", TCP, &[631, 9100]),
    ("about-port-files", TCP, &[139, 445, 2049]),
    ("about-port-calls", UDP, &[3478, 19302]),
    ("about-port-vpn", UDP, &[51820]),
    ("about-port-torrent", BOTH, &[6881]),
    ("about-port-web", TCP, &[80]),
    ("about-port-ping", &[Protocol::Icmp], &[0]),
];

/// The key of a text about the program.
pub fn program(entry: &Entry) -> Option<&'static str> {
    if !is_what_it_says(entry) {
        return None;
    }
    let id = entry.app.id.to_lowercase();
    // Nixbox, as in `identity.rs`.
    let id = id.replacen("app:com.sandboxed.", "app:", 1);
    let find = |wanted: &str| {
        let known = PROGRAMS.iter().find(|(_, ids)| ids.iter().any(|known| fits(wanted, known)));
        known.map(|(key, _)| *key)
    };
    // `python3.14`
    find(&id).or_else(|| find(id.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')))
}

fn fits(id: &str, known: &str) -> bool {
    match (id.strip_prefix("command:"), known.strip_prefix("command:")) {
        (Some(path), Some(end)) => {
            path.strip_suffix(end).is_some_and(|rest| rest.is_empty() || rest.ends_with('/'))
        }
        // All of a kind.
        _ => id == known || known.ends_with(':') && id.starts_with(known),
    }
}

/// Everybody can call a file `curl`, and start a service of their own as `cups`. Those of
/// the system can only be made by who rules it anyway.
fn is_what_it_says(entry: &Entry) -> bool {
    const SYSTEM: [&str; 4] = ["/usr/", "/opt/", "/nix/store/", "/run/wrappers/"];
    const PEOPLE: std::ops::RangeInclusive<u32> = 1000..=60_000;
    let installed = SYSTEM.iter().any(|folder| entry.path.starts_with(folder));
    match entry.app.kind {
        // A script has another ID than the program that runs it, and that is only what its
        // arguments say.
        Kind::Command => {
            installed && entry.app.id.strip_prefix("command:") == Some(entry.process.as_str())
        }
        Kind::Service if PEOPLE.contains(&entry.user) => {
            let file = entry.process.rsplit('/').next();
            installed && file == entry.app.id.strip_prefix("service:")
        }
        // The title has the same name, so there is nothing more to believe.
        Kind::App | Kind::Service | Kind::Kernel => true,
        Kind::Container | Kind::Unknown => false,
    }
}

/// A part of the name of the server, or else the port, and the key of a text about it.
pub fn server(entry: &Entry) -> Option<(String, &'static str)> {
    // For those who come to us, the program says what they want.
    if entry.direction == Direction::In {
        return None;
    }
    if let Some((domain, key)) = entry.host.as_deref().and_then(domain) {
        return Some((domain.to_owned(), key));
    }
    let fits = |(_, protocols, ports): &&(&str, &[Protocol], &[u16])| {
        let any = entry.protocol == Protocol::Icmp;
        protocols.contains(&entry.protocol) && (any || ports.contains(&entry.port))
    };
    let (key, ..) = PORTS.iter().find(fits)?;
    let name = entry.protocol.name();
    let name = if entry.port == 0 { name.to_owned() } else { format!("{name} {}", entry.port) };
    Some((name, key))
}

fn domain(host: &str) -> Option<(&'static str, &'static str)> {
    let host = host.to_ascii_lowercase();
    let all = SERVERS.iter().flat_map(|(key, domains)| domains.iter().map(|name| (*name, *key)));
    all.filter(|(name, _)| in_domain(&host, name)).max_by_key(|(name, _)| name.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{demo, net};
    use std::collections::BTreeSet;

    fn known(host: &str) -> Option<&'static str> {
        domain(host).map(|(_, key)| key)
    }

    #[test]
    fn the_longest_domain_counts() {
        assert_eq!(domain("github.com"), Some(("github.com", "about-server-github")));
        assert_eq!(known("API.github.com"), Some("about-server-github"));
        assert_eq!(known("evil-github.com"), None);
        assert_eq!(known("github.com.example.org"), None);
        assert_eq!(known("fonts.googleapis.com"), Some("about-server-fonts"));
        assert_eq!(known("storage.googleapis.com"), Some("about-server-google-services"));
        assert_eq!(known("motd.ubuntu.com"), Some("about-server-ubuntu-news"));
        assert_eq!(known("de.archive.ubuntu.com"), Some("about-server-distribution"));
        assert_eq!(known("com"), None);
    }

    #[test]
    fn each_is_there_once_and_has_a_text() {
        let keys = PROGRAMS.iter().map(|entry| entry.0);
        let keys = keys.chain(SERVERS.iter().map(|entry| entry.0));
        let keys: Vec<&str> = keys.chain(PORTS.iter().map(|entry| entry.0)).collect();
        let used: BTreeSet<&str> = keys.iter().copied().collect();
        assert_eq!(used.len(), keys.len());
        for text in [
            include_str!("../../../locales/en/about.ftl"),
            include_str!("../../../locales/ar/about.ftl"),
        ] {
            let texts = text.lines().filter_map(|line| line.split_once(" = "));
            let texts = texts.map(|(key, _)| key).filter(|key| key.matches('-').count() > 1);
            assert_eq!(texts.collect::<BTreeSet<_>>(), used);
        }
        let ids = PROGRAMS.iter().flat_map(|(_, ids)| *ids);
        let names = ids.chain(SERVERS.iter().flat_map(|(_, domains)| *domains));
        let mut seen = BTreeSet::new();
        for name in names {
            assert!(seen.insert(name), "{name} is there twice");
            assert_eq!(*name, name.to_lowercase());
        }
        for name in SERVERS.iter().flat_map(|(_, domains)| *domains) {
            assert_eq!(net::host_name(name).as_deref(), Some(*name));
        }
        let mut ports = BTreeSet::new();
        for (_, protocols, numbers) in PORTS {
            for pair in protocols.iter().flat_map(|p| numbers.iter().map(move |n| (*p, *n))) {
                assert!(ports.insert(pair), "{pair:?} is there twice");
            }
        }
    }

    fn entry(app: &str) -> Entry {
        let entries = demo::entries();
        entries.into_iter().find(|entry| entry.app.id == app).expect("the demo has it")
    }

    #[test]
    fn programs_by_their_id() {
        let about = |app: &str, id: &str| {
            let mut entry = entry(app);
            entry.app.id = id.into();
            program(&entry)
        };
        let app = |id| about("app:firefox", id);
        assert_eq!(app("app:org.mozilla.firefox"), Some("about-program-browser"));
        assert_eq!(app("app:com.sandboxed.brave"), Some("about-program-browser"));
        assert_eq!(app("app:org.example.firefox"), None);
        assert_eq!(app("packages:dnf"), Some("about-program-packages"));
        assert_eq!(app("steam:Some Game"), Some("about-program-game"));
        let service = |id| about("service:systemd-resolved", id);
        assert_eq!(service("service:NetworkManager"), Some("about-program-network"));
        assert_eq!(service("service:other"), None);

        let command = |process: &str, path: &str| {
            let mut entry = entry("command:/usr/bin/curl");
            entry.app.id = format!("command:{process}");
            (entry.process, entry.path) = (process.into(), path.into());
            program(&entry)
        };
        let store = "/nix/store/ffzydhs05aswg0cq5l2ljc8408xj95kb-curl-8.17.0-bin/bin/curl";
        assert_eq!(command("curl/bin/curl", store), Some("about-program-transfer"));
        for (path, key) in [
            ("/usr/bin/python3.14", Some("about-program-interpreter")),
            ("/usr/bin/http", None),
            ("/usr/bin/notcurl", None),
        ] {
            assert_eq!(command(path, path), key, "{path}");
        }
    }

    #[test]
    fn no_word_for_a_borrowed_name() {
        let mut curl = entry("command:/usr/bin/curl");
        assert!(program(&curl).is_some());
        // `python3 /usr/bin/curl`, which a program can also write into its own arguments.
        curl.process = "/usr/bin/python3".into();
        assert_eq!(program(&curl), None);
        let mut curl = entry("command:/usr/bin/curl");
        curl.app.id = "command:/home/alice/curl".into();
        curl.process = "/home/alice/curl".into();
        curl.path = curl.process.clone();
        assert_eq!(program(&curl), None);

        let mut names = entry("service:systemd-resolved");
        assert!(program(&names).is_some());
        names.user = 1000;
        assert!(program(&names).is_some());
        names.process = "/usr/bin/python3".into();
        names.path = names.process.clone();
        assert_eq!(program(&names), None);
    }

    #[test]
    fn ports_of_unknown_servers() {
        let mut clock = entry("service:systemd-timesyncd");
        assert_eq!(server(&clock), Some(("pool.ntp.org".into(), "about-server-clock")));
        clock.host = Some("clock.example.org".into());
        assert_eq!(server(&clock), Some(("UDP 123".into(), "about-port-clock")));
        clock.protocol = Protocol::Tcp;
        assert_eq!(server(&clock), None);
        (clock.protocol, clock.port) = (Protocol::Icmp, 0);
        assert_eq!(server(&clock), Some(("ICMP".into(), "about-port-ping")));
        clock.direction = Direction::In;
        assert_eq!(server(&clock), None);
    }

    #[test]
    fn the_demo_shows_some() {
        let entries = demo::entries();
        let servers = entries.iter().filter(|entry| server(entry).is_some()).count();
        assert!(servers > 20 && servers < entries.len());
        let programs = entries.iter().filter(|entry| program(entry).is_some()).count();
        assert!(programs > 20 && programs < entries.len());
    }
}
