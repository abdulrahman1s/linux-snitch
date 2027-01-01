//! Who decides in this system which server programs ask, as far as its files tell.

use super::{LISTEN, Manager};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub const RESOLV_CONF: &str = "/etc/resolv.conf";
/// Ours, which `/etc/resolv.conf` points to where nobody else manages that.
pub const OWN_RESOLV_CONF: &str = "/run/linux-snitch-dns/resolv.conf";
/// What was there before, for names that only the network knows.
pub const BEFORE: &str = "/run/linux-snitch-dns/before.conf";
/// Read after the files of others, and gone when the computer restarts.
pub const DROP_IN: &str = "/run/systemd/resolved.conf.d/zz-linux-snitch.conf";
/// All servers that systemd-resolved knows, also those of a network.
pub const RESOLVED_SERVERS: &str = "/run/systemd/resolve/resolv.conf";

/// What is of use in a `resolv.conf`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ResolvConf {
    pub servers: Vec<IpAddr>,
    pub search: Vec<String>,
}

impl ResolvConf {
    pub fn parse(text: &str) -> Self {
        let mut found = Self::default();
        for line in text.lines() {
            let mut words = line.split_whitespace();
            match words.next() {
                Some("nameserver") => found.servers.extend(words.next().and_then(address)),
                // The last of these lines counts.
                Some("search" | "domain") => {
                    found.search = words.filter_map(crate::net::host_name).collect();
                }
                _ => {}
            }
        }
        found
    }

    pub fn read(path: impl AsRef<Path>) -> Self {
        std::fs::read_to_string(path).map(|text| Self::parse(&text)).unwrap_or_default()
    }
}

/// The servers that the configuration of systemd-resolved names. Ours takes their place while
/// it is in use, so they are in no other file then.
pub fn resolved_configured() -> ResolvConf {
    let mut found = resolved_conf(&read("/etc/systemd/resolved.conf"));
    for folder in ["/usr/lib", "/run", "/etc"] {
        let files = std::fs::read_dir(Path::new(folder).join("systemd/resolved.conf.d"));
        for file in files.into_iter().flatten().flatten().map(|file| file.path()) {
            if file != Path::new(DROP_IN) && file.extension().is_some_and(|one| one == "conf") {
                let one = resolved_conf(&read(file));
                found.servers.extend(one.servers);
                found.search.extend(one.search);
            }
        }
    }
    found
}

fn read(path: impl AsRef<Path>) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// A server there may have a port and a name: `192.0.2.1:53#dns.example.com`. Those with a
/// network are left out, as in `address`.
fn resolved_conf(text: &str) -> ResolvConf {
    let mut found = ResolvConf::default();
    for (key, value) in text.lines().filter_map(|line| line.split_once('=')) {
        let words = value.split_whitespace();
        match key.trim() {
            "DNS" => found.servers.extend(words.filter_map(|word| {
                let word = word.split('#').next()?;
                let socket = word.parse::<std::net::SocketAddr>();
                address(word).or(socket.ok().filter(|one| one.port() == 53).map(|one| one.ip()))
            })),
            // Those with `~` only say who is asked.
            "Domains" => found.search.extend(words.filter_map(crate::net::host_name)),
            _ => {}
        }
    }
    found
}

/// `fe80::1%eth0` is one, but only together with its network, which we do not keep.
fn address(word: &str) -> Option<IpAddr> {
    word.parse().ok()
}

/// systemd-resolved itself, in its two forms.
pub fn is_resolved(address: IpAddr) -> bool {
    matches!(address, IpAddr::V4(address) if matches!(address.octets(), [127, 0, 0, 53 | 54]))
}

pub fn is_ours(address: IpAddr) -> bool {
    address == LISTEN.ip()
}

/// The program `resolvconf`, unless it is the one of systemd-resolved.
pub fn resolvconf() -> Option<PathBuf> {
    let folders = std::env::var_os("PATH").unwrap_or_default();
    let usual = ["/usr/sbin", "/sbin", "/usr/bin", "/run/current-system/sw/bin"];
    let found = std::env::split_paths(&folders)
        .chain(usual.map(PathBuf::from))
        .map(|folder| folder.join("resolvconf"))
        .find(|path| path.exists())?;
    let real = found.canonicalize().ok()?;
    (!real.ends_with("resolvectl")).then_some(found)
}

fn made_by_resolvconf(text: &str) -> bool {
    text.contains("enerated by resolvconf")
        || std::fs::read_link(RESOLV_CONF).is_ok_and(|path| path.starts_with("/run/resolvconf"))
        || std::fs::read_link(RESOLV_CONF).is_ok_and(|path| path.ends_with("run/resolv.conf"))
}

/// Who would have to be told, or was.
pub fn manager() -> Manager {
    let text = std::fs::read_to_string(RESOLV_CONF).unwrap_or_default();
    let servers = ResolvConf::parse(&text).servers;
    if Path::new(DROP_IN).exists() || servers.first().copied().is_some_and(is_resolved) {
        Manager::Resolved
    } else if made_by_resolvconf(&text) && resolvconf().is_some() {
        Manager::Resolvconf
    } else {
        Manager::File
    }
}

/// Do programs ask us, and nobody else?
pub fn is_connected() -> bool {
    match ResolvConf::read(RESOLV_CONF).servers[..] {
        [one] if is_ours(one) => true,
        [one] if is_resolved(one) => {
            let known = ResolvConf::read(RESOLVED_SERVERS).servers;
            Path::new(DROP_IN).exists() && known.into_iter().any(is_ours)
        }
        _ => false,
    }
}

/// Is anything of us left in the system?
pub fn is_changed() -> bool {
    Path::new(DROP_IN).exists()
        || std::fs::read_link(RESOLV_CONF).is_ok_and(|path| path == Path::new(OWN_RESOLV_CONF))
        || ResolvConf::read(RESOLV_CONF).servers.into_iter().any(is_ours)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_of_resolved() {
        let found = resolved_conf(
            "[Resolve]\n#DNS=9.9.9.9\nDNS=192.168.1.2 192.168.1.3:53#dns.example.com 10.0.0.1:5353\n\
             DNS=[2001:db8::1]:53 fe80::1%eth0\nFallbackDNS=1.1.1.1\nDomains=corp.example ~.\n",
        );
        let servers: Vec<IpAddr> =
            ["192.168.1.2", "192.168.1.3", "2001:db8::1"].map(|one| one.parse().unwrap()).into();
        assert_eq!(found.servers, servers);
        assert_eq!(found.search, ["corp.example"]);
    }

    #[test]
    fn files_of_others() {
        let found = ResolvConf::parse(
            "# nameserver 1.1.1.1\n; x\ndomain old.example\nnameserver 192.168.1.1\n\
             nameserver fe80::1%eth0\nnameserver\t2001:db8::1 # router\nsearch lan Corp.Example. -\n\
             options edns0\nnameserver nonsense\n",
        );
        let servers: Vec<IpAddr> =
            ["192.168.1.1", "2001:db8::1"].map(|one| one.parse().unwrap()).into();
        assert_eq!(found.servers, servers);
        assert_eq!(found.search, ["lan", "corp.example", "-"]);
        assert_eq!(ResolvConf::parse(""), ResolvConf::default());
    }
}
