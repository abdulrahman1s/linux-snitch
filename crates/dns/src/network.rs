//! The servers of the network this computer is in. Only they know its printers and the
//! names of a company, so those are asked there; all others only if the user says so.

use crate::link::Link;
use crate::wire::{self, A, AAAA, Answer, Question};
use anyhow::{Context, Result, ensure};
use snitch_core::dns::system::{self, ResolvConf};
use snitch_core::net::{Zone, zone};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;
use tokio::task::JoinSet;
use tokio::time::timeout;

const ANSWER: Duration = Duration::from_secs(2);
/// So much earlier a better server is asked than the next one.
const AHEAD: Duration = Duration::from_millis(300);

/// Names that nobody on the internet has, and never will. Asking there would only tell
/// what is at home.
const LOCAL: [&str; 11] = [
    "local",
    "lan",
    "home",
    "internal",
    "intranet",
    "corp",
    "private",
    "localdomain",
    "home.arpa",
    "fritz.box",
    "254.169.in-addr.arpa",
];
const TAILSCALE: IpAddr = IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100));

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Network {
    pub servers: Vec<IpAddr>,
    /// What it calls itself.
    pub search: Vec<String>,
    tailscale: bool,
}

/// What others know about the network, the best source first. The servers of a VPN are in
/// these, too.
fn sources() -> Vec<ResolvConf> {
    let mut resolved = ResolvConf::read(system::RESOLVED_SERVERS);
    let configured = system::resolved_configured();
    let new = |one: &IpAddr| !resolved.servers.contains(one);
    let new: Vec<_> = configured.servers.into_iter().filter(new).collect();
    resolved.servers.extend(new);
    resolved.search.extend(configured.search);
    let mut found = vec![
        ResolvConf::read("/run/NetworkManager/no-stub-resolv.conf"),
        ResolvConf::read("/run/NetworkManager/resolv.conf"),
        resolved,
    ];
    // Of openresolv, its older versions, and of Debian's resolvconf.
    let mut all = ResolvConf::default();
    for folder in ["keys", "interfaces", "interface"] {
        let files = std::fs::read_dir(Path::new("/run/resolvconf").join(folder));
        for file in files.into_iter().flatten().flatten() {
            let one = ResolvConf::read(file.path());
            all.servers.extend(one.servers);
            all.search.extend(one.search);
        }
    }
    found.push(all);
    found.push(ResolvConf::read(system::BEFORE));
    found.push(ResolvConf::read(system::RESOLV_CONF));
    found
}

fn choose(sources: Vec<ResolvConf>, tailscale: bool) -> Network {
    for mut source in sources {
        // Those would only ask us again.
        source.servers.retain(|one| !system::is_ours(*one) && !system::is_resolved(*one));
        if !source.servers.is_empty() {
            return Network { servers: source.servers, search: source.search, tailscale };
        }
    }
    Network { tailscale, ..Network::default() }
}

impl Network {
    pub fn now() -> Self {
        choose(sources(), Path::new("/sys/class/net/tailscale0").exists())
    }

    fn sockets(&self, all: bool) -> Vec<SocketAddr> {
        let near = |one: &&IpAddr| all || zone(**one) != Zone::Internet;
        self.servers.iter().filter(near).map(|one| SocketAddr::new(*one, 53)).collect()
    }

    /// For a login page, which answers everything.
    pub fn all(&self) -> Vec<SocketAddr> {
        self.sockets(true)
    }

    /// Who knows this name, if it is a local one. `own`: domains that the user named. A
    /// network says itself what it is called, but may not claim names of the internet: one
    /// called `com` would get to read most of them.
    pub fn of(&self, question: &Question, own: &[String]) -> Option<Vec<SocketAddr>> {
        let name = question.text();
        if own.iter().any(|domain| is_below(&name, domain)) {
            return Some(self.sockets(true));
        }
        if self.tailscale && is_below(&name, "ts.net") {
            return Some(vec![SocketAddr::new(TAILSCALE, 53)]);
        }
        let announced = self.search.iter().filter(|domain| !is_public(domain));
        let local = LOCAL.into_iter().chain(announced.map(String::as_str));
        let single = name != "." && !name.contains('.') && matches!(question.kind, A | AAAA);
        (single || is_private_reverse(&name) || local.into_iter().any(|one| is_below(&name, one)))
            .then(|| self.sockets(false))
    }
}

fn is_below(name: &str, domain: &str) -> bool {
    snitch_core::net::in_domain(name, domain)
}

/// Is it in a part of the internet that someone sells names in?
fn is_public(domain: &str) -> bool {
    snitch_core::net::is_public_name(domain)
}

/// Asks for the name of an address at home.
fn is_private_reverse(name: &str) -> bool {
    if let Some(name) = name.strip_suffix(".in-addr.arpa") {
        let mut bytes: Vec<u8> = name.split('.').rev().filter_map(|one| one.parse().ok()).collect();
        // Of a whole network, such as that of `168.192.in-addr.arpa`.
        bytes.resize(4, 1);
        let address = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
        return zone(address.into()) == Zone::Local;
    }
    // fc00::/7 and fe80::/10
    let Some(name) = name.strip_suffix(".ip6.arpa") else { return false };
    let mut digits = name.rsplit('.');
    match (digits.next(), digits.next(), digits.next()) {
        (Some("f"), Some("c" | "d"), _) => true,
        (Some("f"), Some("e"), Some(digit)) => matches!(digit, "8" | "9" | "a" | "b"),
        _ => false,
    }
}

pub async fn ask(servers: &[SocketAddr], question: &Question, signatures: bool) -> Result<Answer> {
    ensure!(!servers.is_empty(), "the network has no server for names");
    let query = wire::question(question, signatures, false, false);
    let mut asked = JoinSet::new();
    for (place, address) in (0..).zip(servers.iter().copied().take(3)) {
        let query = query.clone();
        asked.spawn(async move {
            tokio::time::sleep(AHEAD * place).await;
            (address, timeout(ANSWER, Link::Udp(address).ask(query)).await)
        });
    }
    let mut problem = None;
    while let Some(Ok((address, answer))) = asked.join_next().await {
        match answer {
            Ok(Ok(bytes)) => match Answer::read(&bytes, question) {
                Ok(answer) if answer.code != wire::REFUSED => return Ok(answer),
                Ok(_) => problem = Some(anyhow::anyhow!("{address} refused")),
                Err(one) => problem = Some(anyhow::anyhow!("{address}: {one}")),
            },
            Ok(Err(one)) => problem = Some(one.context(address)),
            Err(_) => problem = Some(anyhow::anyhow!("no answer from {address}")),
        }
    }
    Err(problem.context("no server")?)
}

/// Of a server that the user gave only the name of.
pub async fn addresses(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    let servers = Network::now().all();
    let mut found = Vec::new();
    let mut problem = None;
    for kind in [A, AAAA] {
        let question = Question::new(host, kind).context("the name is too long")?;
        match ask(&servers, &question, false).await {
            Ok(answer) => found.extend(answer.addresses),
            Err(one) => problem = Some(one),
        }
    }
    match problem {
        Some(problem) if found.is_empty() => Err(problem.context(format!("where is {host}?"))),
        _ => Ok(found.into_iter().map(|address| SocketAddr::new(address, port)).collect()),
    }
}

/// The content of our own `resolv.conf`.
pub fn resolv_conf(network: &Network) -> String {
    let mut text = format!(
        "# Made by Linux Snitch, for its encrypted DNS. Do not change it: `snitchctl dns`.\n\
         nameserver {}\noptions edns0 trust-ad\n",
        snitch_core::dns::LISTEN.ip()
    );
    if !network.search.is_empty() {
        text.push_str(&format!("search {}\n", network.search.join(" ")));
    }
    text
}

/// Calls it each time addresses or routes change, as when a cable or a VPN comes or goes.
pub async fn follow(mut changed: impl FnMut()) -> Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    // SAFETY: a new descriptor, which nobody else has.
    let socket = unsafe {
        let kind = libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
        let descriptor = libc::socket(libc::AF_NETLINK, kind, libc::NETLINK_ROUTE);
        ensure!(descriptor >= 0, std::io::Error::last_os_error());
        OwnedFd::from_raw_fd(descriptor)
    };
    // SAFETY: all zeros is a valid one.
    let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    address.nl_family = libc::AF_NETLINK as u16;
    address.nl_groups = (libc::RTMGRP_IPV4_IFADDR
        | libc::RTMGRP_IPV6_IFADDR
        | libc::RTMGRP_IPV4_ROUTE
        | libc::RTMGRP_IPV6_ROUTE) as u32;
    let size = size_of::<libc::sockaddr_nl>() as u32;
    // SAFETY: the address is as long as said.
    let result = unsafe { libc::bind(socket.as_raw_fd(), (&raw const address).cast(), size) };
    ensure!(result == 0, std::io::Error::last_os_error());
    // SAFETY: nobody closes the descriptor before its owner, which moves in here.
    let socket = unsafe { tokio::io::unix::AsyncFd::register(socket)? };
    loop {
        socket.readable().await?.clear_ready();
        // They come in groups. What they say does not matter.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let mut buffer = [0u8; 8192];
        loop {
            let (data, size) = (buffer.as_mut_ptr().cast(), buffer.len());
            // SAFETY: the buffer is as long as said.
            let read = unsafe { libc::recv(socket.as_raw_fd(), data, size, libc::MSG_DONTWAIT) };
            // Also an error because too many came at once: then something changed, too.
            if read <= 0 {
                break;
            }
        }
        changed();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(servers: &[&str], search: &[&str]) -> Network {
        let servers = servers.iter().map(|one| one.parse().unwrap()).collect();
        Network {
            servers,
            search: search.iter().map(|one| (*one).into()).collect(),
            tailscale: false,
        }
    }

    fn asks(network: &Network, name: &str, own: &[&str]) -> Option<Vec<String>> {
        let own: Vec<String> = own.iter().map(|one| (*one).into()).collect();
        let servers = network.of(&Question::new(name, A).unwrap(), &own)?;
        Some(servers.iter().map(|one| one.ip().to_string()).collect())
    }

    #[test]
    fn only_local_names_go_to_the_network() {
        let home = network(&["192.168.1.1", "203.0.113.9"], &["office.lan", "flat7", "com"]);
        let near = Some(vec!["192.168.1.1".to_owned()]);
        for name in [
            "nas",
            "nas.lan",
            "printer.local",
            "x.flat7",
            "fritz.box",
            "1.1.168.192.in-addr.arpa",
            "5.4.3.10.in-addr.arpa",
            "2.20.172.in-addr.arpa",
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa",
            "1.0.0.8.e.f.ip6.arpa",
        ] {
            assert_eq!(asks(&home, name, &[]), near, "{name}");
        }
        // A network that calls itself `com` learns nothing by that.
        for name in [
            "example.com",
            "lan.example.com",
            "1.1.1.1.in-addr.arpa",
            "1.0.32.172.in-addr.arpa",
            "8.b.d.0.1.0.0.2.ip6.arpa",
            "www.ts.net",
            "",
        ] {
            assert_eq!(asks(&home, name, &[]), None, "{name}");
        }
        // What the user names is asked also at a server with a public address.
        let all = Some(vec!["192.168.1.1".to_owned(), "203.0.113.9".to_owned()]);
        assert_eq!(asks(&home, "www.uni.example.com", &["uni.example.com"]), all);
        assert_eq!(asks(&home, "uniexample.com", &["example.com"]), None);
        let tailscale = Network { tailscale: true, ..home };
        assert_eq!(asks(&tailscale, "pc.a.ts.net", &[]), Some(vec!["100.100.100.100".into()]));
    }

    #[tokio::test]
    async fn a_dead_server_hardly_delays() {
        let dead = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let alive = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let servers = [dead.local_addr().unwrap(), alive.local_addr().unwrap()];
        tokio::spawn(async move {
            let mut bytes = [0; 512];
            let (size, peer) = alive.recv_from(&mut bytes).await.unwrap();
            bytes[2] |= 0x80;
            alive.send_to(&bytes[..size], peer).await.unwrap();
        });
        let question = Question::new("nas.lan", A).unwrap();
        let start = std::time::Instant::now();
        assert_eq!(ask(&servers, &question, false).await.unwrap().code, 0);
        assert!(start.elapsed() < ANSWER);
    }

    #[test]
    fn nobody_is_asked_in_a_circle() {
        let source = |servers: &[&str]| ResolvConf {
            servers: servers.iter().map(|one| one.parse().unwrap()).collect(),
            search: vec!["lan".into()],
        };
        let found = choose(
            vec![source(&["127.0.0.53"]), source(&["127.0.5.3", "10.0.0.1"]), source(&["9.9.9.9"])],
            false,
        );
        assert_eq!(found, network(&["10.0.0.1"], &["lan"]));
        assert_eq!(choose(vec![source(&["127.0.5.3"])], false), Network::default());
    }

    #[test]
    fn our_own_file() {
        let text = resolv_conf(&network(&["10.0.0.1"], &["lan", "corp.example"]));
        let read = ResolvConf::parse(&text);
        assert_eq!(read.servers, [snitch_core::dns::LISTEN.ip()]);
        assert_eq!(read.search, ["lan", "corp.example"]);
    }
}
