//! Encrypted DNS: what can be chosen, and what its process (`crates/dns`) says about it.

mod providers;
mod server;
pub mod system;

pub use providers::{Filters, Keeps, PROVIDERS, Provider, provider};
pub use server::{Protocol, Server};

use crate::net::host_name;
use crate::tr;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

/// Where the resolver of this computer listens. systemd-resolved has 127.0.0.53 and .54,
/// dnsmasq and dnsproxy 127.0.0.1, WARP 127.0.2.2 and .3.
pub const LISTEN: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 5, 3), 53));
pub const SOCKET: &str = "/run/linux-snitch-dns/socket";
/// The provider of a [`Choice`] that says itself where the server is.
pub const CUSTOM: &str = "custom";
/// The first is used, and the second when that does not answer.
pub const MOST_SERVERS: usize = 2;
const MOST_LOCAL: usize = 50;
/// How long the log stays on, as it is a list of the sites someone visits.
pub const LOG_MINUTES: i64 = 60;
pub const MOST_PAUSE_MINUTES: u32 = 60;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsSettings {
    pub on: bool,
    pub servers: Vec<Choice>,
    /// Domains that only the network knows, besides those that it names itself: they are
    /// asked there, without encryption.
    pub local: Vec<String>,
}

/// One server, as the user chose it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Choice {
    /// The id of a [`Provider`], or [`CUSTOM`].
    pub provider: String,
    pub protocol: Protocol,
    /// Of the user's own settings at NextDNS.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub id: String,
    /// The own one, see [`Server::parse`].
    #[serde(skip_serializing_if = "String::is_empty")]
    pub server: String,
}

impl Choice {
    pub fn of(provider: &str, protocol: Protocol) -> Self {
        Self { provider: provider.into(), protocol, ..Self::default() }
    }

    pub fn custom(server: &str) -> Self {
        let protocol = Server::parse(server).map(|server| server.protocol).unwrap_or_default();
        Self { provider: CUSTOM.into(), protocol, server: server.trim().into(), id: String::new() }
    }

    pub fn resolve(&self) -> Result<Server> {
        if self.provider == CUSTOM {
            return Server::parse(&self.server);
        }
        let provider = provider(&self.provider)
            .with_context(|| format!("there is no provider “{}”", self.provider))?;
        provider.server(self.protocol, &self.id)
    }

    /// Can anyone ask whether it works? An own server could be a way to send something
    /// out in the name of the resolver, which the rules let pass.
    pub fn harmless(&self) -> bool {
        self.provider != CUSTOM && self.id.is_empty()
    }

    /// `Quad9`, or the address of an own one.
    pub fn title(&self) -> String {
        match provider(&self.provider) {
            Some(provider) => provider.title(),
            None => self.resolve().map_or_else(|_| self.server.clone(), |server| server.host),
        }
    }
}

impl DnsSettings {
    /// What is used when somebody turns it on without choosing.
    pub fn suggested() -> Self {
        Self {
            on: false,
            servers: vec![
                Choice::of("quad9", Protocol::Https),
                Choice::of("cloudflare-security", Protocol::Tls),
            ],
            local: Vec::new(),
        }
    }

    /// Makes names uniform, and says what is wrong.
    pub fn check(&mut self) -> Result<()> {
        ensure!(!self.on || !self.servers.is_empty(), "encrypted DNS needs a server");
        ensure!(self.servers.len() <= MOST_SERVERS, "there can be {MOST_SERVERS} servers");
        ensure!(self.local.len() <= MOST_LOCAL, "these are too many domains");
        for choice in &mut self.servers {
            let server = choice.resolve()?;
            choice.protocol = server.protocol;
        }
        let twice = self.servers.len() == 2 && self.servers[0] == self.servers[1];
        ensure!(!twice, "the second server is the same as the first");
        for name in &mut self.local {
            *name = host_name(name.trim_start_matches("*.").trim_matches('.'))
                .with_context(|| format!("“{name}” is not the name of a domain"))?;
        }
        Ok(())
    }

    /// Does everything stay between this computer and the servers?
    pub fn encrypted(&self) -> bool {
        self.servers.iter().all(|choice| choice.protocol.encrypted())
    }
}

/// What a speed test compares: each provider that can be asked without an account.
pub fn speed_choices(protocol: Protocol) -> Vec<Choice> {
    let asked = PROVIDERS.iter().filter(|provider| !provider.needs_id);
    let asked = asked.filter(|provider| provider.protocols().contains(&protocol));
    asked.map(|provider| Choice::of(provider.id, protocol)).collect()
}

/// `24 ms`, and the small ones of the memory exactly.
pub fn milliseconds(value: f64) -> String {
    let decimals = usize::from(value < 9.95);
    tr!("dns-milliseconds", amount = format!("{value:.decimals$}"))
}

/// How a server does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Health {
    /// Not asked yet.
    #[default]
    Unknown,
    /// Nobody asked lately, but the last time it answered.
    Idle,
    Active,
    /// Does not answer. It is tried again from time to time.
    Down,
}

impl Health {
    /// Of its name in `locales/`.
    pub fn key(self) -> &'static str {
        match self {
            Self::Unknown => "dns-health-unknown",
            Self::Idle => "dns-health-idle",
            Self::Active => "dns-health-active",
            Self::Down => "dns-health-down",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerStatus {
    /// Such as `https://dns.quad9.net/dns-query`.
    pub server: String,
    /// The one of its addresses that is used.
    pub address: Option<String>,
    pub protocol: Protocol,
    pub health: Health,
    pub asked: u64,
    pub answered: u64,
    /// How often a connection was there already. Always 0 for plain UDP, which has none.
    pub reused: u64,
    /// Of the answers, in milliseconds.
    pub average: f64,
    /// When it was asked last, in seconds since 1970.
    pub last: i64,
    /// Why it did not answer the last time.
    pub problem: Option<String>,
}

/// What looks up names for this computer, and was told to ask us.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Manager {
    Resolved,
    Resolvconf,
    /// Only `/etc/resolv.conf`.
    #[default]
    File,
}

impl Manager {
    /// Of a text in `locales/` that says what is changed there.
    pub fn key(self) -> &'static str {
        match self {
            Self::Resolved => "dns-manager-resolved",
            Self::Resolvconf => "dns-manager-resolvconf",
            Self::File => "dns-manager-file",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsStatus {
    /// Does the process run?
    pub running: bool,
    /// Do programs of this computer ask it?
    pub connected: bool,
    /// What is changed for that, or would be.
    pub manager: Manager,
    pub servers: Vec<ServerStatus>,
    /// Questions of programs, and how many of them needed no server.
    pub questions: u64,
    pub cached: u64,
    /// How long programs waited, in milliseconds.
    pub average: f64,
    /// Answers in the memory.
    pub kept: usize,
    /// The network is asked instead, without encryption, until then.
    pub paused: Option<i64>,
    /// The log is on until then.
    pub log: Option<i64>,
    /// The servers of the network, which local names are asked at.
    pub network: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsLogEntry {
    pub id: u64,
    /// Milliseconds since 1970.
    pub time: i64,
    /// The same for all lines about one question. 0: about none.
    pub request: u64,
    pub name: String,
    /// Such as `AAAA`.
    pub kind: String,
    /// Who answered: `cache`, `local`, `network`, or the place of the server, from 1.
    pub from: String,
    pub protocol: Option<Protocol>,
    pub milliseconds: f64,
    /// Such as `NXDOMAIN`.
    pub result: String,
    /// What went on, in English.
    pub message: String,
}

impl DnsLogEntry {
    /// Who answered, by the name that it has for people.
    pub fn by(&self, settings: &DnsSettings) -> String {
        let place = self.from.parse::<usize>().ok().and_then(|place| place.checked_sub(1));
        match self.from.as_str() {
            "cache" => tr!("dns-log-cache"),
            "local" => tr!("dns-log-local"),
            "network" => tr!("dns-log-network"),
            other => place
                .and_then(|place| settings.servers.get(place))
                .map_or_else(|| other.to_owned(), Choice::title),
        }
    }
}

/// How a server answered a test.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsTest {
    pub server: String,
    /// Milliseconds with a new connection, and usually with one that is there.
    pub cold: f64,
    pub warm: f64,
    pub problem: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsRequest {
    Status,
    Set(DnsSettings),
    /// Asks it for a neutral name.
    Test(Choice),
    /// Lines with a higher id.
    Log {
        after: u64,
    },
    SetLog(bool),
    /// Forget all answers.
    Flush,
    /// Ask the network for so many minutes, as its login page needs that. 0 ends it.
    Pause(u32),
}

impl DnsRequest {
    /// Who chooses the server sees all names, and can answer them with what it wants. So
    /// nothing counts as stricter here, not even turning it off or ending a pause early.
    pub fn needs_password(&self, now: &DnsSettings) -> bool {
        match self {
            Self::Status | Self::Log { .. } | Self::SetLog(_) | Self::Flush => false,
            Self::Set(new) => new != now,
            Self::Test(choice) => !choice.harmless() && !now.servers.contains(choice),
            Self::Pause(_) => true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsReply {
    Done,
    Status(Box<DnsStatus>),
    Test(DnsTest),
    Log(Vec<DnsLogEntry>),
    /// Of [`NAMES`]: what was looked up just now.
    Names(String, Vec<std::net::IpAddr>),
    Error(String),
}

/// A line that asks the process for all names from now on, as [`DnsReply::Names`].
pub const NAMES: &str = "\"names\"";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_chooses_the_server_is_asked() {
        let now = DnsSettings { on: true, ..DnsSettings::suggested() };
        let own = Choice::custom("tls://dns.example.org 192.0.2.1");
        let free = [
            DnsRequest::Status,
            DnsRequest::Set(now.clone()),
            DnsRequest::Test(Choice::of("google", Protocol::Tls)),
            DnsRequest::SetLog(true),
            DnsRequest::Log { after: 0 },
            DnsRequest::Flush,
        ];
        let asked = [
            DnsRequest::Set(DnsSettings { on: false, ..now.clone() }),
            DnsRequest::Set(DnsSettings { servers: vec![own.clone()], ..now.clone() }),
            DnsRequest::Set(DnsSettings { local: vec!["example.org".into()], ..now.clone() }),
            DnsRequest::Test(own.clone()),
            DnsRequest::Test(Choice {
                id: "secret".into(),
                ..Choice::of("nextdns", Protocol::Tls)
            }),
            DnsRequest::Set(DnsSettings {
                servers: now.servers.iter().rev().cloned().collect(),
                ..now.clone()
            }),
            DnsRequest::Set(DnsSettings {
                servers: vec![Choice::of("quad9", Protocol::Tls), now.servers[1].clone()],
                ..now.clone()
            }),
            DnsRequest::Set(DnsSettings::default()),
            DnsRequest::Pause(5),
            DnsRequest::Pause(0),
        ];
        assert!(free.iter().all(|request| !request.needs_password(&now)));
        assert!(asked.iter().all(|request| request.needs_password(&now)));
        let used = DnsSettings { servers: vec![own.clone()], ..now };
        assert!(!DnsRequest::Test(own).needs_password(&used));
    }

    #[test]
    fn settings_are_checked() {
        let mut good = DnsSettings {
            servers: vec![Choice { protocol: Protocol::Udp, ..Choice::custom("tls://1.1.1.1") }],
            local: vec!["*.Corp.Example.".into()],
            on: true,
        };
        good.check().unwrap();
        assert_eq!(good.servers[0].protocol, Protocol::Tls);
        assert_eq!(good.local, ["corp.example"]);
        let quad9 = Choice::of("quad9", Protocol::Tls);
        for servers in [
            vec![],
            vec![quad9.clone(), quad9.clone()],
            vec![Choice::of("nobody", Protocol::Tls)],
            vec![Choice::of("nextdns", Protocol::Tls)],
            vec![Choice::of("google", Protocol::Quic)],
            vec![Choice::custom("not one")],
        ] {
            let mut settings = DnsSettings { on: true, servers, local: vec![] };
            assert!(settings.check().is_err(), "{settings:?}");
        }
        assert!(DnsSettings::default().check().is_ok());
        assert!(DnsSettings::suggested().check().is_ok());
    }
}
