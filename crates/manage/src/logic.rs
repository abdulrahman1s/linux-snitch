//! What the views say and accept, without any widgets.

use snitch_core::about;
use snitch_core::group::Skip;
use snitch_core::i18n;
use snitch_core::net::{Direction, Protocol, Range, Zone, host_name, registered_domain, zone};
use snitch_core::protocol::{Entry, ListInfo, Network, Profile};
use snitch_core::rules::{Action, Lifetime, Origin, Remote, Rule};
use snitch_core::{format, tr};
use std::collections::BTreeMap;

/// Addresses, names and paths read from left to right, also in an Arabic sentence.
pub fn ltr(text: &str) -> String {
    format!("\u{2066}{text}\u{2069}")
}

/// A name that someone else chose, in whichever direction it has.
pub fn isolated(text: &str) -> String {
    format!("\u{2068}{text}\u{2069}")
}

/// Parts of a line with a dot between them. Text has the direction of its first letter,
/// also if that is in a name, so an Arabic line needs a mark in front.
pub fn line(parts: impl IntoIterator<Item = String>) -> String {
    let text = parts.into_iter().collect::<Vec<_>>().join(" · ");
    if i18n::language().right_to_left { format!("\u{200f}{text}") } else { text }
}

// ---------------------------------------------------------------- texts

pub fn action_text(action: Action) -> String {
    i18n::text(match action {
        Action::Allow => "manage-allow",
        Action::Deny => "manage-deny",
        Action::Ask => "manage-ask",
    })
}

/// Between the items of a list, with the space after it, which Fluent would drop.
pub fn comma() -> String {
    format!("{} ", i18n::text("manage-comma"))
}

fn listed(items: impl ExactSizeIterator<Item = String>) -> String {
    const SHOWN: usize = 3;
    let more = items.len().saturating_sub(SHOWN);
    let shown: Vec<String> = items.take(SHOWN).map(|item| ltr(&item)).collect();
    let shown = shown.join(&comma());
    if more == 0 { shown } else { tr!("manage-and-more", list = shown, count = more) }
}

pub fn remote_text(remote: &Remote) -> String {
    match remote {
        Remote::Any => tr!("manage-server-any"),
        Remote::LocalNetwork => tr!("manage-server-local"),
        Remote::Multicast => tr!("manage-server-multicast"),
        Remote::Broadcast => tr!("manage-server-broadcast"),
        Remote::Domains(names) => {
            tr!("manage-server-domains", list = listed(names.iter().cloned()))
        }
        Remote::Hosts(names) => listed(names.iter().cloned()),
        Remote::Addresses(ranges) => listed(ranges.iter().map(Range::to_string)),
    }
}

pub fn ports_text(ports: Option<(u16, u16)>) -> Option<String> {
    ports.map(|(low, high)| if low == high { low.to_string() } else { format!("{low}-{high}") })
}

/// `TCP 443`, `UDP`, `port 53`
fn service_text(rule: &Rule) -> Option<String> {
    match (rule.protocol, ports_text(rule.ports)) {
        (Some(protocol), Some(ports)) => Some(ltr(&format!("{} {ports}", protocol_text(protocol)))),
        (Some(protocol), None) => Some(protocol_text(protocol)),
        (None, Some(ports)) => Some(tr!("manage-port", port = ltr(&ports))),
        (None, None) => None,
    }
}

pub fn protocol_text(protocol: Protocol) -> String {
    match protocol {
        Protocol::Other => tr!("manage-protocol-other"),
        known => known.name().to_owned(),
    }
}

/// What the program and the server of an alert are for, as markup, or nothing.
pub fn purpose(entry: &Entry) -> String {
    let line = |name: String, key: &str| {
        // The name may come from a program, so it must not become markup.
        let name = format!("<b>{}</b>", gtk::glib::markup_escape_text(&name));
        let text = gtk::glib::markup_escape_text(&i18n::text(key));
        tr!("about-line", name = name, text = text.as_str())
    };
    let program = about::program(entry).map(|key| line(isolated(&entry.app.name), key));
    let server = about::server(entry).map(|(name, key)| line(ltr(&name), key));
    program.into_iter().chain(server).collect::<Vec<_>>().join("\n")
}

pub fn lifetime_text(lifetime: &Lifetime, now: i64) -> Option<String> {
    Some(match lifetime {
        Lifetime::Forever => return None,
        Lifetime::Process { .. } => tr!("manage-until-quit"),
        Lifetime::Boot(_) => tr!("manage-until-restart"),
        Lifetime::Until(end) => match end - now {
            i64::MIN..=0 => tr!("manage-expired"),
            left @ 1..3600 => tr!("manage-minutes-left", count = (left + 59) / 60),
            left @ 3600..86400 => tr!("manage-hours-left", count = (left + 1800) / 3600),
            left => tr!("manage-days-left", count = (left + 43200) / 86400),
        },
    })
}

/// All that the title of a rule, its server, does not say.
pub fn details(rule: &Rule, now: i64, user: impl Fn(u32) -> String) -> String {
    let direction = rule.direction.map(|direction| {
        i18n::text(match direction {
            Direction::Out => "manage-outgoing",
            Direction::In => "manage-incoming",
        })
    });
    let parts = [
        direction,
        service_text(rule),
        rule.process.as_deref().map(ltr),
        rule.user.map(|id| tr!("manage-by-user", user = ltr(&user(id)))),
        rule.profile.as_ref().map(|name| tr!("manage-in-profile", profile = isolated(name))),
        lifetime_text(&rule.lifetime, now),
        (!rule.notes.is_empty()).then(|| isolated(&rule.notes_text().replace('\n', " "))),
    ];
    line(parts.into_iter().flatten())
}

/// Of the app, for the heading of its rules.
pub fn app_text(rule: &Rule) -> String {
    match (&rule.app, &rule.app_name) {
        (None, _) => tr!("manage-any-app"),
        (_, Some(name)) => name.clone(),
        // `curl` of `command:/usr/bin/curl`
        (Some(id), None) => {
            let name = id.split_once(':').map_or(id.as_str(), |(_, name)| name);
            name.rsplit('/').next().unwrap_or(name).to_owned()
        }
    }
}

// ---------------------------------------------------------------- the list of rules

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Sort {
    #[default]
    Name,
    Created,
    Used,
}

impl Sort {
    pub const ALL: [(Self, &'static str); 3] = [
        (Self::Name, "manage-sort-name"),
        (Self::Created, "manage-sort-created"),
        (Self::Used, "manage-sort-used"),
    ];
}

/// Rules for every app come first, then the apps by name, and in each the chosen order.
pub fn order(a: &Rule, b: &Rule, sort: Sort) -> std::cmp::Ordering {
    let group = |rule: &Rule| (rule.app.is_some(), app_text(rule).to_lowercase(), rule.app.clone());
    let inside = match sort {
        Sort::Name => remote_text(&a.remote).cmp(&remote_text(&b.remote)),
        Sort::Created => b.created.cmp(&a.created),
        Sort::Used => b.last_used.cmp(&a.last_used),
    };
    group(a).cmp(&group(b)).then(inside).then(a.id.cmp(&b.id))
}

/// Every word has to be somewhere in the rule.
pub fn found(rule: &Rule, search: &str) -> bool {
    let list = match &rule.remote {
        Remote::Domains(names) | Remote::Hosts(names) => names.join(" "),
        Remote::Addresses(ranges) => {
            ranges.iter().map(Range::to_string).collect::<Vec<_>>().join(" ")
        }
        other => remote_text(other),
    };
    let text = [
        app_text(rule),
        rule.app.clone().unwrap_or_default(),
        rule.process.clone().unwrap_or_default(),
        list,
        action_text(rule.action),
        ports_text(rule.ports).unwrap_or_default(),
        rule.protocol.map(protocol_text).unwrap_or_default(),
        rule.profile.clone().unwrap_or_default(),
        rule.notes_text(),
    ]
    .join(" ")
    .to_lowercase();
    search.to_lowercase().split_whitespace().all(|word| text.contains(word))
}

/// Another rule about exactly the same connections.
pub fn duplicate<'a>(rule: &Rule, rules: &'a [Rule]) -> Option<&'a Rule> {
    rules.iter().find(|other| {
        other.id != rule.id
            && other.origin != Origin::Factory
            && other.priority == rule.priority
            && other.same_scope(rule)
    })
}

/// A rule that was deleted, as it has to be sent to be there again.
pub fn put_back(rule: &Rule, rules: &[Rule]) -> Rule {
    // Without an id, the service would replace another rule about the same connections. With
    // one that no rule has, it makes a new one.
    let twin = rules.iter().any(|other| other.editable() && other.same_scope(rule));
    Rule { id: if twin { u64::MAX } else { 0 }, ..rule.clone() }
}

// ---------------------------------------------------------------- the editor

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ServerKind {
    #[default]
    Any,
    Domains,
    Hosts,
    Addresses,
    LocalNetwork,
    Multicast,
    Broadcast,
}

impl ServerKind {
    pub const ALL: [(Self, &'static str); 7] = [
        (Self::Any, "manage-server-any"),
        (Self::Domains, "manage-kind-domains"),
        (Self::Hosts, "manage-kind-hosts"),
        (Self::Addresses, "manage-kind-addresses"),
        (Self::LocalNetwork, "manage-server-local"),
        (Self::Multicast, "manage-server-multicast"),
        (Self::Broadcast, "manage-server-broadcast"),
    ];
    pub fn of(remote: &Remote) -> Self {
        match remote {
            Remote::Any => Self::Any,
            Remote::Domains(_) => Self::Domains,
            Remote::Hosts(_) => Self::Hosts,
            Remote::Addresses(_) => Self::Addresses,
            Remote::LocalNetwork => Self::LocalNetwork,
            Remote::Multicast => Self::Multicast,
            Remote::Broadcast => Self::Broadcast,
        }
    }
    pub fn has_list(self) -> bool {
        matches!(self, Self::Domains | Self::Hosts | Self::Addresses)
    }
}

pub fn servers_input(remote: &Remote) -> String {
    match remote {
        Remote::Domains(names) | Remote::Hosts(names) => names.join(", "),
        Remote::Addresses(ranges) => {
            ranges.iter().map(Range::to_string).collect::<Vec<_>>().join(", ")
        }
        _ => String::new(),
    }
}

pub fn parse_servers(kind: ServerKind, text: &str) -> Result<Remote, String> {
    let words: Vec<&str> =
        text.split([',', ' ', '\n', '\t', '،', ';']).filter(|word| !word.is_empty()).collect();
    if kind.has_list() && words.is_empty() {
        return Err(tr!("manage-error-no-server"));
    }
    let names = || -> Result<Vec<String>, String> {
        let mut names = Vec::new();
        for word in &words {
            // People paste addresses of pages.
            let plain = word.split_once("://").map_or(*word, |(_, rest)| rest);
            let plain = plain.split(['/', ':', '?']).next().unwrap_or(plain);
            let plain = plain.strip_prefix("*.").unwrap_or(plain);
            if word.parse::<Range>().is_ok() {
                return Err(tr!("manage-error-address-not-name", text = ltr(word)));
            }
            let name =
                host_name(plain).ok_or_else(|| tr!("manage-error-name", text = ltr(word)))?;
            if !names.contains(&name) {
                names.push(name);
            }
        }
        Ok(names)
    };
    Ok(match kind {
        ServerKind::Any => Remote::Any,
        ServerKind::LocalNetwork => Remote::LocalNetwork,
        ServerKind::Multicast => Remote::Multicast,
        ServerKind::Broadcast => Remote::Broadcast,
        ServerKind::Domains => Remote::Domains(names()?),
        ServerKind::Hosts => Remote::Hosts(names()?),
        ServerKind::Addresses => {
            let range = |word: &&str| {
                word.parse::<Range>().map_err(|_| tr!("manage-error-address", text = ltr(word)))
            };
            Remote::Addresses(words.iter().map(range).collect::<Result<_, _>>()?)
        }
    })
}

/// `443` or `8000-8100`. Empty: any.
pub fn parse_ports(text: &str, protocol: Option<Protocol>) -> Result<Option<(u16, u16)>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    if matches!(protocol, Some(Protocol::Icmp | Protocol::Other)) {
        return Err(tr!("manage-error-no-ports"));
    }
    let wrong = || tr!("manage-error-port", text = ltr(text));
    let port = |part: &str| part.trim().parse::<u16>().map_err(|_| wrong());
    let (low, high) = match text.split_once(['-', '–']) {
        Some((low, high)) => (port(low)?, port(high)?),
        None => (port(text)?, port(text)?),
    };
    if low > high || low == 0 { Err(wrong()) } else { Ok(Some((low, high))) }
}

/// The users of `/etc/passwd`.
#[derive(Clone, Debug, Default)]
pub struct Users(Vec<(u32, String)>);

impl Users {
    pub fn read() -> Self {
        Self::parse(&std::fs::read_to_string("/etc/passwd").unwrap_or_default())
    }
    fn parse(text: &str) -> Self {
        let user = |line: &str| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            Some((fields.nth(1)?.parse().ok()?, name.to_owned()))
        };
        Self(text.lines().filter_map(user).collect())
    }
    pub fn name(&self, id: u32) -> String {
        let user = self.0.iter().find(|(number, _)| *number == id);
        user.map_or_else(|| id.to_string(), |(_, name)| name.clone())
    }
    /// A name or a number. Empty: any.
    pub fn find(&self, text: &str) -> Result<Option<u32>, String> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(None);
        }
        let user = self.0.iter().find(|(_, name)| name == text).map(|(id, _)| *id);
        let id = user.or_else(|| text.parse().ok());
        id.map(Some).ok_or_else(|| tr!("manage-error-user", text = ltr(text)))
    }
}

// ---------------------------------------------------------------- alerts

/// An answer to "which servers?".
#[derive(Clone, Debug, PartialEq)]
pub struct Choice {
    pub text: String,
    pub remote: Remote,
}

/// What can be chosen for this connection, and which one is meant if nothing is.
pub fn choices(entry: &Entry) -> (Vec<Choice>, usize) {
    let mut choices = Vec::new();
    let mut add = |text, remote| choices.push(Choice { text, remote });
    let zone = zone(entry.address);
    if let Some(host) = &entry.host {
        let domain = registered_domain(host);
        // Nobody registered `router.local`, or only the last part of a name.
        if domain.contains('.') {
            add(
                tr!("alert-choice-domain", domain = ltr(domain)),
                Remote::Domains(vec![domain.to_owned()]),
            );
        }
        add(tr!("alert-choice-host", host = ltr(host)), Remote::Hosts(vec![host.clone()]));
    }
    match zone {
        Zone::Multicast => add(tr!("manage-server-multicast"), Remote::Multicast),
        Zone::Broadcast => add(tr!("manage-server-broadcast"), Remote::Broadcast),
        _ => {}
    }
    let address = entry.address.to_canonical();
    add(
        tr!("alert-choice-address", address = ltr(&address.to_string())),
        Remote::Addresses(vec![Range::one(address)]),
    );
    if zone == Zone::Local {
        add(tr!("manage-server-local"), Remote::LocalNetwork);
    }
    add(tr!("manage-server-any"), Remote::Any);
    (choices, 0)
}

// ---------------------------------------------------------------- lists and profiles

pub struct Suggestion {
    pub topic: Topic,
    pub name: &'static str,
    /// What it is for, as a key in `locales/`.
    pub about: &'static str,
    pub license: &'static str,
    pub url: &'static str,
    pub names: snitch_core::blocklist::Names,
    pub hours: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Topic {
    Ads,
    Malware,
    Fraud,
}

impl Topic {
    /// Its title, as a key in `locales/`.
    pub const ALL: [(Self, &str); 3] = [
        (Self::Ads, "lists-topic-ads"),
        (Self::Malware, "lists-topic-malware"),
        (Self::Fraud, "lists-topic-fraud"),
    ];
}

/// Lists that anyone may use, from those who make them. Each address was tried on 1
/// January 2027. Those of abuse.ch itself need a key since October 2026, so URLhaus comes
/// from a project that may pass it on, and leaves out well known sites.
pub const SUGGESTIONS: &[Suggestion] = {
    use Topic::{Ads, Fraud, Malware};
    use snitch_core::blocklist::Names::{Domains, Hosts};
    &[
        Suggestion {
            topic: Ads,
            name: "OISD small",
            about: "list-about-ads-careful",
            license: "GPL-3.0",
            url: "https://small.oisd.nl/domainswild2",
            names: Domains,
            hours: 24,
        },
        Suggestion {
            topic: Ads,
            name: "Peter Lowe",
            about: "list-about-ads-small",
            license: "McRae GPL",
            url: "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=nohtml&showintro=0&mimetype=plaintext",
            names: Domains,
            hours: 24,
        },
        Suggestion {
            topic: Ads,
            name: "HaGeZi Multi",
            about: "list-about-ads",
            license: "GPL-3.0",
            url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/multi-onlydomains.txt",
            names: Domains,
            hours: 24,
        },
        Suggestion {
            topic: Ads,
            name: "1Hosts Lite",
            about: "list-about-ads-careful-large",
            license: "MPL-2.0",
            url: "https://raw.githubusercontent.com/badmojr/1Hosts/master/Lite/domains.wildcards",
            names: Domains,
            hours: 24,
        },
        Suggestion {
            topic: Ads,
            name: "Anudeep",
            about: "list-about-ads-apps",
            license: "MIT",
            url: "https://raw.githubusercontent.com/anudeepND/blacklist/master/adservers.txt",
            names: Hosts,
            hours: 168,
        },
        Suggestion {
            topic: Ads,
            name: "StevenBlack",
            about: "list-about-ads-malware",
            license: "MIT",
            url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            names: Hosts,
            hours: 24,
        },
        Suggestion {
            topic: Malware,
            name: "HaGeZi Threat Intelligence",
            about: "list-about-threats",
            license: "GPL-3.0",
            url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt",
            names: Domains,
            hours: 24,
        },
        Suggestion {
            topic: Malware,
            name: "URLhaus",
            about: "list-about-malware",
            license: "CC0-1.0",
            url: "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt",
            names: Hosts,
            hours: 24,
        },
        Suggestion {
            topic: Malware,
            name: "NoCoin",
            about: "list-about-mining",
            license: "MIT",
            url: "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt",
            names: Hosts,
            hours: 168,
        },
        Suggestion {
            topic: Malware,
            name: "Spamhaus DROP",
            about: "list-about-hijacked",
            license: "© The Spamhaus Project",
            url: "https://www.spamhaus.org/drop/drop.txt",
            names: Domains,
            hours: 24,
        },
        Suggestion {
            topic: Fraud,
            name: "KADhosts",
            about: "list-about-fraud",
            license: "CC BY-SA 4.0",
            url: "https://raw.githubusercontent.com/FiltersHeroes/KADhosts/master/KADhosts.txt",
            names: Hosts,
            hours: 24,
        },
    ]
};

/// Hours between updates.
pub const INTERVALS: [(u32, &str); 4] =
    [(1, "list-hourly"), (24, "list-daily"), (168, "list-weekly"), (0, "list-never")];

/// The address of a list that is not there yet.
pub fn check_list_url(text: &str, lists: &[ListInfo]) -> Result<String, String> {
    let url = text.trim();
    let host = url.strip_prefix("https://").and_then(|rest| rest.split(['/', ':', '?']).next());
    if host.and_then(host_name).is_none() {
        return Err(tr!("list-error-url"));
    }
    if url.contains(char::is_whitespace) {
        return Err(tr!("list-error-url"));
    }
    match lists.iter().find(|list| list.url == url) {
        Some(list) => Err(tr!("list-error-twice", name = isolated(&list.name))),
        None => Ok(url.to_owned()),
    }
}

/// A name for a list without one: `example.com`.
pub fn list_name(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    rest.split('/').next().unwrap_or(rest).to_owned()
}

/// Its name, or something like one as long as it has none.
pub fn list_title(info: &ListInfo) -> String {
    if info.name.is_empty() { list_name(&info.url) } else { info.name.clone() }
}

pub fn updated_text(info: &ListInfo, now: i64) -> String {
    match info.updated {
        0 => tr!("list-not-loaded"),
        then => tr!("list-updated", when = format::ago(now - then)),
    }
}

/// How many rules of a group are not used, and why.
pub fn skipped_text(skipped: &BTreeMap<Skip, usize>) -> Option<String> {
    let reasons: Vec<String> =
        skipped.iter().map(|(why, count)| tr!(why.key(), count = *count)).collect();
    let (count, reasons) = (skipped.values().sum::<usize>(), reasons.join(&comma()));
    (count > 0).then(|| tr!("group-skipped", count = count, reasons = reasons))
}

/// A name for a profile, which no other has.
pub fn check_profile(
    name: &str,
    old: Option<&str>,
    profiles: &[Profile],
) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err(tr!("profile-error-empty"));
    }
    let taken = profiles
        .iter()
        .any(|p| Some(p.name.as_str()) != old && p.name.to_lowercase() == name.to_lowercase());
    if taken { Err(tr!("profile-error-taken", name = isolated(name))) } else { Ok(name.to_owned()) }
}

/// That of now first, then those of the profiles, each once.
pub fn networks(current: Option<&Network>, profiles: &[Profile]) -> Vec<Network> {
    let mut result: Vec<Network> = Vec::new();
    for network in current.into_iter().chain(profiles.iter().flat_map(|p| &p.networks)) {
        if result.iter().all(|known| known.id != network.id) {
            result.push(network.clone());
        }
    }
    result
}

/// A latitude or longitude.
pub fn parse_degrees(text: &str, limit: f64) -> Result<f64, String> {
    let value = text.trim().replace(['٫', ','], ".").parse::<f64>().ok();
    value
        .filter(|value| value.is_finite() && value.abs() <= limit)
        .ok_or_else(|| tr!("settings-error-degrees", limit = limit))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use snitch_core::identity::{App, Kind};

    pub(crate) fn entry(host: Option<&str>, address: &str) -> Entry {
        let app = App { id: "app:x".into(), name: "X".into(), icon: None, kind: Kind::App };
        Entry {
            hidden: false,
            id: 1,
            app,
            process: "x".into(),
            path: "/x".into(),
            pid: 1,
            user: 0,
            via: None,
            direction: Direction::Out,
            protocol: Protocol::Tcp,
            port: 443,
            host: host.map(Into::into),
            address: address.parse().unwrap(),
            place: None,
            first: 0,
            last: 0,
            sent: 0,
            received: 0,
            up: 0,
            down: 0,
            allowed: 0,
            denied: 0,
            last_allowed: 0,
            last_denied: 0,
            last_paused: 0,
            decision: None,
            unconfirmed: true,
        }
    }

    fn remotes(host: Option<&str>, address: &str) -> Vec<Remote> {
        let (choices, default) = choices(&entry(host, address));
        assert_eq!(default, 0);
        choices.into_iter().map(|choice| choice.remote).collect()
    }

    #[test]
    fn purpose_of_an_alert() {
        assert_eq!(purpose(&entry(Some("www.example.com"), "192.0.2.1")), "");
        let mut known = entry(Some("api.github.com"), "192.0.2.1");
        let text = purpose(&known);
        assert!(text.contains("github.com") && text.lines().count() == 1, "{text}");
        known.app.id = "app:steam".into();
        known.app.name = "<big>Steam".into();
        let text = purpose(&known);
        assert!(text.contains("&lt;big&gt;Steam") && text.lines().count() == 2, "{text}");
    }

    #[test]
    fn choices_of_an_alert() {
        let address = |text: &str| Remote::Addresses(vec![text.parse().unwrap()]);
        assert_eq!(
            remotes(Some("www.example.co.uk"), "1.2.3.4"),
            [
                Remote::Domains(vec!["example.co.uk".into()]),
                Remote::Hosts(vec!["www.example.co.uk".into()]),
                address("1.2.3.4"),
                Remote::Any
            ]
        );
        assert_eq!(remotes(None, "::ffff:1.2.3.4"), [address("1.2.3.4"), Remote::Any]);
        assert_eq!(
            remotes(Some("router"), "192.168.1.1"),
            [
                Remote::Hosts(vec!["router".into()]),
                address("192.168.1.1"),
                Remote::LocalNetwork,
                Remote::Any
            ]
        );
        assert_eq!(
            remotes(None, "224.0.0.251"),
            [Remote::Multicast, address("224.0.0.251"), Remote::Any]
        );
    }

    #[test]
    fn servers() {
        let domains = |names: &[&str]| {
            Ok(Remote::Domains(names.iter().map(|name| name.to_string()).collect()))
        };
        let parse = |text| parse_servers(ServerKind::Domains, text);
        assert_eq!(parse("Example.com, *.b.org b.org"), domains(&["example.com", "b.org"]));
        assert_eq!(parse("https://www.example.com:8080/a?b"), domains(&["www.example.com"]));
        for wrong in ["", " , ", "1.2.3.4", "a..b", "ex ample!"] {
            assert!(parse(wrong).is_err(), "{wrong}");
        }
        let addresses = |text| parse_servers(ServerKind::Addresses, text);
        let Ok(Remote::Addresses(ranges)) = addresses("10.0.0.0/8، 1.1.1.1-1.1.1.9") else {
            panic!("valid addresses")
        };
        assert_eq!(ranges.len(), 2);
        assert!(addresses("example.com").is_err());
        assert_eq!(parse_servers(ServerKind::Any, "left over"), Ok(Remote::Any));
    }

    #[test]
    fn what_is_shown_can_be_entered() {
        for remote in [
            Remote::Any,
            Remote::Domains(vec!["a.org".into(), "b.org".into()]),
            Remote::Hosts(vec!["www.a.org".into()]),
            Remote::Addresses(vec!["10.0.0.0/8".parse().unwrap(), "::1".parse().unwrap()]),
            Remote::Broadcast,
        ] {
            let again = parse_servers(ServerKind::of(&remote), &servers_input(&remote));
            assert_eq!(again, Ok(remote));
        }
    }

    #[test]
    fn ports() {
        let parse = |text| parse_ports(text, None);
        assert_eq!(parse(""), Ok(None));
        assert_eq!(parse(" 443 "), Ok(Some((443, 443))));
        assert_eq!(parse("8000 – 8100"), Ok(Some((8000, 8100))));
        for wrong in ["0", "65536", "9-1", "http", "-1", "1-"] {
            assert!(parse(wrong).is_err(), "{wrong}");
        }
        assert!(parse_ports("80", Some(Protocol::Icmp)).is_err());
        assert_eq!(parse_ports("", Some(Protocol::Icmp)), Ok(None));
    }

    #[test]
    fn users() {
        let users =
            Users::parse("root:x:0:0:root:/root:/bin/sh\nanna:x:1000:100::/home/anna:\nbad");
        assert_eq!(users.find("anna"), Ok(Some(1000)));
        assert_eq!(users.find("1234"), Ok(Some(1234)));
        assert_eq!(users.find(""), Ok(None));
        assert!(users.find("berta").is_err());
        assert_eq!((users.name(1000), users.name(7)), ("anna".into(), "7".into()));
    }

    #[test]
    fn rules_in_order() {
        let rule = |id, app: Option<&str>, host: &str, used| Rule {
            id,
            app: app.map(|app| format!("app:{app}")),
            app_name: app.map(Into::into),
            remote: Remote::Hosts(vec![host.into()]),
            last_used: used,
            ..Rule::default()
        };
        let mut rules = [
            rule(1, Some("zoo"), "a.org", 1),
            rule(2, Some("Ant"), "b.org", 2),
            rule(3, None, "z.org", 3),
            rule(4, Some("Ant"), "a.org", 1),
        ];
        let mut ids = |sort| {
            rules.sort_by(|a, b| order(a, b, sort));
            rules.each_ref().map(|rule| rule.id)
        };
        assert_eq!(ids(Sort::Name), [3, 4, 2, 1]);
        assert_eq!(ids(Sort::Used), [3, 2, 4, 1]);
    }

    #[test]
    fn search() {
        let rule = Rule {
            app: Some("app:org.mozilla.firefox".into()),
            app_name: Some("Firefox".into()),
            remote: Remote::Domains(vec![
                "a.org".into(),
                "b.org".into(),
                "c.org".into(),
                "d.org".into(),
            ]),
            ports: Some((443, 443)),
            notes: "For Work".into(),
            ..Rule::default()
        };
        for words in ["", "fire", "D.ORG 443", "mozilla work"] {
            assert!(found(&rule, words), "{words}");
        }
        assert!(!found(&rule, "fire e.org"));
    }

    #[test]
    fn same_rule_twice() {
        let rule = |id, action| Rule { id, action, app: Some("app:x".into()), ..Rule::default() };
        let rules = [rule(1, Action::Deny), rule(2, Action::Allow)];
        assert_eq!(duplicate(&rule(0, Action::Ask), &rules).map(|rule| rule.id), Some(1));
        assert_eq!(duplicate(&rules[0], &rules[..1]), None);
        let other = Rule { ports: Some((1, 1)), ..rule(0, Action::Deny) };
        assert_eq!(duplicate(&other, &rules), None);
    }

    #[test]
    fn a_rule_comes_back_next_to_its_twin() {
        let rule = Rule { id: 7, uses: 3, ..Rule::default() };
        assert_eq!(put_back(&rule, &[]), Rule { id: 0, ..rule.clone() });
        let twin = Rule { id: 8, priority: true, ..rule.clone() };
        assert!(put_back(&rule, &[twin]).id > 8);
    }

    #[test]
    fn addresses_of_lists() {
        let lists = [ListInfo { url: "https://a.org/list".into(), ..ListInfo::default() }];
        assert_eq!(
            check_list_url(" https://b.org/x.txt ", &lists),
            Ok("https://b.org/x.txt".into())
        );
        for wrong in ["", "http://b.org/", "https://", "file:///etc", "https://a.org/list", "b.org"]
        {
            assert!(check_list_url(wrong, &lists).is_err(), "{wrong}");
        }
        assert_eq!(list_name("https://b.org/x.txt"), "b.org");
        for list in SUGGESTIONS {
            assert!(check_list_url(list.url, &[]).is_ok(), "{}", list.url);
            assert!(INTERVALS.iter().any(|(hours, _)| *hours == list.hours));
            assert_eq!(SUGGESTIONS.iter().filter(|other| other.url == list.url).count(), 1);
        }
    }

    #[test]
    fn names_of_profiles() {
        let profiles = [Profile { name: "Home".into(), ..Profile::default() }];
        assert_eq!(check_profile(" Work ", None, &profiles), Ok("Work".into()));
        assert!(check_profile("home", None, &profiles).is_err());
        assert_eq!(check_profile("home", Some("Home"), &profiles), Ok("home".into()));
        assert!(check_profile("  ", None, &profiles).is_err());
    }

    #[test]
    fn degrees() {
        assert_eq!(parse_degrees("30,05", 90.0), Ok(30.05));
        assert_eq!(parse_degrees("-180", 180.0), Ok(-180.0));
        for wrong in ["", "91", "NaN", "north"] {
            assert!(parse_degrees(wrong, 90.0).is_err(), "{wrong}");
        }
    }

    #[test]
    fn lifetimes_end() {
        assert_eq!(lifetime_text(&Lifetime::Forever, 0), None);
        let texts = [0, 60, 7200, 200_000].map(|end| lifetime_text(&Lifetime::Until(end), 0));
        let different: std::collections::BTreeSet<_> = texts.iter().collect();
        assert_eq!(different.len(), 4);
    }
}
