//! Groups of rules that someone else keeps, in a file on the internet: the `.lsrules` of
//! Little Snitch, or what `snitchctl rules export` prints.
//!
//! Whoever writes the file can change it at any time. So its rules only decide where no
//! rule or block list of this computer does, and what cannot be said here in exactly the
//! same way is left out, not guessed.

use crate::net::{Direction, Protocol, Range, Zone, canonical, host_name, zone};
use crate::rules::{Action, Connection, Lifetime, Origin, Rank, Remote, Rule, Source, Specificity};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv6Addr};

const MOST_RULES: usize = 10_000;
const MOST_NAMES: usize = 500_000;
/// Rules for the same app or name have to be tried one by one for each connection.
const MOST_ALIKE: usize = 500;
const LONGEST_TEXT: usize = 300;

/// Why a rule of a file is not used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Skip {
    /// About a program of a Mac.
    Program,
    /// About something that is not told apart here, such as Bonjour.
    Kind,
    Priority,
    /// About a user, a profile or a time of the computer that it comes from.
    Elsewhere,
    Loopback,
    /// Not understood.
    Unknown,
}

impl Skip {
    /// Of its text in `locales/`.
    pub fn key(self) -> &'static str {
        match self {
            Self::Program => "skip-program",
            Self::Kind => "skip-kind",
            Self::Priority => "skip-priority",
            Self::Elsewhere => "skip-elsewhere",
            Self::Loopback => "skip-loopback",
            Self::Unknown => "skip-unknown",
        }
    }
}

#[derive(Debug)]
struct Member {
    rule: Rule,
    /// Is each of its servers a rule of its own? So they are in the short form of files.
    each: bool,
}

impl Member {
    fn size(&self) -> usize {
        match &self.rule.remote {
            Remote::Domains(names) | Remote::Hosts(names) if self.each => names.len(),
            Remote::Addresses(ranges) if self.each => ranges.len(),
            _ => 1,
        }
    }
}

/// Found by what they are about, as there can be thousands and each new connection asks.
#[derive(Debug, Default)]
pub struct Group {
    /// As the file says.
    pub name: String,
    pub skipped: BTreeMap<Skip, usize>,
    members: Vec<Member>,
    domains: HashMap<Box<str>, Vec<u32>>,
    hosts: HashMap<Box<str>, Vec<u32>>,
    /// Blocks of addresses by their first one and the number of free bits, each with the
    /// size of the range that it is a part of.
    blocks: HashMap<(u128, u32), Vec<(u32, u128)>>,
    /// Which numbers of bits there are.
    bits: BTreeSet<u32>,
    /// Those for no certain server, by app.
    apps: HashMap<Option<Box<str>>, Vec<u32>>,
}

/// The short form is as old as Little Snitch 4.2.
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct File {
    name: String,
    rules: Vec<Value>,
    denied_remote_domains: Vec<String>,
    denied_remote_hosts: Vec<String>,
    denied_remote_addresses: Vec<String>,
    denied_remote_notes: String,
}

impl Group {
    pub fn parse(text: &[u8]) -> Result<Self, String> {
        let wrong = |problem| format!("this is not a file with rules: {problem}");
        let mut group = Self::default();
        if text.trim_ascii_start().starts_with(b"[") {
            let rules: Vec<Value> = serde_json::from_slice(text).map_err(wrong)?;
            group.take(rules, own)?;
        } else {
            let file: File = serde_json::from_slice(text).map_err(wrong)?;
            group.name = plain(&file.name);
            group.take(file.rules, little_snitch)?;
            let notes = plain(&file.denied_remote_notes.replace("%REMOTE%", "…"));
            let (domains, hosts) = (file.denied_remote_domains, file.denied_remote_hosts);
            let names = [(domains, Remote::Domains as fn(_) -> _), (hosts, Remote::Hosts)];
            for (names, remote) in names {
                let names = group.usable(names, name);
                group.deny_each(remote(names), &notes);
            }
            let ranges = group.usable(file.denied_remote_addresses, |text| range(&text));
            group.deny_each(Remote::Addresses(ranges), &notes);
        }
        if group.members.is_empty() && group.skipped.is_empty() {
            return Err("there are no rules in it".into());
        }
        group.sort()?;
        Ok(group)
    }

    fn skip(&mut self, why: Skip) {
        *self.skipped.entry(why).or_default() += 1;
    }

    fn take(
        &mut self,
        rules: Vec<Value>,
        read: fn(Value) -> Result<Rule, Skip>,
    ) -> Result<(), String> {
        if rules.len() > MOST_RULES {
            return Err(format!("it has more than {MOST_RULES} rules"));
        }
        for rule in rules {
            match read(rule).and_then(checked) {
                Ok(rule) => self.members.push(Member { rule, each: false }),
                Err(why) => self.skip(why),
            }
        }
        Ok(())
    }

    /// In order, and each once.
    fn usable<T: Ord>(
        &mut self,
        texts: Vec<String>,
        read: impl Fn(String) -> Result<T, Skip>,
    ) -> Vec<T> {
        let mut all = BTreeSet::new();
        for text in texts {
            match read(text) {
                Ok(one) => drop(all.insert(one)),
                Err(why) => self.skip(why),
            }
        }
        all.into_iter().collect()
    }

    fn deny_each(&mut self, remote: Remote, notes: &str) {
        let rule = Rule {
            action: Action::Deny,
            direction: Some(Direction::Out),
            remote,
            notes: notes.into(),
            ..Rule::default()
        };
        let member = Member { rule, each: true };
        if member.size() > 0 {
            self.members.push(member);
        }
    }

    /// Fills the maps.
    fn sort(&mut self) -> Result<(), String> {
        let mut names = 0;
        for (at, member) in (0..).zip(&self.members) {
            match &member.rule.remote {
                Remote::Domains(list) | Remote::Hosts(list) => {
                    names += list.len();
                    let map = match member.rule.remote {
                        Remote::Domains(_) => &mut self.domains,
                        _ => &mut self.hosts,
                    };
                    for name in list {
                        let found = map.entry(name.as_str().into()).or_default();
                        if found.last() != Some(&at) {
                            found.push(at);
                        }
                    }
                }
                Remote::Addresses(ranges) => {
                    for range in ranges {
                        for block in blocks(*range) {
                            names += 1;
                            if names > MOST_NAMES {
                                break;
                            }
                            self.bits.insert(block.1);
                            self.blocks.entry(block).or_default().push((at, range.size()));
                        }
                    }
                }
                _ => {
                    let app = member.rule.app.as_deref().map(Into::into);
                    self.apps.entry(app).or_default().push(at);
                }
            }
            if names > MOST_NAMES {
                return Err(format!("it has more than {MOST_NAMES} names and addresses"));
            }
        }
        let lists = self.domains.values().chain(self.hosts.values()).chain(self.apps.values());
        let longest = lists.map(Vec::len).chain(self.blocks.values().map(Vec::len)).max();
        if longest > Some(MOST_ALIKE) {
            return Err(format!("it has more than {MOST_ALIKE} rules about the same"));
        }
        Ok(())
    }

    /// How many rules it has.
    pub fn len(&self) -> usize {
        self.members.iter().map(Member::size).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// How many do more than deny.
    pub fn allowing(&self) -> usize {
        self.members.iter().filter(|member| member.rule.action != Action::Deny).count()
    }

    pub fn has_names(&self) -> bool {
        !self.domains.is_empty() || !self.hosts.is_empty()
    }

    /// To show them. Many servers of the short form are in one rule.
    pub fn rules(&self) -> impl Iterator<Item = &Rule> {
        self.members.iter().map(|member| &member.rule)
    }

    fn find(&self, connection: &Connection, may_allow: bool) -> Option<(Rank, Action, u32)> {
        // Nobody from elsewhere has a say in what programs here tell each other.
        if zone(connection.address) == Zone::Loopback {
            return None;
        }
        let mut best: Option<(Rank, Action, u32)> = None;
        let mut offer = |at: u32, found: &dyn Fn(usize, &Remote) -> Option<Specificity>| {
            let Member { rule, each } = &self.members[at as usize];
            // Asking can end in allowing, too: when nobody answers.
            if (rule.action != Action::Deny && !may_allow) || !rule.fits(connection, None) {
                return;
            }
            let length = match &rule.remote {
                _ if *each => 1,
                Remote::Domains(names) | Remote::Hosts(names) => names.len(),
                Remote::Addresses(ranges) => ranges.len(),
                _ => 0,
            };
            let Some(found) = found(length, &rule.remote) else { return };
            let rank = rule.rank_as(found);
            if best.is_none_or(|(before, ..)| rank > before) {
                best = Some((rank, rule.action, at));
            }
        };
        if let Some(host) = connection.host.as_deref() {
            for at in self.hosts.get(host).into_iter().flatten() {
                offer(*at, &|length, _| Some((5, length, 0, 0)));
            }
            let mut rest = Some(host).filter(|_| !self.domains.is_empty());
            while let Some(name) = rest {
                for at in self.domains.get(name).into_iter().flatten() {
                    offer(*at, &|length, _| Some((4, length, 0, name.split('.').count())));
                }
                rest = name.split_once('.').map(|(_, rest)| rest);
            }
        }
        let address = Range::one(connection.address).first;
        for bits in &self.bits {
            let block = (address & !low_bits(*bits), *bits);
            for (at, size) in self.blocks.get(&block).into_iter().flatten() {
                offer(*at, &|length, _| Some((6, length, *size, 0)));
            }
        }
        if !self.apps.is_empty() {
            for app in [None, Some(connection.app.as_str().into())] {
                for at in self.apps.get(&app).into_iter().flatten() {
                    offer(*at, &|_, remote| remote.specificity(connection));
                }
            }
        }
        best
    }
}

/// A group in use.
pub struct ActiveGroup<'a> {
    pub id: u64,
    pub group: &'a Group,
    pub may_allow: bool,
}

/// What groups say. Only to be asked if [`rules::evaluate`](crate::rules::evaluate) found
/// nothing: then no rule of the user, the system or the program, and no block list, can
/// lose against one from elsewhere.
pub fn evaluate(connection: &Connection, groups: &[ActiveGroup]) -> Option<(Action, Source)> {
    groups
        .iter()
        .filter_map(|active| {
            let (rank, action, at) = active.group.find(connection, active.may_allow)?;
            Some((rank, action, Source::Group(active.id, at)))
        })
        .max_by_key(|(rank, ..)| *rank)
        .map(|(_, action, by)| (action, by))
}

fn low_bits(count: u32) -> u128 {
    1u128.checked_shl(count).map_or(u128::MAX, |bit| bit - 1)
}

/// The fewest blocks that together are the range.
fn blocks(range: Range) -> impl Iterator<Item = (u128, u32)> {
    let mut next = Some(range.first);
    std::iter::from_fn(move || {
        let first = next?;
        let mut bits = first.trailing_zeros();
        while first | low_bits(bits) > range.last {
            bits -= 1;
        }
        let last = first | low_bits(bits);
        next = (last < range.last).then(|| last + 1);
        Some((first, bits))
    })
}

/// Text that is shown: in one line, and not endless.
fn plain(text: &str) -> String {
    let text: String = text.trim().chars().take(LONGEST_TEXT).collect();
    text.replace(char::is_control, " ")
}

fn name(text: String) -> Result<String, Skip> {
    let name = host_name(&text).ok_or(Skip::Unknown)?;
    if name == "localhost" || name.ends_with(".localhost") {
        return Err(Skip::Loopback);
    }
    Ok(name)
}

fn range(text: &str) -> Result<Range, Skip> {
    not_loopback(text.parse().map_err(|_| Skip::Unknown)?)
}

/// Not only. If it is in a larger range, the evaluation leaves it out.
fn not_loopback(range: Range) -> Result<Range, Skip> {
    let inside =
        |number: u128| zone(canonical(IpAddr::from(Ipv6Addr::from_bits(number)))) == Zone::Loopback;
    if inside(range.first) && inside(range.last) { Err(Skip::Loopback) } else { Ok(range) }
}

/// What both forms have to obey.
fn checked(mut rule: Rule) -> Result<Rule, Skip> {
    if rule.lifetime != Lifetime::Forever || rule.profile.is_some() || rule.user.is_some() {
        return Err(Skip::Elsewhere);
    }
    if rule.priority {
        return Err(Skip::Priority);
    }
    let empty = match &mut rule.remote {
        Remote::Domains(names) | Remote::Hosts(names) => {
            *names = std::mem::take(names).into_iter().map(name).collect::<Result<_, _>>()?;
            names.is_empty()
        }
        Remote::Addresses(ranges) => {
            ranges.iter().try_for_each(|range| not_loopback(*range).map(drop))?;
            ranges.is_empty()
        }
        _ => false,
    };
    if empty || rule.ports.is_some_and(|(low, high)| low > high) {
        return Err(Skip::Unknown);
    }
    Ok(Rule {
        // Another name than that of the app would mislead.
        app_name: None,
        notes: plain(&rule.notes),
        id: 0,
        created: 0,
        last_used: 0,
        uses: 0,
        origin: Origin::User,
        ..rule
    })
}

/// A rule in our own form. One without an action would deny, which is not for typing errors.
fn own(value: Value) -> Result<Rule, Skip> {
    value.get("action").ok_or(Skip::Unknown)?;
    serde_json::from_value(value).map_err(|_| Skip::Unknown)
}

/// A rule in the form of Little Snitch:
/// <https://help.obdev.at/littlesnitch6/adv-lsrules-file-format>
fn little_snitch(value: Value) -> Result<Rule, Skip> {
    let Value::Object(mut keys) = value else { return Err(Skip::Unknown) };
    if text(&mut keys, "process")?.ok_or(Skip::Unknown)? != "any" || keys.contains_key("via") {
        return Err(Skip::Program);
    }
    // Not documented, but in the files that it exports: "me" is someone on that Mac.
    if keys.remove("owner").is_some_and(|owner| owner != "any") {
        return Err(Skip::Elsewhere);
    }
    keys.remove("creationDate");
    keys.remove("modificationDate");
    let rule = Rule {
        action: match text(&mut keys, "action")?.as_deref() {
            Some("allow") => Action::Allow,
            Some("deny") => Action::Deny,
            Some("ask") | None => Action::Ask,
            _ => return Err(Skip::Unknown),
        },
        direction: match text(&mut keys, "direction")?.as_deref() {
            Some("outgoing") | None => Some(Direction::Out),
            Some("incoming") => Some(Direction::In),
            _ => return Err(Skip::Unknown),
        },
        priority: match text(&mut keys, "priority")?.as_deref() {
            Some("regular") | None => false,
            Some("high") => true,
            _ => return Err(Skip::Unknown),
        },
        enabled: match keys.remove("disabled") {
            None => true,
            Some(Value::Bool(disabled)) => !disabled,
            _ => return Err(Skip::Unknown),
        },
        ports: match text(&mut keys, "ports")?.as_deref() {
            Some("any") | None => None,
            Some(ports) => Some(read_ports(ports).ok_or(Skip::Unknown)?),
        },
        protocol: match text(&mut keys, "protocol")?.map(|name| name.to_lowercase()).as_deref() {
            Some("any") | None => None,
            Some("tcp" | "6") => Some(Protocol::Tcp),
            Some("udp" | "17") => Some(Protocol::Udp),
            // Ours for ICMP is also about that of IPv6.
            _ => return Err(Skip::Kind),
        },
        notes: text(&mut keys, "notes")?.unwrap_or_default(),
        remote: read_remote(&mut keys)?,
        ..Rule::default()
    };
    // What is left could say that it is about less.
    if keys.is_empty() { Ok(rule) } else { Err(Skip::Unknown) }
}

fn text(keys: &mut Map<String, Value>, key: &str) -> Result<Option<String>, Skip> {
    match keys.remove(key) {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(_) => Err(Skip::Unknown),
    }
}

fn read_ports(text: &str) -> Option<(u16, u16)> {
    let (low, high) = text.split_once('-').unwrap_or((text, text));
    Some((low.trim().parse().ok()?, high.trim().parse().ok()?))
}

/// Exactly one of the four keys has to be there.
fn read_remote(keys: &mut Map<String, Value>) -> Result<Remote, Skip> {
    let names = |value| match value {
        Value::String(name) => Ok(vec![name]),
        list => serde_json::from_value::<Vec<String>>(list).map_err(|_| Skip::Unknown),
    };
    let (domains, hosts) = (keys.remove("remote-domains"), keys.remove("remote-hosts"));
    let (addresses, other) = (text(keys, "remote-addresses")?, text(keys, "remote")?);
    match (domains, hosts, addresses, other.as_deref()) {
        (Some(list), None, None, None) => Ok(Remote::Domains(names(list)?)),
        (None, Some(list), None, None) => Ok(Remote::Hosts(names(list)?)),
        (None, None, Some(list), None) => {
            let parts = list.split(',').map(str::trim).filter(|part| !part.is_empty());
            Ok(Remote::Addresses(parts.map(range).collect::<Result<_, _>>()?))
        }
        (None, None, None, Some("any")) => Ok(Remote::Any),
        (None, None, None, Some("local-net")) => Ok(Remote::LocalNetwork),
        (None, None, None, Some("multicast")) => Ok(Remote::Multicast),
        (None, None, None, Some("broadcast")) => Ok(Remote::Broadcast),
        (None, None, None, Some("bonjour" | "dns-servers" | "bpf")) => Err(Skip::Kind),
        _ => Err(Skip::Unknown),
    }
}

#[cfg(test)]
mod tests;
