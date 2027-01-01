//! Which rule decides about a connection. As in Little Snitch, it is not the first one of
//! a list but the most specific one.

use crate::blocklist::{Blocklist, Match};
use crate::listed::{self, Listed};
use crate::net::{Direction, Protocol, Range, Zone, host_name, in_domain, zone};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
    Ask,
}

/// The other side of a connection.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Remote {
    #[default]
    Any,
    Addresses(Vec<Range>),
    Hosts(Vec<String>),
    /// With everything below them.
    Domains(Vec<String>),
    LocalNetwork,
    Multicast,
    Broadcast,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Lifetime {
    #[default]
    Forever,
    /// Until this process ends. `started` tells it from a later one with the same number.
    Process { pid: u32, started: u64 },
    /// Until the computer restarts: the ID that the kernel gave this start.
    Boot(String),
    /// Seconds since 1970.
    Until(i64),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    #[default]
    User,
    /// The answer to an alert.
    Alert,
    /// Comes with the program, for what the system itself needs.
    Factory,
    /// From the configuration of the system, so it can only be changed there.
    System,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Rule {
    /// 0 until the service gives it one.
    pub id: u64,
    pub enabled: bool,
    pub action: Action,
    pub direction: Option<Direction>,
    /// The `id` of an [`App`](crate::identity::App).
    pub app: Option<String>,
    /// As it was when the rule was made, to show it while the app is not running.
    pub app_name: Option<String>,
    /// One program file of the app.
    pub process: Option<String>,
    pub user: Option<u32>,
    pub remote: Remote,
    pub protocol: Option<Protocol>,
    pub ports: Option<(u16, u16)>,
    /// Only while this profile is active.
    pub profile: Option<String>,
    pub lifetime: Lifetime,
    /// Goes before all rules without it.
    pub priority: bool,
    pub notes: String,
    pub created: i64,
    pub last_used: i64,
    pub uses: u64,
    pub origin: Origin,
}

impl Default for Rule {
    fn default() -> Self {
        Self {
            id: 0,
            enabled: true,
            action: Action::Deny,
            direction: None,
            app: None,
            app_name: None,
            process: None,
            user: None,
            remote: Remote::Any,
            protocol: None,
            ports: None,
            profile: None,
            lifetime: Lifetime::Forever,
            priority: false,
            notes: String::new(),
            created: 0,
            last_used: 0,
            uses: 0,
            origin: Origin::User,
        }
    }
}

/// What rules look at.
#[derive(Clone, Debug)]
pub struct Connection {
    pub app: String,
    pub process: String,
    pub pid: u32,
    pub user: u32,
    pub direction: Direction,
    pub host: Option<String>,
    pub address: IpAddr,
    /// That of the service: on the other side, or here if the connection comes in.
    pub port: u16,
    pub protocol: Protocol,
}

/// The kind, the length of the list, the size of the range and the labels of the domain.
pub(crate) type Specificity = (u8, usize, u128, usize);

/// The higher one decides. The order of the fields is the order of the questions.
pub(crate) type Rank = (
    (bool, u8, Reverse<usize>, Reverse<u128>, usize),
    (Reverse<u16>, bool, bool, bool, bool, bool),
    (u8, u64),
);

/// A block list is a very long rule, so a short one of the user goes before it.
const LIST_LENGTH: usize = usize::MAX;

impl Rule {
    pub fn matches(&self, connection: &Connection, profile: Option<&str>) -> bool {
        self.fits(connection, profile) && self.remote.specificity(connection).is_some()
    }

    /// All but the other side.
    pub(crate) fn fits(&self, connection: &Connection, profile: Option<&str>) -> bool {
        let fits = |wanted: &Option<String>, value: &str| {
            wanted.as_deref().is_none_or(|wanted| wanted == value)
        };
        self.enabled
            && self.profile.as_deref().is_none_or(|wanted| Some(wanted) == profile)
            && self.direction.is_none_or(|wanted| wanted == connection.direction)
            && fits(&self.app, &connection.app)
            && fits(&self.process, &connection.process)
            && self.user.is_none_or(|wanted| wanted == connection.user)
            && self.protocol.is_none_or(|wanted| wanted == connection.protocol)
            && self.ports.is_none_or(|(low, high)| (low..=high).contains(&connection.port))
            && match self.lifetime {
                Lifetime::Process { pid, .. } => pid == connection.pid,
                _ => true,
            }
    }

    pub(crate) fn rank(&self, connection: &Connection) -> Rank {
        self.rank_as(self.remote.specificity(connection).unwrap_or_default())
    }

    pub(crate) fn rank_as(&self, (kind, length, size, labels): Specificity) -> Rank {
        let (low, high) = self.ports.unwrap_or((0, u16::MAX));
        (
            (self.priority, kind, Reverse(length), Reverse(size), labels),
            (
                Reverse(high.saturating_sub(low)),
                self.protocol.is_some(),
                self.app.is_some(),
                self.process.is_some(),
                self.user.is_some(),
                self.direction.is_some(),
            ),
            (strictness(self.action), self.id),
        )
    }

    /// Before it is stored: can it be about anything? Writes names as they are compared.
    pub fn check(&mut self) -> Result<()> {
        ensure!(
            self.ports.is_none_or(|(low, high)| low <= high),
            "the ports are in the wrong order"
        );
        let empty = match &self.remote {
            Remote::Addresses(list) => list.is_empty(),
            Remote::Hosts(list) | Remote::Domains(list) => list.is_empty(),
            _ => false,
        };
        ensure!(!empty, "the rule has no servers");
        if let Remote::Hosts(names) | Remote::Domains(names) = &mut self.remote {
            for name in names {
                *name = host_name(name)
                    .with_context(|| format!("“{name}” is not the name of a server"))?;
            }
        }
        Ok(())
    }

    /// Does it say the same about the same connections?
    pub fn same_scope(&self, other: &Self) -> bool {
        self.direction == other.direction
            && self.app == other.app
            && self.process == other.process
            && self.user == other.user
            && self.remote == other.remote
            && self.protocol == other.protocol
            && self.ports == other.ports
            && self.profile == other.profile
    }

    /// Those of a rule that comes with the program are the key of a text.
    pub fn notes_text(&self) -> String {
        match self.origin {
            Origin::Factory => crate::i18n::text(&self.notes),
            _ => self.notes.clone(),
        }
    }

    pub fn editable(&self) -> bool {
        !matches!(self.origin, Origin::System | Origin::Factory)
    }
}

/// With all else equal, the careful answer.
fn strictness(action: Action) -> u8 {
    match action {
        Action::Ask => 0,
        Action::Allow => 1,
        Action::Deny => 2,
    }
}

impl Remote {
    /// `None` if it is about other connections.
    pub(crate) fn specificity(&self, connection: &Connection) -> Option<Specificity> {
        let zone = zone(connection.address);
        let host = connection.host.as_deref();
        let plain = |kind, fits: bool| fits.then_some((kind, 0, 0, 0));
        match self {
            Self::Any => plain(0, true),
            Self::LocalNetwork => plain(1, zone == Zone::Local),
            Self::Multicast => plain(2, zone == Zone::Multicast),
            Self::Broadcast => plain(3, zone == Zone::Broadcast),
            Self::Domains(domains) => domains
                .iter()
                .filter(|domain| host.is_some_and(|host| in_domain(host, domain)))
                .map(|domain| domain.split('.').count())
                .max()
                .map(|labels| (4, domains.len(), 0, labels)),
            Self::Hosts(hosts) => {
                let fits = host.is_some_and(|host| hosts.iter().any(|name| name == host));
                fits.then_some((5, hosts.len(), 0, 0))
            }
            Self::Addresses(ranges) => ranges
                .iter()
                .filter(|range| range.contains(connection.address))
                .map(Range::size)
                .min()
                .map(|size| (6, ranges.len(), size, 0)),
        }
    }
}

/// A block list in use.
pub struct ActiveList<'a> {
    pub id: u64,
    pub list: &'a Blocklist,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Source {
    Rule(u64),
    Blocklist(u64),
    /// Of a [group](crate::group): the ID of its subscription, and the place in it.
    Group(u64, u32),
    /// One of [data](crate::limits) that is used up.
    Limit(u64),
}

pub(crate) fn list_rank(kind: u8, labels: usize) -> Rank {
    (
        (false, kind, Reverse(LIST_LENGTH), Reverse(u128::MAX), labels),
        (Reverse(u16::MAX), false, false, false, false, false),
        (strictness(Action::Deny), 0),
    )
}

/// What the rules and lists say. `None`: nothing, so the mode decides.
pub fn evaluate<'a>(
    connection: &Connection,
    rules: impl IntoIterator<Item = &'a Rule>,
    lists: &[ActiveList],
    profile: Option<&str>,
) -> Option<(Action, Source)> {
    let listed = listed::find(lists, connection.host.as_deref(), connection.address);
    decide(connection, rules, listed, profile)
}

/// The same, when it is known what the lists say.
pub fn decide<'a>(
    connection: &Connection,
    rules: impl IntoIterator<Item = &'a Rule>,
    listed: Listed,
    profile: Option<&str>,
) -> Option<(Action, Source)> {
    let rule = rules
        .into_iter()
        .filter(|rule| rule.matches(connection, profile))
        .map(|rule| (rule.rank(connection), rule.action, Source::Rule(rule.id)))
        .max_by_key(|(rank, ..)| *rank);
    let listed = listed.map(|(id, what)| {
        let (kind, labels) = match what {
            Match::Domain(labels) => (4, labels),
            Match::Host => (5, 0),
            Match::Address => (6, 0),
        };
        (list_rank(kind, labels), Action::Deny, Source::Blocklist(id))
    });
    rule.into_iter()
        .chain(listed)
        .max_by_key(|(rank, ..)| *rank)
        .map(|(_, action, by)| (action, by))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocklist::Names;

    fn connection() -> Connection {
        Connection {
            app: "app:brave".into(),
            process: "brave/bin/brave".into(),
            pid: 42,
            user: 1000,
            direction: Direction::Out,
            host: Some("www.ads.example.com".into()),
            address: "93.184.216.34".parse().unwrap(),
            port: 443,
            protocol: Protocol::Tcp,
        }
    }

    fn domains(names: &[&str]) -> Remote {
        Remote::Domains(names.iter().map(|name| name.to_string()).collect())
    }

    fn hosts(names: &[&str]) -> Remote {
        Remote::Hosts(names.iter().map(|name| name.to_string()).collect())
    }

    fn addresses(ranges: &[&str]) -> Remote {
        Remote::Addresses(ranges.iter().map(|range| range.parse().unwrap()).collect())
    }

    /// Each rule must win against the one after it, in both orders and with either action.
    #[test]
    fn the_more_specific_rule_decides() {
        let any = Rule::default;
        let order = [
            Rule { priority: true, ..any() },
            Rule { remote: addresses(&["93.184.216.34"]), ..any() },
            Rule { remote: addresses(&["93.184.216.0/24"]), ..any() },
            Rule { remote: addresses(&["93.184.216.34", "1.1.1.1"]), ..any() },
            Rule { remote: hosts(&["www.ads.example.com"]), ..any() },
            Rule { remote: hosts(&["www.ads.example.com", "other.com"]), ..any() },
            Rule { remote: domains(&["ads.example.com"]), ..any() },
            Rule { remote: domains(&["example.com"]), ..any() },
            Rule { remote: domains(&["example.com", "other.com"]), ..any() },
            Rule { ports: Some((443, 443)), ..any() },
            Rule { ports: Some((1, 1024)), ..any() },
            Rule { protocol: Some(Protocol::Tcp), ..any() },
            Rule {
                app: Some("app:brave".into()),
                process: Some("brave/bin/brave".into()),
                ..any()
            },
            Rule { app: Some("app:brave".into()), ..any() },
            Rule { user: Some(1000), ..any() },
            Rule { direction: Some(Direction::Out), ..any() },
            any(),
        ];
        for pair in order.windows(2) {
            for actions in [(Action::Allow, Action::Deny), (Action::Deny, Action::Allow)] {
                let strong = Rule { id: 1, action: actions.0, ..pair[0].clone() };
                let weak = Rule { id: 2, action: actions.1, ..pair[1].clone() };
                for rules in [[&strong, &weak], [&weak, &strong]] {
                    let found = evaluate(&connection(), rules, &[], None);
                    assert_eq!(found, Some((actions.0, Source::Rule(1))), "{strong:?}\n{weak:?}");
                }
            }
        }
    }

    #[test]
    fn equal_rules_are_careful() {
        let rules = [Action::Deny, Action::Allow, Action::Ask].map(|action| Rule {
            action,
            id: action as u64 + 1,
            ..Rule::default()
        });
        let decide = |rules: &[Rule]| evaluate(&connection(), rules, &[], None).unwrap().0;
        assert_eq!(decide(&rules), Action::Deny);
        assert_eq!(decide(&rules[1..]), Action::Allow);
    }

    #[test]
    fn rules_about_others_say_nothing() {
        let any = Rule::default;
        for rule in [
            Rule { enabled: false, ..any() },
            Rule { direction: Some(Direction::In), ..any() },
            Rule { app: Some("app:other".into()), ..any() },
            Rule { process: Some("other".into()), ..any() },
            Rule { user: Some(0), ..any() },
            Rule { protocol: Some(Protocol::Udp), ..any() },
            Rule { ports: Some((80, 442)), ..any() },
            Rule { profile: Some("work".into()), ..any() },
            Rule { lifetime: Lifetime::Process { pid: 7, started: 0 }, ..any() },
            Rule { remote: domains(&["ample.com"]), ..any() },
            Rule { remote: hosts(&["example.com"]), ..any() },
            Rule { remote: Remote::LocalNetwork, ..any() },
            Rule { remote: Remote::Addresses(vec![]), ..any() },
        ] {
            assert_eq!(evaluate(&connection(), [&rule], &[], Some("home")), None, "{rule:?}");
        }
        let profile = Rule { profile: Some("work".into()), ..any() };
        assert!(evaluate(&connection(), [&profile], &[], Some("work")).is_some());
    }

    #[test]
    fn block_lists() {
        let list = Blocklist::parse("ads.example.com", Names::Domains);
        let lists = [ActiveList { id: 9, list: &list }];
        let decide = |rule: Rule| evaluate(&connection(), [&rule], &lists, None).unwrap();
        let allow = || Rule { id: 1, action: Action::Allow, ..Rule::default() };
        // Allowing everything for an app does not open what a list blocks.
        let app = Rule { app: Some("app:brave".into()), ..allow() };
        assert_eq!(decide(app), (Action::Deny, Source::Blocklist(9)));
        // An exception for this domain or a wider one does, and so does priority.
        for rule in [
            Rule { remote: domains(&["ads.example.com"]), ..allow() },
            Rule { remote: domains(&["example.com"]), ..allow() },
            Rule { priority: true, ..allow() },
        ] {
            assert_eq!(decide(rule), (Action::Allow, Source::Rule(1)));
        }
    }

    #[test]
    fn written_by_hand() {
        let rule: Rule = serde_json::from_str(
            r#"{"action": "allow", "app": "service:nginx", "remote": {"addresses": ["10.0.0.0/8"]}}"#,
        )
        .unwrap();
        assert_eq!(rule.remote, addresses(&["10.0.0.0/8"]));
        assert!(rule.enabled);
        assert!(serde_json::from_str::<Rule>(r#"{"acton": "allow"}"#).is_err());
    }
}
