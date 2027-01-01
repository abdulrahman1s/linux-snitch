//! Rules of the user that could go, and why. It only looks: whoever asks decides.
//!
//! A rule is redundant if another one, which stays, has the same action and matches at least
//! the same connections, and if nothing with another action could come between the two.
//! Then the other one decides wherever this one did. What cannot be proven here is not said.

use crate::net::{Zone, in_domain, zone};
use crate::protocol::State;
use crate::rules::{Action, Lifetime, Origin, Rank, Remote, Rule, Specificity, list_rank};
use serde::Serialize;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};

/// So many days without use are worth a mention.
pub const UNUSED_DAYS: i64 = 90;
/// Longer lists of servers are not compared with each other.
const MOST_PAIRS: usize = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "reason", rename_all = "kebab-case")]
pub enum Reason {
    /// The rule `by` decides the same, and is not itself one that could go.
    Redundant { by: u64 },
    /// It belongs to a profile that does not exist, so it never counts.
    NoProfile,
    /// Not for a long time. It may still protect.
    Unused,
}

impl Reason {
    /// Does every decision stay as it is without the rule? That is also true for all such
    /// rules together, and for any part of them.
    pub fn removable(self) -> bool {
        self != Self::Unused
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub id: u64,
    #[serde(flatten)]
    pub reason: Reason,
}

/// In the order of the rules. Rules whose time is over are not here, as the service removes
/// them itself. Nor are those of programs that are gone: the path of one may be that inside
/// of a container or sandbox, so nobody can tell from outside.
pub fn check(state: &State, now: i64) -> Vec<Finding> {
    let rules = Rules::new(state);
    let own = || state.rules.iter().filter(|rule| ours(rule));
    // Which rule stands in for which. Without circles, each way ends at a rule that stays.
    let mut instead: HashMap<u64, u64> = HashMap::new();
    let end = |instead: &HashMap<u64, u64>, mut id: u64| {
        while let Some(next) = instead.get(&id) {
            id = *next;
        }
        id
    };
    for rule in own().filter(|rule| !homeless(rule, state)) {
        let by = rules.stand_ins(rule).find(|other| end(&instead, other.id) != rule.id);
        if let Some(by) = by {
            instead.insert(rule.id, by.id);
        }
    }
    let long_ago = now - UNUSED_DAYS * 86400;
    let reason = |rule: &Rule| {
        if homeless(rule, state) {
            Some(Reason::NoProfile)
        } else if instead.contains_key(&rule.id) {
            Some(Reason::Redundant { by: end(&instead, rule.id) })
        } else {
            let unused = rule.created > 0 && rule.created.max(rule.last_used) < long_ago;
            (rule.enabled && unused).then_some(Reason::Unused)
        }
    };
    own().filter_map(|rule| Some(Finding { id: rule.id, reason: reason(rule)? })).collect()
}

/// Can this rule go without changing a decision, as things are now? Much quicker than
/// [`check`], to ask once more just before.
pub fn removable(state: &State, id: u64) -> bool {
    let rule = state.rules.iter().find(|rule| rule.id == id && ours(rule));
    rule.is_some_and(|rule| {
        homeless(rule, state) || Rules::new(state).stand_ins(rule).next().is_some()
    })
}

/// What the user wrote or answered.
fn ours(rule: &Rule) -> bool {
    matches!(rule.origin, Origin::User | Origin::Alert)
}

fn homeless(rule: &Rule, state: &State) -> bool {
    rule.profile.as_ref().is_some_and(|name| {
        state.profile.as_ref() != Some(name) && !state.profiles.iter().any(|one| one.name == *name)
    })
}

/// An active rule, with the lowest and the highest rank it has for any connection.
struct Ranked<'a> {
    rule: &'a Rule,
    low: Rank,
    high: Rank,
}

struct Rules<'a> {
    by_app: HashMap<Option<&'a str>, Vec<Ranked<'a>>>,
    /// Also those that are off, as they could be on again tomorrow.
    lists: bool,
}

impl<'a> Rules<'a> {
    fn new(state: &'a State) -> Self {
        let mut by_app: HashMap<_, Vec<_>> = HashMap::new();
        for rule in state.rules.iter().filter(|rule| rule.enabled) {
            if let Some((low, high)) = ranks(rule) {
                by_app.entry(rule.app.as_deref()).or_default().push(Ranked { rule, low, high });
            }
        }
        Self { by_app, lists: !state.lists.is_empty() }
    }

    fn of(&self, app: Option<&'a str>) -> impl Iterator<Item = &Ranked<'a>> {
        self.by_app.get(&app).into_iter().flatten()
    }

    /// Those that could be about the same connections as a rule for this app.
    fn near(&self, app: Option<&'a str>) -> impl Iterator<Item = &Ranked<'a>> {
        let all = app.is_none().then(|| self.by_app.values().flatten());
        let some = app.map(|app| self.of(None).chain(self.of(Some(app))));
        all.into_iter().flatten().chain(some.into_iter().flatten())
    }

    /// The rules that decide the same wherever this one does now.
    fn stand_ins(&self, rule: &'a Rule) -> impl Iterator<Item = &'a Rule> {
        let high = ranks(rule).filter(|_| rule.enabled).map(|(_, high)| high);
        // The strongest of those with another answer that this rule could win against. Whoever
        // stands in for it has to win against that one as well.
        let others = self.near(rule.app.as_deref()).filter(|other| {
            other.rule.action != rule.action
                && high.is_some_and(|high| other.low < high)
                && !apart(other.rule, rule)
        });
        // What is in a block list is not known here, so it could be about anything.
        let listed = (4..=6)
            .filter(|_| self.lists && rule.action != Action::Deny)
            .filter(|kind| high.is_some_and(|high| list_rank(*kind, 0) < high))
            .map(|kind| list_rank(kind, usize::MAX));
        let rival = others.map(|other| other.high).chain(listed).max();
        let app = rule.app.as_deref();
        let wider = self.of(None).chain(self.of(app).filter(move |_| app.is_some()));
        wider
            .filter(move |other| {
                high.is_some()
                    && other.rule.id != rule.id
                    && other.rule.action == rule.action
                    && Some(other.low) > rival
                    && stays(other.rule)
                    && covers(other.rule, rule)
            })
            .map(|other| other.rule)
    }
}

/// Will it be there tomorrow? Rules from elsewhere could change without the user.
fn stays(rule: &Rule) -> bool {
    use Origin::{Alert, Factory, System, User};
    rule.lifetime == Lifetime::Forever && matches!(rule.origin, User | Alert | Factory | System)
}

/// `None` if it cannot match anything.
fn ranks(rule: &Rule) -> Option<(Rank, Rank)> {
    let (low, high): (Specificity, Specificity) = match &rule.remote {
        Remote::Any => ((0, 0, 0, 0), (0, 0, 0, 0)),
        Remote::LocalNetwork => ((1, 0, 0, 0), (1, 0, 0, 0)),
        Remote::Multicast => ((2, 0, 0, 0), (2, 0, 0, 0)),
        Remote::Broadcast => ((3, 0, 0, 0), (3, 0, 0, 0)),
        Remote::Domains(names) => {
            let labels = || names.iter().map(|name| name.split('.').count());
            ((4, names.len(), 0, labels().min()?), (4, names.len(), 0, labels().max()?))
        }
        Remote::Hosts(names) if names.is_empty() => return None,
        Remote::Hosts(names) => ((5, names.len(), 0, 0), (5, names.len(), 0, 0)),
        Remote::Addresses(ranges) => {
            let sizes = || ranges.iter().map(|range| range.size());
            // The smaller range is the stronger one.
            ((6, ranges.len(), sizes().max()?, 0), (6, ranges.len(), sizes().min()?, 0))
        }
    };
    Some((rule.rank_as(low), rule.rank_as(high)))
}

/// Does `wide` match everything that `narrow` matches?
fn covers(wide: &Rule, narrow: &Rule) -> bool {
    fn fits<T: PartialEq>(wide: &Option<T>, narrow: &Option<T>) -> bool {
        wide.is_none() || wide == narrow
    }
    let ((low, high), (from, to)) = (ports(wide), ports(narrow));
    fits(&wide.profile, &narrow.profile)
        && fits(&wide.direction, &narrow.direction)
        && fits(&wide.app, &narrow.app)
        && fits(&wide.process, &narrow.process)
        && fits(&wide.user, &narrow.user)
        && fits(&wide.protocol, &narrow.protocol)
        && low <= from
        && to <= high
        && remote_covers(&wide.remote, &narrow.remote)
}

/// Is there surely no connection that both match?
fn apart(a: &Rule, b: &Rule) -> bool {
    fn differ<T: PartialEq>(a: &Option<T>, b: &Option<T>) -> bool {
        a.is_some() && b.is_some() && a != b
    }
    let ((low, high), (from, to)) = (ports(a), ports(b));
    differ(&a.profile, &b.profile)
        || differ(&a.direction, &b.direction)
        || differ(&a.app, &b.app)
        || differ(&a.process, &b.process)
        || differ(&a.user, &b.user)
        || differ(&a.protocol, &b.protocol)
        || high < from
        || to < low
        || remote_apart(&a.remote, &b.remote)
}

fn ports(rule: &Rule) -> (u16, u16) {
    rule.ports.unwrap_or((0, u16::MAX))
}

/// Each of `b` has one in `a` that `test` says yes to.
fn each_has<A, B>(a: &[A], b: &[B], test: impl Fn(&A, &B) -> bool) -> bool {
    a.len().saturating_mul(b.len()) <= MOST_PAIRS && b.iter().all(|b| a.iter().any(|a| test(a, b)))
}

fn none_has<A, B>(a: &[A], b: &[B], test: impl Fn(&A, &B) -> bool) -> bool {
    a.len().saturating_mul(b.len()) <= MOST_PAIRS && !b.iter().any(|b| a.iter().any(|a| test(a, b)))
}

fn remote_covers(wide: &Remote, narrow: &Remote) -> bool {
    use Remote::{Addresses, Any, Domains, Hosts};
    match (wide, narrow) {
        (Any, _) => true,
        (Domains(wide), Domains(names) | Hosts(names)) => {
            each_has(wide, names, |domain, name| in_domain(name, domain))
        }
        (Hosts(wide), Hosts(names)) => each_has(wide, names, |a, b| a == b),
        (Addresses(wide), Addresses(ranges)) => {
            each_has(wide, ranges, |a, b| a.first <= b.first && b.last <= a.last)
        }
        (Domains(_) | Hosts(_) | Addresses(_), _) => false,
        _ => only_zone(wide) == only_zone(narrow),
    }
}

fn remote_apart(a: &Remote, b: &Remote) -> bool {
    use Remote::{Addresses, Domains, Hosts};
    match (a, b) {
        (Domains(a), Domains(b)) => none_has(a, b, |a, b| in_domain(a, b) || in_domain(b, a)),
        (Domains(domains), Hosts(names)) | (Hosts(names), Domains(domains)) => {
            none_has(domains, names, |domain, name| in_domain(name, domain))
        }
        (Hosts(a), Hosts(b)) => none_has(a, b, |a, b| a == b),
        (Addresses(a), Addresses(b)) => {
            none_has(a, b, |a, b| a.first <= b.last && b.first <= a.last)
        }
        // A name can have any address.
        _ => only_zone(a).zip(only_zone(b)).is_some_and(|(a, b)| a != b),
    }
}

/// The part of the network that it is about, if that is only one and known. A range could be
/// in more than one, so only single addresses count.
fn only_zone(remote: &Remote) -> Option<Zone> {
    match remote {
        Remote::LocalNetwork => Some(Zone::Local),
        Remote::Multicast => Some(Zone::Multicast),
        Remote::Broadcast => Some(Zone::Broadcast),
        Remote::Addresses(ranges) => match ranges.as_slice() {
            [one] if one.first == one.last => {
                Some(zone(IpAddr::V6(Ipv6Addr::from_bits(one.first))))
            }
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocklist::{Blocklist, Names};
    use crate::net::{Direction, Protocol};
    use crate::protocol::{ListInfo, Profile};
    use crate::rules::{ActiveList, Connection, evaluate};

    const NOW: i64 = 1_790_000_000;

    fn allow() -> Rule {
        Rule { action: Action::Allow, created: NOW, ..Rule::default() }
    }

    fn deny() -> Rule {
        Rule { action: Action::Deny, ..allow() }
    }

    fn domain(name: &str) -> Remote {
        Remote::Domains(vec![name.into()])
    }

    fn app(rule: Rule) -> Rule {
        Rule { app: Some("app:x".into()), ..rule }
    }

    /// With the ids 1, 2 and so on.
    fn state(rules: impl IntoIterator<Item = Rule>) -> State {
        let rules = rules.into_iter().zip(1..).map(|(rule, id)| Rule { id, ..rule });
        let profile = Profile { name: "Home".into(), ..Profile::default() };
        State { rules: rules.collect(), profiles: vec![profile], ..State::default() }
    }

    fn found(rules: impl IntoIterator<Item = Rule>) -> Vec<(u64, Reason)> {
        let state = state(rules);
        let found = check(&state, NOW);
        for rule in &state.rules {
            let listed = found.iter().any(|one| one.id == rule.id && one.reason.removable());
            assert!(!listed || removable(&state, rule.id));
        }
        found.iter().map(|one| (one.id, one.reason)).collect()
    }

    #[test]
    fn a_wider_rule_is_enough() {
        let by = |by| Reason::Redundant { by };
        let web = || Rule { ports: Some((443, 443)), ..app(allow()) };
        assert_eq!(found([web(), app(allow())]), [(1, by(2))]);
        // The one that is named stays, also if there are more steps between.
        assert_eq!(found([web(), app(allow()), allow()]), [(1, by(3)), (2, by(3))]);
        // One of two that are the same stays.
        assert_eq!(found([allow(), Rule { priority: true, ..allow() }]), [(1, by(2))]);
        // What denies at another place, or always wins, does not matter.
        let local = Rule { remote: Remote::LocalNetwork, ..deny() };
        let other = Rule { direction: Some(Direction::In), ports: Some((22, 22)), ..deny() };
        assert_eq!(found([web(), app(allow()), local, other]), [(1, by(2))]);
        let address = Remote::Addresses(vec!["10.0.0.1".parse().unwrap()]);
        let local = Rule { remote: Remote::LocalNetwork, ..deny() };
        assert_eq!(found([local.clone(), Rule { remote: address, ..deny() }]), [(2, by(1))]);
        let names = Remote::Hosts(vec!["a.b.org".into(), "b.org".into()]);
        let names = Rule { remote: names, ..deny() };
        assert_eq!(found([names, Rule { remote: domain("b.org"), ..deny() }]), [(1, by(2))]);
    }

    #[test]
    fn in_doubt_it_stays() {
        let wide = || app(allow());
        let narrow = || Rule { remote: domain("a.example.org"), ..app(allow()) };
        assert_eq!(found([narrow(), wide()]).len(), 1);
        for rules in [
            // Something in between says no, or asks.
            vec![narrow(), wide(), Rule { remote: domain("example.org"), ..deny() }],
            vec![narrow(), wide(), Rule { remote: domain("org"), action: Action::Ask, ..deny() }],
            // An address could belong to the name.
            vec![
                Rule { priority: true, ..narrow() },
                wide(),
                Rule { remote: Remote::LocalNetwork, ..deny() },
            ],
            vec![narrow(), Rule { action: Action::Ask, ..wide() }],
            vec![narrow(), Rule { enabled: false, ..wide() }],
            vec![Rule { enabled: false, ..narrow() }, wide()],
            vec![narrow(), Rule { profile: Some("Home".into()), ..wide() }],
            vec![narrow(), Rule { direction: Some(Direction::Out), ..wide() }],
            vec![narrow(), Rule { process: Some("/bin/x".into()), ..wide() }],
            vec![narrow(), Rule { user: Some(1000), ..wide() }],
            vec![narrow(), Rule { protocol: Some(Protocol::Tcp), ..wide() }],
            vec![narrow(), Rule { ports: Some((1, 65535)), ..wide() }],
            vec![narrow(), Rule { lifetime: Lifetime::Until(NOW + 60), ..wide() }],
            vec![narrow(), Rule { lifetime: Lifetime::Boot("x".into()), ..wide() }],
            vec![narrow(), Rule { app: Some("app:y".into()), ..wide() }],
            // Not the user's own.
            vec![Rule { origin: Origin::Factory, ..narrow() }, wide()],
            vec![Rule { origin: Origin::System, ..narrow() }, wide()],
        ] {
            assert_eq!(found(rules.clone()), [], "{rules:#?}");
        }
    }

    #[test]
    fn exceptions_to_block_lists_stay() {
        let narrow = Rule { remote: domain("example.org"), ..app(allow()) };
        let port = Rule { ports: Some((443, 443)), ..app(allow()) };
        let mut state = state([narrow, port, app(allow())]);
        assert_eq!(check(&state, NOW).len(), 2);
        // Also if the list is off at the moment.
        state.lists = vec![ListInfo::default()];
        let ids: Vec<u64> = check(&state, NOW).iter().map(|one| one.id).collect();
        assert_eq!(ids, [2]);
    }

    #[test]
    fn old_and_homeless_rules() {
        let old = NOW - (UNUSED_DAYS + 1) * 86400;
        let long = Rule { created: old, ..app(deny()) };
        assert_eq!(found([long.clone()]), [(1, Reason::Unused)]);
        assert!(!Reason::Unused.removable());
        assert_eq!(found([Rule { last_used: NOW, ..long.clone() }]), []);
        assert_eq!(found([Rule { enabled: false, ..long.clone() }]), []);
        assert_eq!(found([Rule { created: 0, ..long }]), []);
        let gone = Rule { profile: Some("Gone".into()), ..allow() };
        assert_eq!(found([gone, allow()]), [(1, Reason::NoProfile)]);
    }

    /// SplitMix64.
    struct Dice(u64);

    impl Dice {
        fn below(&mut self, end: usize) -> usize {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut value = self.0;
            value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            ((value ^ (value >> 31)) % end as u64) as usize
        }
        fn one<T: Clone>(&mut self, all: &[T]) -> T {
            all[self.below(all.len())].clone()
        }
        /// Mostly nothing, as in real rules.
        fn maybe<T: Clone>(&mut self, all: &[T]) -> Option<T> {
            (self.below(4) == 0).then(|| self.one(all))
        }
        fn some<T: Clone>(&mut self, all: &[T]) -> Vec<T> {
            (0..=self.below(5) / 2).map(|_| self.one(all)).collect()
        }
    }

    const NAMES: &[&str] =
        &["org", "a.org", "b.org", "x.a.org", "y.a.org", "z.x.a.org", "xa.org", "c.net"];
    const ADDRESSES: &[&str] = &[
        "10.0.0.1",
        "10.0.0.2",
        "192.168.1.5",
        "93.184.216.34",
        "93.184.216.35",
        "224.0.0.251",
        "255.255.255.255",
        "127.0.0.1",
        "fe80::1",
        "2001:db8::1",
        "::ffff:10.0.0.1",
    ];
    const RANGES: &[&str] = &[
        "10.0.0.0/8",
        "10.0.0.1",
        "10.0.0.1-10.0.0.2",
        "93.184.216.0/24",
        "93.184.216.34",
        "224.0.0.251",
        "255.255.255.255",
        "192.0.0.0/2",
        "0.0.0.0/0",
        "fe80::1",
        "::/0",
    ];

    fn any_rule(dice: &mut Dice, id: u64) -> Rule {
        let names =
            |dice: &mut Dice| dice.some(NAMES).iter().map(|name| name.to_string()).collect();
        let remote = match dice.below(12) {
            0..=3 => Remote::Any,
            4..=6 => Remote::Domains(names(dice)),
            7 | 8 => Remote::Hosts(names(dice)),
            9 => {
                let ranges = dice.some(RANGES);
                Remote::Addresses(ranges.iter().map(|range| range.parse().unwrap()).collect())
            }
            10 => Remote::LocalNetwork,
            _ => dice.one(&[Remote::Multicast, Remote::Broadcast]),
        };
        let lifetimes = [Lifetime::Process { pid: 1, started: 1 }, Lifetime::Until(NOW + 9)];
        use Origin::{Alert, Factory, System, User};
        Rule {
            id,
            enabled: dice.below(12) > 0,
            action: dice.one(&[
                Action::Allow,
                Action::Allow,
                Action::Allow,
                Action::Deny,
                Action::Deny,
                Action::Ask,
            ]),
            direction: dice.maybe(&[Direction::In, Direction::Out]),
            app: dice.maybe(&["app:x", "app:y"]).map(Into::into),
            process: dice.maybe(&["/bin/x", "/bin/y"]).map(Into::into),
            user: dice.maybe(&[0, 1000]),
            remote,
            protocol: dice.maybe(&[Protocol::Tcp, Protocol::Udp]),
            ports: dice.maybe(&[(443, 443), (1, 443), (80, 90), (0, 65535)]),
            profile: dice.maybe(&["Home", "Work", "Gone"]).map(Into::into),
            lifetime: if dice.below(8) == 0 { dice.one(&lifetimes) } else { Lifetime::Forever },
            priority: dice.below(8) == 0,
            created: NOW - dice.below(200) as i64 * 86400,
            origin: dice.one(&[User, User, User, User, Alert, Factory, System]),
            ..Rule::default()
        }
    }

    fn any_connection(dice: &mut Dice) -> Connection {
        Connection {
            app: dice.one(&["app:x", "app:y", "app:z"]).into(),
            process: dice.one(&["/bin/x", "/bin/y"]).into(),
            pid: dice.one(&[1, 2]),
            user: dice.one(&[0, 1000]),
            direction: dice.one(&[Direction::In, Direction::Out]),
            host: (dice.below(4) > 0).then(|| dice.one(NAMES).into()),
            address: dice.one(ADDRESSES).parse().unwrap(),
            port: dice.one(&[22, 80, 85, 443, 65535]),
            protocol: dice.one(&[Protocol::Tcp, Protocol::Udp, Protocol::Icmp]),
        }
    }

    /// Whatever is removed of what could go, and in whichever order: nothing is decided
    /// differently. Also the ranks that `check` expects are right.
    #[test]
    fn removing_changes_no_decision() {
        let mut dice = Dice(7);
        let (mut all, mut wins) = (0, 0);
        for round in 0..1500 {
            let count = 2 + dice.below(14);
            let mut ids: Vec<u64> = (1..=count as u64).collect();
            for at in 0..count {
                ids.swap(at, dice.below(count));
            }
            let mut before = state([]);
            before.rules = ids.iter().map(|id| any_rule(&mut dice, *id)).collect();
            before.profiles.push(Profile { name: "Work".into(), ..Profile::default() });
            let listed = [NAMES, RANGES].concat();
            let list = Blocklist::parse(
                &dice.some(&listed).join("\n"),
                dice.one(&[Names::Hosts, Names::Domains]),
            );
            let lists = [ActiveList { id: 1, list: &list }];
            let lists = if round % 2 == 0 { &lists[..] } else { &[] };
            before.lists = lists.iter().map(|_| ListInfo::default()).collect();

            let found = check(&before, NOW);
            let gone: Vec<u64> =
                found.iter().filter(|one| one.reason.removable()).map(|one| one.id).collect();
            for one in &found {
                let Reason::Redundant { by } = one.reason else { continue };
                assert!(!gone.contains(&by), "{by} has to stay");
            }
            // All of them, and some of them one after the other, asking again each time.
            let mut without = before.clone();
            without.rules.retain(|rule| !gone.contains(&rule.id));
            let mut some = before.clone();
            for _ in 0..gone.len() {
                let id = dice.one(&gone);
                if some.rules.iter().any(|rule| rule.id == id) {
                    assert!(removable(&some, id), "{id} of {:#?}", before.rules);
                    some.rules.retain(|rule| rule.id != id);
                }
            }
            all += gone.len();
            for _ in 0..80 {
                let connection = any_connection(&mut dice);
                for profile in [None, Some("Home"), Some("Work")] {
                    let decide =
                        |state: &State| evaluate(&connection, &state.rules, lists, profile);
                    let was = decide(&before);
                    wins += usize::from(matches!(was,
                        Some((_, crate::rules::Source::Rule(id))) if gone.contains(&id)));
                    for after in [&without, &some] {
                        assert_eq!(
                            was.map(|(action, _)| action),
                            decide(after).map(|(action, _)| action),
                            "{connection:?} {profile:?} without {gone:?} of {:#?}",
                            before.rules
                        );
                    }
                    for rule in before.rules.iter().filter(|r| r.matches(&connection, profile)) {
                        let (low, high) = ranks(rule).unwrap();
                        assert!((low..=high).contains(&rule.rank(&connection)), "{rule:?}");
                    }
                }
            }
        }
        // It did find some, and they did decide something.
        assert!(all > 500 && wins > 500, "{all} rules, {wins} decisions");
    }

    #[test]
    fn many_rules_are_quick() {
        let mut dice = Dice(1);
        let state = state((0..2000).map(|_| any_rule(&mut dice, 0)));
        let start = std::time::Instant::now();
        let found = check(&state, NOW);
        assert!(!found.is_empty());
        eprintln!("{} of 2000 in {:?}", found.len(), start.elapsed());
        // Also without optimization, on a busy computer.
        assert!(start.elapsed().as_secs() < 20);
    }
}
