//! Everything that a user decided, in one file: to keep it, or to take it to another
//! computer. What is temporary, what comes with the program or from the configuration of
//! the system, and the history are not part of it.

use crate::blocklist::check_url;
use crate::dns::DnsSettings;
use crate::limits::{self, Limit};
use crate::protocol::{ListInfo, ListKind, Profile, Settings, State};
use crate::rules::{Lifetime, Rule};
use crate::tr;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// One more when an older program would not understand what is in it, also for a new field
/// of a rule, a list, a profile or the settings: those refuse what they do not know.
pub const VERSION: u32 = 2;

/// The name of the field with the version, by which a backup is recognized.
const MARK: &str = "linux-snitch-backup";

/// Of a request, in bytes. It has to fit into one that the service reads.
const LARGEST: usize = 4 * 1024 * 1024 - 1024;
const MOST_RULES: usize = 10_000;
/// Each of them is a download.
const MOST_LISTS: usize = 100;
const MOST_PROFILES: usize = 100;
const FIRST_OWN_RULE: u64 = 1000;

/// A part that is `None` was not in the file, so restoring leaves it alone.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Backup {
    #[serde(rename = "linux-snitch-backup")]
    pub version: u32,
    /// Seconds since 1970, or 0 if nobody knows.
    pub created: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<Rule>>,
    /// Without what is in them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lists: Option<Vec<ListInfo>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profiles: Option<Vec<Profile>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settings: Option<Settings>,
    /// Without what was used of them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limits: Option<Vec<Limit>>,
    /// The active one. It counts together with the settings.
    pub profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsSettings>,
}

/// What restoring changes, as the service has it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Present {
    /// Only those of the user.
    pub rules: Vec<Rule>,
    pub lists: Vec<ListInfo>,
    pub profiles: Vec<Profile>,
    pub profile: Option<String>,
    pub settings: Settings,
    pub limits: Vec<Limit>,
    pub dns: DnsSettings,
}

/// Does it stay when programs end and the computer restarts?
fn lasts(rule: &Rule) -> bool {
    !matches!(rule.lifetime, Lifetime::Process { .. } | Lifetime::Boot(_))
}

fn belongs(rule: &Rule, now: i64) -> bool {
    let over = matches!(rule.lifetime, Lifetime::Until(end) if end <= now);
    rule.editable() && lasts(rule) && !over
}

/// The same for rules of which [`Rule::same_scope`] is true.
fn scope(rule: &Rule) -> String {
    let Rule { direction, app, process, user, remote, protocol, ports, profile, .. } = rule;
    format!("{:?}", (direction, app, process, user, remote, protocol, ports, profile))
}

impl Backup {
    pub fn of(state: &State, now: i64) -> Self {
        let list = |list: &ListInfo| ListInfo {
            id: 0,
            size: 0,
            updated: 0,
            problem: None,
            allowing: 0,
            skipped: BTreeMap::new(),
            ..list.clone()
        };
        Self {
            version: VERSION,
            created: now,
            rules: Some(state.rules.iter().filter(|rule| belongs(rule, now)).cloned().collect()),
            lists: Some(state.lists.iter().map(list).collect()),
            profiles: Some(state.profiles.clone()),
            settings: Some(state.settings.clone()),
            limits: Some(
                state.limits.iter().map(|one| Limit { id: 0, ..one.limit.clone() }).collect(),
            ),
            profile: state.profile.clone(),
            dns: Some(state.dns.clone()),
        }
    }

    /// From the text of a file, which may also be one of `snitchctl rules export`. Says
    /// what is wrong in the language of the user.
    pub fn read(text: &[u8], now: i64) -> Result<Self, String> {
        let broken =
            |problem: serde_json::Error| tr!("backup-broken", problem = problem.to_string());
        let value: Value = serde_json::from_slice(text).map_err(|problem| {
            // Cut off, or something else from the start?
            let ours = text.windows(MARK.len()).any(|part| part == MARK.as_bytes());
            if ours { broken(problem) } else { tr!("backup-other") }
        })?;
        let mut backup = match value {
            // Without an action it would deny everything.
            Value::Array(rules) if rules.iter().all(|rule| rule.get("action").is_some()) => {
                let rules = serde_json::from_value(Value::Array(rules)).map_err(broken)?;
                Self { version: VERSION, rules: Some(rules), ..Self::default() }
            }
            value => {
                let version = value.get(MARK).and_then(Value::as_u64);
                let version = version.ok_or_else(|| tr!("backup-other"))?;
                if version > VERSION.into() {
                    return Err(tr!("backup-newer"));
                }
                serde_json::from_value(value).map_err(broken)?
            }
        };
        if let Some(rules) = &mut backup.rules {
            rules.retain(|rule| belongs(rule, now));
        }
        backup.text()?;
        Ok(backup)
    }

    /// For a file. Fails if it is so large that it could not be restored.
    pub fn text(&self) -> Result<Vec<u8>, String> {
        let length = serde_json::to_vec(self).map_err(|problem| problem.to_string())?.len();
        if length > LARGEST || !self.fits() {
            return Err(tr!("backup-too-large"));
        }
        let mut text = serde_json::to_vec_pretty(self).map_err(|problem| problem.to_string())?;
        text.push(b'\n');
        Ok(text)
    }

    fn fits(&self) -> bool {
        self.rules.as_ref().is_none_or(|rules| rules.len() <= MOST_RULES)
            && self.lists.as_ref().is_none_or(|lists| lists.len() <= MOST_LISTS)
            && self.profiles.as_ref().is_none_or(|profiles| profiles.len() <= MOST_PROFILES)
            && self.limits.as_ref().is_none_or(|limits| limits.len() <= limits::MOST)
    }

    pub fn load(mut file: impl Read, now: i64) -> Result<Self, String> {
        // With spaces between everything it is longer than as a request.
        let most = LARGEST * 4;
        let mut text = Vec::new();
        let read = file.by_ref().take(most as u64 + 1).read_to_end(&mut text);
        read.map_err(|problem| problem.to_string())?;
        if text.len() > most {
            return Err(tr!("backup-too-large"));
        }
        Self::read(&text, now)
    }

    /// Only for the eyes of this user, and in one step: a full disk leaves an older backup
    /// of this name as it was.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let text = self.text()?;
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let new = path.with_file_name(format!(".{name}.{}", std::process::id()));
        let write = || {
            let mut file =
                std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new)?;
            let written = file
                .write_all(&text)
                .and_then(|()| file.sync_all())
                .and_then(|()| std::fs::rename(&new, path));
            if written.is_err() {
                let _ = std::fs::remove_file(&new);
            }
            written
        };
        write().map_err(|problem: std::io::Error| problem.to_string())
    }

    /// `24 rules, 3 block lists, 2 profiles, settings`
    pub fn summary(&self) -> String {
        let count = |key, count: Option<usize>| count.map(|count| tr!(key, count = count));
        let of_kind = |kind| {
            self.lists.as_ref().map(|all| all.iter().filter(|list| list.kind == kind).count())
        };
        let parts = [
            count("backup-rules", self.rules.as_ref().map(Vec::len)),
            count("backup-lists", of_kind(ListKind::Blocklist)),
            count("backup-groups", of_kind(ListKind::Rules).filter(|count| *count > 0)),
            count("backup-profiles", self.profiles.as_ref().map(Vec::len)),
            count("backup-limits", self.limits.as_ref().map(Vec::len).filter(|count| *count > 0)),
            self.settings.as_ref().map(|_| tr!("backup-settings")),
            self.dns.as_ref().filter(|dns| dns.on).map(|_| tr!("backup-dns")),
        ];
        let parts: Vec<String> = parts.into_iter().flatten().collect();
        if parts.is_empty() {
            return tr!("backup-empty");
        }
        parts.join(&format!("{} ", tr!("manage-comma")))
    }

    /// What is there afterwards, or why nothing changes. Adding leaves all that is there as
    /// it is. Replacing removes it first, but for temporary rules, which no backup could
    /// bring back, and for lists that are `fixed` by the configuration of the system.
    pub fn restore(
        self,
        mut here: Present,
        replace: bool,
        now: i64,
        fixed: impl Fn(&ListInfo) -> bool,
    ) -> Result<Present> {
        ensure!(self.version <= VERSION, "the backup is from a newer version");
        ensure!(self.fits(), "the backup is too large");
        if let Some(profiles) = self.profiles {
            restore_profiles(profiles, &mut here, replace)?;
        }
        if replace && let Some(settings) = self.settings {
            here.settings = settings;
            here.profile = self.profile;
        }
        if replace && let Some(mut dns) = self.dns {
            dns.check()?;
            here.dns = dns;
        }
        let names: HashSet<&str> = here.profiles.iter().map(|one| one.name.as_str()).collect();
        here.profile = here.profile.filter(|name| names.contains(name.as_str()));
        let known = |rule: &Rule| rule.profile.as_deref().is_none_or(|name| names.contains(name));
        here.rules.retain(known);
        if let Some(rules) = self.rules {
            if replace {
                here.rules.retain(|rule| !lasts(rule));
            }
            // A temporary rule does not stand in for one that stays.
            let lasting = here.rules.iter().filter(|rule| lasts(rule));
            let mut scopes: HashSet<String> = lasting.map(scope).collect();
            let highest = here.rules.iter().map(|rule| rule.id + 1).max();
            let mut next = highest.unwrap_or(0).max(FIRST_OWN_RULE);
            for (at, mut rule) in rules.into_iter().enumerate() {
                if !belongs(&rule, now) {
                    continue;
                }
                rule.check().with_context(|| format!("rule {}", at + 1))?;
                let name = rule.profile.as_deref().unwrap_or_default();
                ensure!(known(&rule), "rule {}: there is no profile “{name}”", at + 1);
                if scopes.insert(scope(&rule)) {
                    rule.id = next;
                    next += 1;
                    here.rules.push(rule);
                }
            }
        }
        if let Some(lists) = self.lists {
            restore_lists(lists, &mut here.lists, replace, fixed)?;
        }
        if let Some(limits) = self.limits {
            restore_limits(limits, &mut here.limits, replace)?;
        }
        Ok(here)
    }
}

fn restore_profiles(profiles: Vec<Profile>, here: &mut Present, replace: bool) -> Result<()> {
    if replace {
        here.profiles.clear();
    }
    for mut profile in profiles {
        profile.name = profile.name.trim().to_owned();
        ensure!(!profile.name.is_empty(), "a profile needs a name");
        if here.profiles.iter().any(|one| one.name == profile.name) {
            continue;
        }
        // A network belongs to one profile.
        let taken = |id: &str| here.profiles.iter().flat_map(|p| &p.networks).any(|n| n.id == id);
        profile.networks.retain(|network| !taken(&network.id));
        here.profiles.push(profile);
    }
    Ok(())
}

/// One that is there already keeps its number, as its content is stored under that.
fn restore_lists(
    lists: Vec<ListInfo>,
    here: &mut Vec<ListInfo>,
    replace: bool,
    fixed: impl Fn(&ListInfo) -> bool,
) -> Result<()> {
    // Above those that go: one of them may still be downloading.
    let mut next = here.iter().map(|list| list.id).max().unwrap_or(0) + 1;
    let mut new: Vec<ListInfo> = Vec::new();
    for mut list in lists {
        check_url(&list.url).with_context(|| format!("list “{}”", list.name))?;
        list.hours = list.hours.min(24 * 30);
        let known = here.iter().find(|one| one.url == list.url && one.kind == list.kind);
        if new.iter().any(|one| one.url == list.url) || (known.is_some() && !replace) {
            continue;
        }
        if let Some(known) = known {
            (list.id, list.size, list.updated) = (known.id, known.size, known.updated);
            list.allowing = known.allowing;
            list.problem.clone_from(&known.problem);
            list.skipped.clone_from(&known.skipped);
        } else {
            (list.id, list.size, list.updated, list.problem) = (next, 0, 0, None);
            (list.allowing, list.skipped) = (0, BTreeMap::new());
            next += 1;
        }
        new.push(list);
    }
    if replace {
        here.retain(|list| fixed(list) && !new.iter().any(|one| one.url == list.url));
    }
    here.append(&mut new);
    Ok(())
}

/// One that is there already keeps its number, and with it what was used.
fn restore_limits(limits: Vec<Limit>, here: &mut Vec<Limit>, replace: bool) -> Result<()> {
    let mut next = here.iter().map(|limit| limit.id).max().unwrap_or(0) + 1;
    let mut before = here.clone();
    if replace {
        here.clear();
    }
    for (at, mut limit) in limits.into_iter().enumerate() {
        limit.check().with_context(|| format!("limit {}", at + 1))?;
        let known = before
            .iter()
            .position(|one| one.same_count(&limit) && one.action == limit.action)
            .map(|at| before.swap_remove(at).id);
        if known.is_some() && !replace {
            continue;
        }
        limit.id = known.unwrap_or(next);
        next += u64::from(known.is_none());
        here.push(limit);
    }
    ensure!(here.len() <= limits::MOST, "there are too many limits");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocklist::Names;
    use crate::limits::{Every, Reached, Usage};
    use crate::protocol::{Mode, Network};
    use crate::rules::{Action, Origin, Remote};
    use std::os::unix::fs::PermissionsExt;

    const NOW: i64 = 1_790_000_000;

    fn rule(id: u64, app: &str) -> Rule {
        Rule { id, app: Some(app.into()), created: 5, ..Rule::default() }
    }

    fn list(id: u64, name: &str) -> ListInfo {
        ListInfo {
            id,
            name: name.into(),
            url: format!("https://example.org/{name}"),
            enabled: true,
            hours: 24,
            size: 70,
            updated: 9,
            ..ListInfo::default()
        }
    }

    fn profile(name: &str, network: &str) -> Profile {
        let network = Network { id: network.into(), name: "a network".into() };
        Profile { name: name.into(), mode: Some(Mode::Alert), networks: vec![network] }
    }

    fn present() -> Present {
        Present {
            rules: vec![
                rule(1003, "a"),
                Rule { profile: Some("Work".into()), ..rule(1004, "b") },
                Rule { lifetime: Lifetime::Boot("x".into()), ..rule(1005, "c") },
            ],
            lists: vec![list(1, "one"), list(4, "two")],
            profiles: vec![profile("Work", "02:01")],
            profile: Some("Work".into()),
            settings: Settings { keep_days: 7, ..Settings::default() },
            limits: vec![limit(3, Some("a"), 5)],
            dns: DnsSettings { on: true, ..DnsSettings::suggested() },
        }
    }

    fn limit(id: u64, app: Option<&str>, bytes: u64) -> Limit {
        Limit { id, app: app.map(Into::into), bytes, ..Limit::default() }
    }

    fn backup(present: &Present) -> Backup {
        let Present { rules, lists, profiles, profile, settings, limits, dns } = present.clone();
        let limits = limits.into_iter().map(|limit| Usage { limit, used: 9, ..Usage::default() });
        let limits = limits.collect();
        let rest = State::default();
        let state = State { rules, lists, profiles, profile, settings, limits, dns, ..rest };
        Backup::of(&state, NOW)
    }

    fn apps(present: &Present) -> Vec<(u64, &str)> {
        present.rules.iter().map(|rule| (rule.id, rule.app.as_deref().unwrap_or(""))).collect()
    }

    fn restore(backup: &Backup, here: &Present, replace: bool) -> Result<Present> {
        backup.clone().restore(here.clone(), replace, NOW, |_| false)
    }

    #[test]
    fn groups_of_rules_are_lists_too() {
        let group = ListInfo {
            id: 3,
            name: "Group".into(),
            url: "https://example.org/a.lsrules".into(),
            kind: ListKind::Rules,
            may_allow: true,
            size: 8,
            allowing: 1,
            ..ListInfo::default()
        };
        let state = State { lists: vec![group.clone()], ..State::default() };
        let backup = Backup::of(&state, 0);
        assert!(backup.summary().contains("1 group of rules"), "{}", backup.summary());
        let fresh = backup.clone().restore(Present::default(), true, 0, |_| false).unwrap();
        let found = &fresh.lists[0];
        assert!(found.kind == ListKind::Rules && found.may_allow && found.size == 0);
        // What is known about the same one stays.
        let here = Present { lists: vec![group.clone()], ..Present::default() };
        assert_eq!(backup.restore(here, true, 0, |_| false).unwrap().lists, [group]);
    }

    #[test]
    fn comes_back_as_it_was() {
        let before = present();
        let backup = backup(&before);
        let read = Backup::read(&backup.text().unwrap(), NOW).unwrap();
        assert_eq!(read, backup);
        // On a new computer. The temporary rule is not there.
        let new = restore(&read, &Present::default(), true).unwrap();
        assert_eq!(apps(&new), [(1000, "a"), (1001, "b")]);
        assert_eq!((&new.profiles, &new.profile), (&before.profiles, &before.profile));
        assert_eq!(new.settings, before.settings);
        assert_eq!((new.lists[1].id, new.lists[1].size), (2, 0));
        assert_eq!(new.lists[1].url, before.lists[1].url);
        // And as an undo of a change, with it.
        let other = Backup { rules: Some(vec![rule(0, "z")]), ..backup.clone() };
        let changed = restore(&other, &before, true).unwrap();
        assert_eq!(apps(&changed), [(1005, "c"), (1006, "z")]);
        let undone = restore(&backup, &changed, true).unwrap();
        assert_eq!(apps(&undone), [(1005, "c"), (1006, "a"), (1007, "b")]);
        assert_eq!(undone.lists, before.lists);
    }

    #[test]
    fn only_lasting_rules_of_the_user() {
        let mut state = State::default();
        let with = |id, origin, lifetime| Rule { origin, lifetime, ..rule(id, &id.to_string()) };
        state.rules = vec![
            with(1, Origin::Factory, Lifetime::Forever),
            with(2, Origin::System, Lifetime::Forever),
            with(3, Origin::Alert, Lifetime::Forever),
            with(4, Origin::User, Lifetime::Process { pid: 1, started: 1 }),
            with(5, Origin::User, Lifetime::Boot("x".into())),
            with(6, Origin::User, Lifetime::Until(NOW)),
            with(7, Origin::User, Lifetime::Until(NOW + 1)),
        ];
        let saved = Backup::of(&state, NOW).rules.unwrap();
        assert_eq!(saved.iter().map(|rule| rule.id).collect::<Vec<_>>(), [3, 7]);
        // The same if someone wrote them into the file, and when time has passed.
        let wrong = Backup { rules: Some(state.rules.clone()), ..Backup::default() };
        let text = serde_json::to_vec(&wrong).unwrap();
        assert_eq!(Backup::read(&text, NOW + 1).unwrap().rules.unwrap().len(), 1);
        let new = restore(&wrong, &Present::default(), false).unwrap();
        assert_eq!(apps(&new), [(1000, "3"), (1001, "7")]);
        assert_eq!(new.rules[0].origin, Origin::Alert);
    }

    #[test]
    fn adding_changes_nothing_that_is_there() {
        let here = present();
        let mut backup = backup(&here);
        backup.settings = Some(Settings { mode: Mode::SilentDeny, ..Settings::default() });
        backup.profile = Some("New".into());
        backup.profiles = Some(vec![
            Profile { mode: None, ..profile("Work", "02:09") },
            profile("New", "02:01"),
            profile("New", "02:02"),
        ]);
        backup.lists = Some(vec![
            ListInfo { names: Names::Hosts, ..list(0, "one") },
            list(0, "three"),
            list(0, "three"),
        ]);
        backup.rules = Some(vec![
            Rule { action: Action::Allow, ..rule(0, "a") },
            Rule { profile: Some("New".into()), ..rule(0, "a") },
            rule(0, "c"),
            rule(0, "d"),
            rule(0, "d"),
        ]);
        let new = restore(&backup, &here, false).unwrap();
        assert_eq!(new.rules[..3], here.rules);
        // The one about `c` that was there ends with the next restart.
        assert_eq!(apps(&new)[3..], [(1006, "a"), (1007, "c"), (1008, "d")]);
        assert_eq!(new.lists[..2], here.lists);
        assert_eq!((new.lists.len(), new.lists[2].id), (3, 5));
        assert_eq!(new.profiles[0], here.profiles[0]);
        assert_eq!((new.profiles.len(), new.profiles[1].networks.len()), (2, 0));
        assert_eq!((new.settings, new.profile), (here.settings, here.profile));
    }

    #[test]
    fn limits_keep_their_numbers() {
        let here = present();
        let daily = Limit { period: Every::Day, ..limit(0, Some("a"), 7) };
        let block = Limit { action: Reached::Block, ..limit(0, Some("a"), 9) };
        let limits = vec![limit(0, Some("a"), 8), daily, block];
        let backup = Backup { limits: Some(limits), ..Backup::default() };
        let found = |present: &Present| -> Vec<(u64, u64)> {
            present.limits.iter().map(|limit| (limit.id, limit.bytes)).collect()
        };
        assert_eq!(found(&restore(&backup, &here, false).unwrap()), [(3, 5), (4, 7), (5, 9)]);
        let new = restore(&backup, &here, true).unwrap();
        assert_eq!(found(&new), [(3, 8), (4, 7), (5, 9)]);
        assert!(backup.summary().contains("3 data limits"), "{}", backup.summary());
        // A file from before there were limits.
        let old = Backup::read(br#"{"linux-snitch-backup": 1, "rules": []}"#, NOW).unwrap();
        assert_eq!(restore(&old, &new, true).unwrap().limits, new.limits);
        let wrong = Backup { limits: Some(vec![limit(0, None, 0)]), ..Backup::default() };
        assert!(restore(&wrong, &here, false).is_err());
    }

    #[test]
    fn replacing_leaves_what_is_not_in_the_file() {
        let here = present();
        let rules = Backup { rules: Some(vec![rule(0, "z")]), ..Backup::default() };
        let new = restore(&rules, &here, true).unwrap();
        assert_eq!(apps(&new), [(1005, "c"), (1006, "z")]);
        let same = |new: &Present| {
            (&new.lists, &new.profiles) == (&here.lists, &here.profiles)
                && (&new.settings, &new.profile) == (&here.settings, &here.profile)
        };
        assert!(same(&new));
        // A rule is nothing without its profile.
        let profiles = Backup { profiles: Some(vec![]), ..Backup::default() };
        let new = restore(&profiles, &here, true).unwrap();
        assert_eq!((apps(&new), &new.profile), (vec![(1003, "a"), (1005, "c")], &None));
        // Lists of the configuration stay, and one that is there is not loaded again.
        let lists = vec![ListInfo { enabled: false, ..list(0, "two") }, list(0, "new")];
        let lists = Backup { lists: Some(lists), ..Backup::default() };
        let new = lists.restore(here, true, NOW, |list| list.name == "one").unwrap();
        let found: Vec<_> = new.lists.iter().map(|list| (list.id, list.size)).collect();
        assert_eq!(found, [(1, 70), (4, 70), (5, 0)]);
        assert!(!new.lists[1].enabled);
    }

    #[test]
    fn one_mistake_and_nothing_changes() {
        let good = backup(&present());
        let hosts = |name: &str| Remote::Hosts(vec![name.into()]);
        let with = |rule: Rule| Backup { rules: Some(vec![rule]), ..good.clone() };
        let http = ListInfo { url: "http://example.org".into(), ..ListInfo::default() };
        let many = vec![Rule::default(); MOST_RULES + 1];
        for wrong in [
            with(Rule { ports: Some((9, 1)), ..rule(0, "x") }),
            with(Rule { remote: hosts("1.2.3.4"), ..rule(0, "x") }),
            with(Rule { remote: Remote::Domains(vec![]), ..rule(0, "x") }),
            with(Rule { profile: Some("Nowhere".into()), ..rule(0, "x") }),
            Backup { lists: Some(vec![http]), ..good.clone() },
            Backup { profiles: Some(vec![Profile::default()]), ..good.clone() },
            Backup { version: VERSION + 1, ..good.clone() },
            Backup { rules: Some(many), ..good.clone() },
        ] {
            assert!(restore(&wrong, &present(), false).is_err(), "{wrong:?}");
            assert!(restore(&wrong, &present(), true).is_err(), "{wrong:?}");
        }
        let new =
            restore(&with(Rule { remote: hosts("A.org."), ..rule(0, "x") }), &present(), true);
        assert_eq!(new.unwrap().rules[1].remote, hosts("a.org"));
    }

    #[test]
    fn files_of_other_times_and_programs() {
        let read = |text: &str| Backup::read(text.as_bytes(), NOW);
        let old = read(r#"{"linux-snitch-backup": 1, "rules": [{"action": "allow"}]}"#).unwrap();
        assert_eq!((old.rules.unwrap().len(), old.lists, old.settings), (1, None, None));
        let newer = read(r#"{"linux-snitch-backup": 9, "surprise": true}"#);
        assert_eq!(newer, Err(tr!("backup-newer")));
        for other in ["", "hello", "{}", "7", "[{}]", r#"{"rules": []}"#, r#"["a"]"#, "\u{0}"] {
            assert_eq!(read(other), Err(tr!("backup-other")), "{other}");
        }
        for broken in [
            r#"{"linux-snitch-backup": 1, "rules": [{"action""#,
            r#"{"linux-snitch-backup": 1, "surprise": true}"#,
            r#"{"linux-snitch-backup": 1, "rules": [{"acton": "deny"}]}"#,
            r#"[{"action": "maybe"}]"#,
        ] {
            let problem = read(broken).unwrap_err();
            assert!(problem.starts_with("The file is damaged"), "{problem}");
        }
        // As `snitchctl rules export` writes it.
        let rules = serde_json::to_string_pretty(&present().rules).unwrap();
        let export = read(&rules).unwrap();
        assert_eq!((export.rules.unwrap().len(), export.lists), (2, None));
        let many = vec![Rule::default(); MOST_RULES + 1];
        let many = serde_json::to_string(&many).unwrap();
        assert_eq!(read(&many), Err(tr!("backup-too-large")));
        assert!(Backup::load(std::io::repeat(b' '), NOW).is_err());
    }

    #[test]
    fn a_file_is_private() {
        let folder = std::env::temp_dir().join(format!("snitch-backup-{}", std::process::id()));
        std::fs::create_dir(&folder).unwrap();
        let file = folder.join("backup.json");
        std::fs::write(&file, "older, and for everyone").unwrap();
        let backup = backup(&present());
        backup.save(&file).unwrap();
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        let read = Backup::load(std::fs::File::open(&file).unwrap(), NOW).unwrap();
        assert_eq!(read, backup);
        assert!(backup.save(&folder.join("nowhere/backup.json")).is_err());
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 1);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn says_what_is_in_it() {
        let backup = backup(&present());
        let all = "2 rules, 2 block lists, 1 profile, 1 data limit, settings, encrypted DNS";
        assert_eq!(backup.summary(), all);
        assert_eq!(Backup::default().summary(), "nothing");
        // Replacing would remove them, so it has to be said.
        let none = Backup { rules: Some(vec![]), ..Backup::default() };
        assert_eq!(none.summary(), "no rules");
    }

    #[test]
    fn a_scope_is_the_same_as_for_rules() {
        let rules = [
            rule(1, "a"),
            Rule { action: Action::Allow, priority: true, ..rule(2, "a") },
            rule(3, "b"),
            Rule { ports: Some((1, 2)), ..rule(4, "a") },
            Rule { remote: Remote::LocalNetwork, ..rule(5, "a") },
            Rule { user: Some(1), ..rule(6, "a") },
            Rule { process: Some("a".into()), ..rule(7, "a") },
            Rule { profile: Some("a".into()), ..rule(8, "a") },
        ];
        for (a, b) in rules.iter().flat_map(|a| rules.iter().map(move |b| (a, b))) {
            assert_eq!(scope(a) == scope(b), a.same_scope(b), "{a:?} {b:?}");
        }
    }
}
