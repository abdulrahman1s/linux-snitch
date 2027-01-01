//! Which apps connected to the internet for the first time, and when to tell the user: at
//! first not at all, as all of them are new then, and later never one after the other.

use crate::identity::{App, Kind};
use crate::net::{Direction, Zone, zone};
use crate::protocol::Entry;
use crate::rules::Source;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

const DAY: i64 = 86_400;
/// After the service first ran, each app is new.
pub const QUIET: i64 = DAY;
/// An app that starts often starts others as well.
const JOIN: i64 = 10;
/// The least time between two notices.
const PAUSE: i64 = 120;
/// Programs in folders with a random name are a new app each time.
const MOST_KNOWN: usize = 5000;
/// Those that were not seen for the longest time go first, and not one by one.
const KEPT: usize = 4500;
const MOST_WAITING: usize = 20;
/// Rules with lower numbers come with the program. See AGENTS.md.
const FIRST_OTHER_RULE: u64 = 100;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NewApp {
    pub app: App,
    /// The name or address of the first one.
    pub server: String,
    /// The [`Entry`] of that connection.
    pub entry: u64,
    pub time: i64,
}

/// What the user gets to see at once.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Notice {
    /// The oldest first. Not all, if there are very many.
    pub apps: Vec<NewApp>,
    pub count: usize,
    /// Instead: how many apps there were on the first day.
    #[serde(default)]
    pub summary: bool,
}

/// What the service remembers about it, apart from the history, which can be deleted.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Apps {
    /// When the service first ran.
    since: i64,
    /// By the `id` of the app: the day it was last seen.
    known: HashMap<String, i64>,
    /// How many came on the first day, until the user knows.
    early: usize,
    waiting: Vec<NewApp>,
    /// Those that `waiting` has no place for.
    more: usize,
    #[serde(skip)]
    told: i64,
    #[serde(skip)]
    changed: bool,
}

/// Is it about a program that goes out to the internet? What the system itself needs is
/// allowed by rules that come with the program, and is not news.
fn matters(entry: &Entry) -> bool {
    let built_in = matches!(entry.decision, Some((_, Source::Rule(id))) if id < FIRST_OTHER_RULE);
    // Nobody could tell which program an unknown one is.
    let program = !matches!(entry.app.kind, Kind::Kernel | Kind::Unknown);
    program
        && !built_in
        && entry.direction == Direction::Out
        && zone(entry.address) == Zone::Internet
}

impl Apps {
    /// For the first start with it. What is in the history is not new.
    pub fn new<'a>(history: impl IntoIterator<Item = &'a Entry>, now: i64) -> Self {
        let mut apps = Self { since: now, changed: true, ..Self::default() };
        let mut early = HashSet::new();
        for entry in history {
            apps.since = apps.since.min(entry.first);
            let day = apps.known.entry(entry.app.id.clone()).or_default();
            *day = (*day).max(entry.last / DAY);
            if entry.allowed > 0 && matters(entry) {
                early.insert(&entry.app.id);
            }
        }
        if apps.quiet(now) {
            apps.early = early.len();
        }
        apps.make_room();
        apps
    }

    fn quiet(&self, now: i64) -> bool {
        now < self.since + QUIET
    }

    /// A connection was allowed. Returns what there is to tell about it, unless the user
    /// does not want to know or was asked about it.
    pub fn connected(&mut self, entry: &Entry, now: i64, tell: bool) -> Option<NewApp> {
        if !matters(entry) {
            return None;
        }
        let day = now / DAY;
        if let Some(last) = self.known.get_mut(&entry.app.id) {
            self.changed |= *last != day;
            *last = day;
            return None;
        }
        self.changed = true;
        self.make_room();
        self.known.insert(entry.app.id.clone(), day);
        if !tell {
            return None;
        }
        let new =
            NewApp { app: entry.app.clone(), server: entry.server(), entry: entry.id, time: now };
        // If the clock was set back, the first day must not last for years.
        self.since = self.since.min(now);
        if self.quiet(now) {
            self.early += 1;
        } else if self.waiting.len() < MOST_WAITING {
            self.waiting.push(new.clone());
        } else {
            self.more += 1;
        }
        Some(new)
    }

    fn make_room(&mut self) {
        if self.known.len() >= MOST_KNOWN {
            let mut all: Vec<(i64, String)> =
                self.known.drain().map(|(app, day)| (day, app)).collect();
            all.sort_unstable();
            let old = all.len() - KEPT;
            self.known = all.into_iter().skip(old).map(|(day, app)| (app, day)).collect();
        }
    }

    /// What should be shown now. It stays until [`told`](Self::told), as there may be nobody
    /// who can show it.
    pub fn due(&self, now: i64) -> Option<Notice> {
        // Also if the clock was set back.
        let within = |since: i64, time| (0..time).contains(&(now - since));
        if self.quiet(now) || within(self.told, PAUSE) {
            return None;
        }
        if self.early > 0 {
            return Some(Notice { apps: Vec::new(), count: self.early, summary: true });
        }
        let first = self.waiting.first()?;
        (!within(first.time, JOIN)).then(|| Notice {
            apps: self.waiting.clone(),
            count: self.waiting.len() + self.more,
            summary: false,
        })
    }

    pub fn told(&mut self, now: i64) {
        self.told = now;
        if self.early > 0 {
            self.early = 0;
        } else {
            self.waiting.clear();
            self.more = 0;
        }
        self.changed = true;
    }

    /// The user does not want to hear about those so far.
    pub fn drop_waiting(&mut self) {
        self.changed |= self.early > 0 || !self.waiting.is_empty();
        self.early = 0;
        self.more = 0;
        self.waiting.clear();
    }

    /// Since the last call: is there something to save?
    pub fn take_changed(&mut self) -> bool {
        std::mem::take(&mut self.changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Action;

    const NOW: i64 = 1_790_000_000;
    const LATER: i64 = NOW + QUIET;

    fn entry(app: &str) -> Entry {
        let mut entry = crate::demo::entries().remove(0);
        entry.app.id = format!("app:{app}");
        entry.app.name = app.into();
        entry.decision = None;
        (entry.first, entry.last) = (NOW, NOW);
        entry
    }

    fn names(notice: Option<Notice>) -> Vec<String> {
        notice.unwrap_or_default().apps.into_iter().map(|one| one.app.name).collect()
    }

    /// One that has been running for some days.
    fn apps() -> Apps {
        Apps { since: NOW - 3 * QUIET, ..Apps::default() }
    }

    #[test]
    fn the_first_day_is_one_notice() {
        let mut apps = Apps::new([], NOW);
        for name in ["a", "b", "c", "a"] {
            apps.connected(&entry(name), NOW + 5, true);
        }
        assert_eq!(apps.due(LATER - 1), None);
        let summary = apps.due(LATER).unwrap();
        assert_eq!((summary.summary, summary.count), (true, 3));
        apps.told(LATER);
        assert_eq!(apps.due(LATER + 999), None);
        // None of them is new any more, and the next one is.
        assert_eq!(apps.connected(&entry("a"), LATER + 999, true), None);
        assert!(apps.connected(&entry("d"), LATER + 999, true).is_some());
        assert_eq!(names(apps.due(LATER + 999 + JOIN)), ["d"]);
    }

    #[test]
    fn several_are_joined() {
        let mut apps = apps();
        apps.connected(&entry("a"), NOW, true);
        apps.connected(&entry("b"), NOW + 3, true);
        assert_eq!(apps.due(NOW + JOIN - 1), None);
        // It waits for someone who shows it.
        assert_eq!(names(apps.due(NOW + JOIN)), ["a", "b"]);
        apps.connected(&entry("c"), NOW + 500, true);
        assert_eq!(names(apps.due(NOW + 500)), ["a", "b", "c"]);
        apps.told(NOW + 500);
        apps.connected(&entry("d"), NOW + 501, true);
        assert_eq!(apps.due(NOW + 500 + PAUSE - 1), None);
        assert_eq!(names(apps.due(NOW + 500 + PAUSE)), ["d"]);
        // Neither does a clock that was set back hold it for long.
        assert_eq!(names(apps.due(NOW - 50)), ["d"]);
        for at in 0..30 {
            apps.connected(&entry(&at.to_string()), NOW + 502, true);
        }
        let many = apps.due(NOW + 999).unwrap();
        assert_eq!((many.apps.len(), many.count), (MOST_WAITING, 31));
        apps.drop_waiting();
        assert_eq!(apps.due(NOW + 999), None);
    }

    #[test]
    fn what_is_no_news() {
        let mut apps = apps();
        let with = |change: fn(&mut Entry)| {
            let mut entry = entry("a");
            change(&mut entry);
            entry
        };
        let rule = |id| Some((Action::Allow, Source::Rule(id)));
        for other in [
            Entry { decision: rule(10), ..entry("a") },
            with(|entry| entry.direction = Direction::In),
            with(|entry| entry.address = [192, 168, 1, 7].into()),
            with(|entry| entry.app.kind = Kind::Unknown),
        ] {
            assert_eq!(apps.connected(&other, NOW, true), None, "{other:?}");
        }
        // After all that, its first connection to the internet still is.
        assert!(apps.connected(&Entry { decision: rule(1000), ..entry("a") }, NOW, true).is_some());
        // Nor what the user was asked about.
        assert_eq!(apps.connected(&entry("b"), NOW, false), None);
        assert_eq!(apps.connected(&entry("b"), NOW, true), None);
        assert_eq!(names(apps.due(NOW + JOIN)), ["a"]);
    }

    #[test]
    fn apps_of_the_history_are_known() {
        let old = Entry { first: NOW - 30 * DAY, allowed: 1, ..entry("a") };
        let mut apps = Apps::new([&old], NOW);
        assert!(!apps.quiet(NOW));
        assert_eq!(apps.due(NOW), None, "no summary after a month");
        assert_eq!(apps.connected(&entry("a"), NOW, true), None);
        assert!(apps.connected(&entry("b"), NOW, true).is_some());
        // Only since an hour, so it is still the first day.
        let young = Entry { first: NOW - 3600, allowed: 1, ..entry("a") };
        let apps = Apps::new([&young], NOW);
        assert_eq!(apps.due(NOW), None);
        assert_eq!(apps.due(LATER - 3600).unwrap().count, 1);
    }

    #[test]
    fn it_survives_a_restart_and_stays_small() {
        let mut apps = apps();
        apps.connected(&entry("a"), NOW, true);
        assert!(apps.take_changed());
        let text = serde_json::to_string(&apps).unwrap();
        let mut again: Apps = serde_json::from_str(&text).unwrap();
        assert_eq!(names(again.due(NOW + JOIN)), ["a"]);
        assert_eq!(again.connected(&entry("a"), NOW, true), None);
        assert!(!again.take_changed(), "once a day is enough");
        again.connected(&entry("a"), NOW + DAY, true);
        assert!(again.take_changed());

        for at in 0..MOST_KNOWN as i64 {
            again.known.insert(format!("old {at}"), at / 100);
        }
        again.connected(&entry("new"), NOW + DAY, true);
        assert_eq!(again.known.len(), KEPT + 1);
        assert!(again.known.contains_key("app:a") && again.known.contains_key("app:new"));
    }
}
