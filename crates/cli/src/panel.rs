//! One line of JSON that has all that a panel of a desktop shows. Its texts are never
//! translated: they are for programs.

use serde::Serialize;
use snitch_core::exe_icon;
use snitch_core::identity::App;
use snitch_core::limits::Usage;
use snitch_core::net::{Direction, Protocol};
use snitch_core::protocol::{Alert, Counts, Entry, Event, ListKind, Place, State, Traffic};
use snitch_core::rules::{Action, Lifetime, Remote};
use std::collections::{BTreeMap, HashMap, VecDeque};

use crate::args::mode_name;

const APPS: usize = 20;
const DENIALS: usize = 20;
/// The chart: this many bars, of this many seconds.
pub const BARS: i64 = 30;
pub const STEP: i64 = 10;
const DAY: i64 = 24 * 3600;

#[derive(Serialize)]
pub struct Line<'a> {
    pub running: bool,
    version: &'a str,
    /// Bytes per second.
    up: u64,
    down: u64,
    mode: &'static str,
    /// Everything that goes out is allowed until then, in seconds since 1970.
    paused_until: Option<i64>,
    profile: Option<&'a str>,
    profiles: Vec<&'a str>,
    alerts: Vec<Waiting<'a>>,
    apps: Vec<Busy<'a>>,
    /// The last five minutes, the oldest first.
    bars: Vec<Bar<'a>>,
    /// Counts the bars since 1970, to find one again when they moved.
    first_bar: i64,
    denied: Vec<Denial<'a>>,
    /// How many servers were denied in the last 24 hours, of which `denied` has the last ones.
    denied_servers: usize,
    day: Counts,
    /// All of them, in use or not.
    limits: Vec<Limited<'a>>,
    lists: Vec<List<'a>>,
    unconfirmed: usize,
    /// Keys of `locales/`, such as `problem-ebpf`.
    problems: &'a [String],
}

/// A name, or the file of a picture, which the widget can show.
fn icon(app: &App) -> Option<String> {
    let icon = app.icon.as_deref()?;
    Some(exe_icon::resolve(icon).unwrap_or_else(|| "wine".into()))
}

#[derive(Serialize)]
pub struct Waiting<'a> {
    pub id: u64,
    pub app: &'a str,
    icon: Option<String>,
    process: &'a str,
    via: Option<&'a str>,
    direction: Direction,
    pub server: String,
    pub domain: String,
    port: u16,
    protocol: Protocol,
    place: Option<&'a Place>,
    /// Seconds since 1970.
    expires: i64,
}

impl<'a> Waiting<'a> {
    pub fn new(alert: &'a Alert) -> Self {
        let entry = &alert.entry;
        Self {
            id: alert.id,
            app: &entry.app.name,
            icon: icon(&entry.app),
            process: &entry.path,
            via: entry.via.as_deref(),
            direction: entry.direction,
            server: entry.server(),
            domain: entry.domain(),
            port: entry.port,
            protocol: entry.protocol,
            place: entry.place.as_ref(),
            expires: alert.expires,
        }
    }
}

#[derive(Serialize)]
struct Bar<'a> {
    up: u64,
    down: u64,
    /// Sent and received by each app, by its `id`.
    apps: BTreeMap<&'a str, (u64, u64)>,
}

#[derive(Serialize)]
struct List<'a> {
    id: u64,
    name: &'a str,
    enabled: bool,
}

/// A limit of data.
#[derive(Serialize)]
struct Limited<'a> {
    id: u64,
    /// Nothing: all apps together.
    app: Option<&'a str>,
    app_name: Option<&'a str>,
    bytes: u64,
    used: u64,
    period: &'static str,
    /// 0, 80 or 100.
    level: u8,
    enabled: bool,
    /// Without the internet now.
    blocked: bool,
}

impl<'a> Limited<'a> {
    fn new(usage: &'a Usage) -> Self {
        let limit = &usage.limit;
        Self {
            id: limit.id,
            app: limit.app.as_deref(),
            app_name: limit.app_name.as_deref().or(limit.app.as_deref()),
            bytes: limit.bytes,
            used: usage.used,
            period: limit.period.name(),
            level: usage.level(),
            enabled: limit.enabled,
            blocked: usage.blocks(),
        }
    }
}

/// A rule for the whole app that ends by itself.
#[derive(Serialize)]
struct Timer {
    rule: u64,
    action: &'static str,
    /// Seconds since 1970.
    until: i64,
}

#[derive(Serialize)]
struct Busy<'a> {
    id: &'a str,
    name: &'a str,
    icon: Option<String>,
    up: u64,
    down: u64,
    sent: u64,
    received: u64,
    /// In the last five minutes.
    recent: u64,
    timer: Option<Timer>,
}

#[derive(Serialize)]
struct Denial<'a> {
    app: &'a str,
    icon: Option<String>,
    server: String,
    port: u16,
    /// Seconds since 1970.
    time: i64,
    times: u64,
}

/// What each app sent and received.
type Sums = HashMap<String, (u64, u64)>;

/// What is known from the events so far.
#[derive(Default)]
pub struct Panel {
    state: State,
    entries: HashMap<u64, Entry>,
    alerts: Vec<Alert>,
    up: u64,
    down: u64,
    /// By the number of the step since 1970.
    bars: VecDeque<(i64, Sums)>,
    day: Counts,
}

impl Panel {
    pub fn new(entries: Vec<Entry>) -> Self {
        let entries = entries.into_iter().map(|entry| (entry.id, entry)).collect();
        Self { entries, ..Self::default() }
    }

    /// What was before this program started.
    pub fn earlier(&mut self, step: i64, traffic: &Traffic) {
        for (id, (up, down)) in &traffic.totals {
            self.add(step, *id, *up, *down);
        }
    }

    fn add(&mut self, step: i64, entry: u64, up: u64, down: u64) {
        let Some(entry) = self.entries.get(&entry).filter(|_| up + down > 0) else { return };
        if self.bars.back().is_none_or(|(at, _)| *at != step) {
            self.bars.push_back((step, HashMap::new()));
        }
        if let Some((_, apps)) = self.bars.back_mut() {
            let sum = apps.entry(entry.app.id.clone()).or_default();
            sum.0 += up;
            sum.1 += down;
        }
    }

    pub fn take(&mut self, event: Event, now: i64) {
        match event {
            Event::State(state) => self.state = *state,
            Event::Alert(alert) => self.alerts.push(*alert),
            Event::AlertOver(id) => self.alerts.retain(|alert| alert.id != id),
            // Panels do not ask for the log.
            Event::NewApp(_) | Event::Notice(_) | Event::Log(_) => {}
            Event::Forgotten(ids) => self.entries.retain(|id, _| !ids.contains(id)),
            Event::Limit(_) => {}
            Event::Tick { up, down, entries, day, limits } => {
                self.state.set_used(&limits);
                (self.up, self.down, self.day) = (up, down, day);
                self.entries.extend(entries.into_iter().map(|entry| (entry.id, entry)));
                let moving = self.entries.values().filter(|entry| entry.up + entry.down > 0);
                let moving: Vec<_> = moving.map(|one| (one.id, one.up, one.down)).collect();
                for (id, up, down) in moving {
                    self.add(now / STEP, id, up, down);
                }
                // Also those of the future, if the clock was set back.
                let steps = now / STEP - BARS + 1..=now / STEP;
                self.bars.retain(|(step, _)| steps.contains(step));
            }
        }
    }

    fn timer(&self, app: &str) -> Option<Timer> {
        self.state.rules.iter().find_map(|rule| match rule.lifetime {
            Lifetime::Until(until)
                if rule.enabled
                    && rule.remote == Remote::Any
                    && rule.app.as_deref() == Some(app) =>
            {
                Some(Timer { rule: rule.id, action: action_name(rule.action), until })
            }
            _ => None,
        })
    }

    pub fn line(&self, now: i64) -> Line<'_> {
        let mut recent: HashMap<&str, u64> = HashMap::new();
        for (app, (up, down)) in self.bars.iter().flat_map(|(_, apps)| apps) {
            *recent.entry(app).or_default() += up + down;
        }
        let mut apps: HashMap<&str, Busy> = HashMap::new();
        for entry in self.entries.values() {
            let app = apps.entry(&entry.app.id).or_insert_with(|| Busy {
                id: &entry.app.id,
                name: &entry.app.name,
                icon: icon(&entry.app),
                up: 0,
                down: 0,
                sent: 0,
                received: 0,
                recent: recent.get(entry.app.id.as_str()).copied().unwrap_or(0),
                timer: self.timer(&entry.app.id),
            });
            app.up += entry.up;
            app.down += entry.down;
            app.sent += entry.sent;
            app.received += entry.received;
        }
        let total = |app: &Busy| app.sent + app.received;
        let shown = |app: &Busy| total(app) > 0 || app.timer.is_some();
        let mut apps: Vec<Busy> = apps.into_values().filter(shown).collect();
        apps.sort_by(|a, b| {
            b.recent.cmp(&a.recent).then(total(b).cmp(&total(a))).then(a.id.cmp(b.id))
        });
        apps.truncate(APPS);

        let first = now / STEP - BARS + 1;
        let bars = (first..first + BARS).map(|step| {
            let apps = self.bars.iter().filter(|(at, _)| *at == step).flat_map(|(_, apps)| apps);
            let apps: BTreeMap<&str, _> = apps.map(|(app, sums)| (app.as_str(), *sums)).collect();
            let (up, down) = apps.values().fold((0, 0), |sum, one| (sum.0 + one.0, sum.1 + one.1));
            Bar { up, down, apps }
        });

        let mut denied: Vec<&Entry> =
            self.entries.values().filter(|entry| entry.last_denied > now - DAY).collect();
        let denied_servers = denied.len();
        denied.sort_by_key(|entry| (std::cmp::Reverse(entry.last_denied), entry.id));
        denied.truncate(DENIALS);
        let lists = self.state.lists.iter().filter(|list| list.kind == ListKind::Blocklist);
        Line {
            running: true,
            version: &self.state.version,
            up: self.up,
            down: self.down,
            mode: mode_name(self.state.mode),
            paused_until: self.state.paused_until,
            profile: self.state.profile.as_deref(),
            profiles: self.state.profiles.iter().map(|profile| profile.name.as_str()).collect(),
            alerts: self.alerts.iter().map(Waiting::new).collect(),
            apps,
            bars: bars.collect(),
            first_bar: first,
            denied_servers,
            day: self.day,
            limits: self.state.limits.iter().map(Limited::new).collect(),
            lists: lists
                .map(|one| List { id: one.id, name: &one.name, enabled: one.enabled })
                .collect(),
            denied: denied
                .into_iter()
                .map(|entry| Denial {
                    app: &entry.app.name,
                    icon: icon(&entry.app),
                    server: entry.server(),
                    port: entry.port,
                    time: entry.last_denied,
                    times: entry.denied,
                })
                .collect(),
            unconfirmed: self.entries.values().filter(|entry| entry.unconfirmed).count(),
            problems: &self.state.problems,
        }
    }
}

pub fn action_name(action: Action) -> &'static str {
    match action {
        Action::Allow => "allow",
        Action::Deny => "deny",
        Action::Ask => "ask",
    }
}
