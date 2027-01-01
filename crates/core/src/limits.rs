//! How much data an app, or all of them together, may use in a day, a week or a month.
//! Only traffic with the internet counts, as the local network does not use up a plan.
//!
//! Nothing here knows the clock or the time zone: both are given, as
//! `offset`, the seconds that local time is ahead at a moment.

use crate::net::{Zone, zone};
use crate::rules::{Action, Connection, Origin, Rule, Source};
use crate::{format, tr};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Percent at which people are told.
pub const EARLY: u8 = 80;
pub const FULL: u8 = 100;
/// Each costs a little for each packet and each second.
pub const MOST: usize = 100;
const DAY: i64 = 86400;
/// Ticks for which the clock may be before the period, such as until it is set over the
/// network. After that, the clock is right and the period was wrong.
const PATIENCE: u32 = 3600;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Every {
    Day,
    Week,
    #[default]
    Month,
}

impl Every {
    pub const ALL: [Self; 3] = [Self::Day, Self::Week, Self::Month];
    /// As in the command, and in the choices of the texts.
    pub fn name(self) -> &'static str {
        match self {
            Self::Day => "day",
            Self::Week => "week",
            Self::Month => "month",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Reached {
    #[default]
    Warn,
    /// No connections with the internet until the period ends.
    Block,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limit {
    /// 0 until the service gives it one.
    pub id: u64,
    pub enabled: bool,
    /// The `id` of an [`App`](crate::identity::App). `None`: all together.
    pub app: Option<String>,
    /// To show it while the app is not running.
    pub app_name: Option<String>,
    pub bytes: u64,
    pub period: Every,
    /// The day on which it starts again: of the month, or of the week, where 1 is Monday.
    /// A shorter month starts on its last day.
    pub start: u8,
    pub action: Reached,
}

impl Default for Limit {
    fn default() -> Self {
        Self {
            id: 0,
            enabled: true,
            app: None,
            app_name: None,
            bytes: 0,
            period: Every::default(),
            start: 1,
            action: Reached::default(),
        }
    }
}

impl Limit {
    /// Before it is stored.
    pub fn check(&mut self) -> Result<()> {
        ensure!(self.bytes > 0, "the limit needs an amount");
        ensure!(self.app.as_deref() != Some(""), "the limit needs an app");
        let last = match self.period {
            Every::Day => {
                self.start = 1;
                1
            }
            Every::Week => 7,
            Every::Month => 31,
        };
        ensure!((1..=last).contains(&self.start), "there is no such day to start on");
        Ok(())
    }

    /// Is the same traffic counted in the same time?
    pub fn same_count(&self, other: &Self) -> bool {
        (&self.app, self.period, self.start) == (&other.app, other.period, other.start)
    }

    /// Does it allow nothing that `old` did not?
    pub fn only_stricter(&self, old: &Self) -> bool {
        self.same_count(old)
            && self.bytes <= old.bytes
            && (self.action == Reached::Block || old.action == Reached::Warn)
            && (self.enabled || !old.enabled)
    }

    pub fn app_text(&self) -> String {
        self.app_name.as_ref().or(self.app.as_ref()).cloned().unwrap_or_else(|| tr!("limit-all"))
    }

    /// `5 GB a day`
    pub fn amount_text(&self) -> String {
        let (amount, period) = (format::short(self.bytes), self.period.name());
        tr!("limit-amount", amount = amount, period = period)
    }

    /// From when until when the period lasts that has this time in it.
    pub fn period_at(&self, time: i64, offset: &dyn Fn(i64) -> i64) -> (i64, i64) {
        let today = (time + offset(time)).div_euclid(DAY);
        let (from, until) = match self.period {
            Every::Day => (today, today + 1),
            Every::Week => {
                // The first day of 1970 was a Thursday.
                let weekday = (today + 3).rem_euclid(7);
                let from = today - (weekday - (i64::from(self.start) - 1)).rem_euclid(7);
                (from, from + 7)
            }
            Every::Month => {
                let (year, month, _) = date(today);
                // Counted through, so that there is a month before January.
                let month = year * 12 + month - 1;
                let from = start_in(month, self.start);
                if today < from {
                    (start_in(month - 1, self.start), from)
                } else {
                    (from, start_in(month + 1, self.start))
                }
            }
        };
        (midnight(from, offset), midnight(until, offset))
    }
}

/// When a day starts, counted since 1970. Not always at midnight, and some have two.
fn midnight(day: i64, offset: &dyn Fn(i64) -> i64) -> i64 {
    let local = day * DAY;
    let before = local - offset(local - DAY);
    let after = local - offset(local + DAY);
    let right = |time: &i64| time + offset(*time) == local;
    // In the night in which the clock jumps over midnight, the day starts with the jump.
    [before.min(after), before.max(after)].into_iter().find(right).unwrap_or(before)
}

/// The day on which the period of this month starts.
fn start_in(month: i64, start: u8) -> i64 {
    let first = |month: i64| days(month.div_euclid(12), month.rem_euclid(12) + 1);
    let length = first(month + 1) - first(month);
    first(month) + i64::from(start).min(length) - 1
}

/// Days from 1970 to the first of this month. The year is taken from March on, so that a
/// leap day is its last.
fn days(year: i64, month: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let in_year = (153 * ((month + 9) % 12) + 2) / 5;
    let leap = year.div_euclid(4) - year.div_euclid(100) + year.div_euclid(400);
    year * 365 + leap + in_year - 719_468
}

/// The year, month and day of a day since 1970.
fn date(day: i64) -> (i64, i64, i64) {
    // Not after it, so that the right one is found by going on.
    let near = 1969 + day.div_euclid(366);
    let year = (near..).take_while(|year| days(*year, 1) <= day).last().unwrap_or(near);
    let month = (1..=12).take_while(|month| days(year, *month) <= day).last().unwrap_or(1);
    (year, month, day - days(year, month) + 1)
}

/// `5GB`, `1.5 gb` or `500 MiB`.
pub fn parse_size(text: &str) -> Option<u64> {
    let text = text.trim();
    let end = text.find(|c: char| !c.is_ascii_digit() && c != '.')?;
    let (number, unit) = text.split_at(end);
    let (base, unit) = match unit.trim().to_ascii_lowercase() {
        unit if unit.ends_with("ib") => (1024_f64, unit.chars().next()?),
        unit if unit.len() == 2 && unit.ends_with('b') => (1000_f64, unit.chars().next()?),
        _ => return None,
    };
    let steps = 1 + "kmgt".find(unit)? as i32;
    let bytes = number.parse::<f64>().ok()? * base.powi(steps);
    (1.0..1e18).contains(&bytes).then_some(bytes.round() as u64)
}

/// A limit, and what was used of it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Usage {
    pub limit: Limit,
    /// Bytes since `from`.
    pub used: u64,
    pub from: i64,
    /// When it starts again.
    pub until: i64,
    /// The user allowed more in this period.
    pub lifted: bool,
}

impl Usage {
    pub fn percent(&self) -> u64 {
        let percent = u128::from(self.used) * 100 / u128::from(self.limit.bytes.max(1));
        u64::try_from(percent).unwrap_or(u64::MAX)
    }

    /// 0, [`EARLY`] or [`FULL`].
    pub fn level(&self) -> u8 {
        match self.percent() {
            percent if percent >= FULL.into() => FULL,
            percent if percent >= EARLY.into() => EARLY,
            _ => 0,
        }
    }

    pub fn reached(&self) -> bool {
        self.limit.enabled && self.level() == FULL
    }

    pub fn blocks(&self) -> bool {
        self.reached() && self.limit.action == Reached::Block && !self.lifted
    }

    /// `3.2 GB of 5 GB today`
    pub fn text(&self) -> String {
        let (used, amount) = (format::short(self.used), format::short(self.limit.bytes));
        tr!("limit-used", used = used, amount = amount, period = self.limit.period.name())
    }

    /// What it does now.
    pub fn state_text(&self) -> String {
        tr!(match self.limit.action {
            _ if !self.limit.enabled => "limit-off",
            Reached::Block if self.blocks() => "limit-blocks-now",
            Reached::Block if self.reached() => "limit-lifted",
            Reached::Block => "limit-blocks",
            Reached::Warn if self.reached() => "limit-reached",
            Reached::Warn => "limit-warns",
        })
    }

    /// When it starts again.
    pub fn again_text(&self, now: i64) -> String {
        match (self.until - now).max(0) {
            left if left < 2 * 3600 => tr!("limit-again-minutes", count = left / 60 + 1),
            left if left < 2 * DAY => tr!("limit-again-hours", count = left / 3600),
            left => tr!("limit-again-days", count = left / DAY),
        }
    }
}

/// Something to tell the user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notice {
    pub usage: Usage,
    /// [`EARLY`] or [`FULL`].
    pub level: u8,
}

impl Notice {
    pub fn title(&self) -> String {
        let app = self.usage.limit.app_text();
        match (self.level == FULL, self.usage.limit.app.is_some()) {
            (true, true) => tr!("limit-notice-full", app = app),
            (true, false) => tr!("limit-notice-full-all"),
            (false, true) => tr!("limit-notice-early", app = app, percent = EARLY),
            (false, false) => tr!("limit-notice-early-all", percent = EARLY),
        }
    }

    pub fn text(&self) -> String {
        let blocks = self.usage.limit.action == Reached::Block;
        let next = match (self.level == FULL, blocks) {
            (true, true) => "limit-notice-blocked",
            (true, false) => "limit-notice-goes-on",
            (false, true) => "limit-notice-will-block",
            (false, false) => "limit-notice-will-warn",
        };
        let period = self.usage.limit.period.name();
        format!("{}. {}", self.usage.text(), tr!(next, period = period))
    }
}

/// An earlier period, for when the clock turns out to have been wrong.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Earlier {
    from: i64,
    until: i64,
    used: u64,
    told: u8,
    lifted: bool,
}

/// As it is stored.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Counted {
    usage: Usage,
    /// Up to which level the user was told in this period.
    told: u8,
    /// Nobody was there to see it.
    unseen: bool,
    /// Is what was used before the limit was made in it?
    complete: bool,
    earlier: Option<Earlier>,
    #[serde(skip)]
    behind: u32,
    /// Did it block at the last tick?
    #[serde(skip)]
    blocked: bool,
}

impl Counted {
    fn new(limit: Limit, time: i64, offset: &dyn Fn(i64) -> i64) -> Self {
        let (from, until) = limit.period_at(time, offset);
        Self { usage: Usage { limit, from, until, ..Usage::default() }, ..Self::default() }
    }

    fn start(&mut self, time: i64, offset: &dyn Fn(i64) -> i64) -> Earlier {
        let usage = &mut self.usage;
        let before = Earlier {
            from: usage.from,
            until: usage.until,
            used: usage.used,
            told: self.told,
            lifted: usage.lifted,
        };
        (usage.from, usage.until) = usage.limit.period_at(time, offset);
        before
    }

    /// Goes to the period of this time. A clock that is set back never makes it forget
    /// what was used.
    fn follow(&mut self, time: i64, offset: &dyn Fn(i64) -> i64) {
        if (self.usage.from..self.usage.until).contains(&time) {
            self.behind = 0;
            return;
        }
        let returned = self.earlier.take_if(|one| (one.from..one.until).contains(&time));
        if let Some(earlier) = returned {
            self.behind = 0;
            (self.usage.from, self.usage.until) = (earlier.from, earlier.until);
            self.usage.used += earlier.used;
            self.usage.lifted = earlier.lifted;
            self.told = self.told.max(earlier.told);
        } else if time >= self.usage.until {
            self.behind = 0;
            self.earlier = Some(self.start(time, offset));
            (self.usage.used, self.usage.lifted) = (0, false);
            (self.told, self.unseen, self.complete) = (0, false, true);
        } else {
            self.behind += 1;
            if self.behind > PATIENCE {
                self.behind = 0;
                // What was used stays in the one that goes on.
                let wrong = self.start(time, offset);
                self.earlier = Some(Earlier { used: 0, ..wrong });
            }
        }
    }
}

/// All limits with what was used, as the service stores them.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Limits(Vec<Counted>);

/// What a second has changed.
#[derive(Debug, Default, PartialEq)]
pub struct Change {
    /// Something is blocked now, or not any more.
    pub blocks: bool,
    /// Some were told, or have started again: worth to be saved.
    pub stored: bool,
    /// Only if someone is there.
    pub notices: Vec<Notice>,
}

impl Limits {
    pub fn usages(&self) -> Vec<Usage> {
        self.0.iter().map(|one| one.usage.clone()).collect()
    }

    /// The bytes used of each, by its `id`.
    pub fn used(&self) -> Vec<(u64, u64)> {
        self.0.iter().map(|one| (one.usage.limit.id, one.usage.used)).collect()
    }

    /// Traffic of this app, or of nobody known.
    pub fn add(&mut self, app: Option<&str>, remote: IpAddr, bytes: u64) {
        if self.0.is_empty() || bytes == 0 || zone(remote) != Zone::Internet {
            return;
        }
        for one in &mut self.0 {
            let wanted = one.usage.limit.app.as_deref();
            if wanted.is_none() || wanted == app {
                one.usage.used = one.usage.used.saturating_add(bytes);
            }
        }
    }

    /// Each second. `seen`: is someone there to be told?
    pub fn tick(&mut self, time: i64, offset: &dyn Fn(i64) -> i64, seen: bool) -> Change {
        let mut change = Change::default();
        for one in &mut self.0 {
            let from = one.usage.from;
            one.follow(time, offset);
            change.stored |= one.usage.from != from;
            let level = one.usage.level();
            if one.usage.limit.enabled && level > one.told {
                (one.told, one.unseen, change.stored) = (level, true, true);
            }
            if one.unseen && seen && one.usage.limit.enabled {
                (one.unseen, change.stored) = (false, true);
                change.notices.push(Notice { usage: one.usage.clone(), level: one.told });
            }
            let blocks = one.usage.blocks();
            change.blocks |= blocks != one.blocked;
            one.blocked = blocks;
        }
        change
    }

    /// What a limit says about a connection: that it is denied, or nothing. It goes before
    /// all rules but those that come with the program for what the system needs. `rules`
    /// may have all others, too.
    pub fn decide<'a>(
        &self,
        connection: &Connection,
        rules: impl IntoIterator<Item = &'a Rule>,
    ) -> Option<(Action, Source)> {
        let about = |usage: &&Usage| {
            usage.blocks() && usage.limit.app.as_ref().is_none_or(|app| *app == connection.app)
        };
        let usage = self.0.iter().map(|one| &one.usage).find(about)?;
        if zone(connection.address) != Zone::Internet || needed(connection, rules) {
            return None;
        }
        Some((Action::Deny, Source::Limit(usage.limit.id)))
    }

    /// A new one, or another version of one that is there. Returns its `id`.
    pub fn save(
        &mut self,
        mut limit: Limit,
        time: i64,
        offset: &dyn Fn(i64) -> i64,
    ) -> Result<u64> {
        limit.check()?;
        if limit.id == 0 {
            ensure!(self.0.len() < MOST, "there are too many limits");
            limit.id = self.0.iter().map(|one| one.usage.limit.id).max().unwrap_or(0) + 1;
            let id = limit.id;
            self.0.push(Counted::new(limit, time, offset));
            return Ok(id);
        }
        let one = self.find(limit.id)?;
        let id = limit.id;
        if limit.same_count(&one.usage.limit) {
            one.usage.limit = limit;
            // Of a higher one, people are told again.
            one.told = one.told.min(one.usage.level());
        } else {
            *one = Counted { blocked: one.blocked, ..Counted::new(limit, time, offset) };
        }
        Ok(id)
    }

    pub fn delete(&mut self, id: u64) -> Result<()> {
        self.find(id)?;
        self.0.retain(|one| one.usage.limit.id != id);
        Ok(())
    }

    /// Allows more until the period ends, or not any more.
    pub fn lift(&mut self, id: u64, lifted: bool) -> Result<()> {
        self.find(id)?.usage.lifted = lifted;
        Ok(())
    }

    fn find(&mut self, id: u64) -> Result<&mut Counted> {
        let mut all = self.0.iter_mut();
        all.find(|one| one.usage.limit.id == id).with_context(|| format!("there is no limit {id}"))
    }

    /// All others go. Those that count the same as before keep what was used.
    pub fn replace(&mut self, limits: Vec<Limit>, time: i64, offset: &dyn Fn(i64) -> i64) {
        let mut before = std::mem::take(&mut self.0);
        for limit in limits {
            let known = before.iter().position(|one| {
                one.usage.limit.id == limit.id && one.usage.limit.same_count(&limit)
            });
            self.0.push(match known {
                Some(at) => {
                    let mut one = before.swap_remove(at);
                    one.usage.limit = limit;
                    one.told = one.told.min(one.usage.level());
                    one
                }
                None => Counted::new(limit, time, offset),
            });
        }
    }

    /// After a start: what the history was asked for is asked again.
    pub fn restart(&mut self) {
        for one in self.0.iter_mut().filter(|one| !one.complete) {
            one.usage.used = 0;
        }
    }

    /// Those that lack what was used before they were made: `id`, and the time to ask for.
    pub fn incomplete(&self) -> Vec<(u64, i64, i64)> {
        let missing = self.0.iter().filter(|one| !one.complete).map(|one| &one.usage);
        missing.map(|usage| (usage.limit.id, usage.from, usage.until)).collect()
    }

    /// What the history knows of the time from `from` until the limit was made. `amounts`
    /// are those of each app and server.
    pub fn complete<'a>(
        &mut self,
        id: u64,
        from: i64,
        amounts: impl Iterator<Item = (&'a str, IpAddr, u64)>,
    ) {
        let one = self.find(id).ok().filter(|one| !one.complete && one.usage.from == from);
        let Some(one) = one else { return };
        let app = one.usage.limit.app.as_deref();
        let counts = amounts.filter(|(whose, remote, _)| {
            app.is_none_or(|app| app == *whose) && zone(*remote) == Zone::Internet
        });
        let used: u64 = counts.map(|(.., bytes)| bytes).sum();
        one.usage.used = one.usage.used.saturating_add(used);
        one.complete = true;
    }
}

/// Is it for what the system needs, such as names and the clock? Also if that rule is
/// turned off: then the other rules decide, but no limit does.
fn needed<'a>(connection: &Connection, rules: impl IntoIterator<Item = &'a Rule>) -> bool {
    rules
        .into_iter()
        .filter(|rule| rule.origin == Origin::Factory && rule.action == Action::Allow)
        .filter(|rule| rule.app.as_ref().is_none_or(|app| *app == connection.app))
        .any(|rule| Rule { enabled: true, ..rule.clone() }.matches(connection, None))
}

/// Could a limit never block this app, as the system needs it?
pub fn cannot_block<'a>(limit: &Limit, rules: impl IntoIterator<Item = &'a Rule>) -> bool {
    limit.action == Reached::Block
        && limit.app.is_some()
        && rules.into_iter().any(|rule| {
            rule.origin == Origin::Factory && rule.action == Action::Allow && rule.app == limit.app
        })
}

#[cfg(test)]
mod tests;
