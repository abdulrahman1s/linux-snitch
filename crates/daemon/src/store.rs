//! What survives a restart: the settings in a file, and the history in a database.

use crate::pause::Pause;
use anyhow::{Context, Result};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use snitch_core::dns::DnsSettings;
use snitch_core::limits::Limits;
use snitch_core::notice::Apps;
use snitch_core::protocol::{
    Counts, Entry, ListInfo, Network, Period, Profile, Reply, Settings, Traffic,
};
use snitch_core::rules::Rule;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender, channel};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Saved {
    pub settings: Settings,
    pub profile: Option<String>,
    pub profiles: Vec<Profile>,
    pub rules: Vec<Rule>,
    pub lists: Vec<ListInfo>,
    /// Rules that came with the program, and were turned off.
    pub disabled: HashSet<u64>,
    /// The last one, as only coming to another switches the profile.
    pub network: Option<Network>,
    /// Also the last one, for a while after its end.
    pub pause: Option<Pause>,
    /// Encrypted DNS, if the user changed it, and what the configuration of the system
    /// said about it then.
    pub dns: Option<(DnsSettings, DnsSettings)>,
    /// What happened in each of the last hours.
    pub hours: VecDeque<(i64, Counts)>,
    /// With what was used, as the history can be deleted.
    pub limits: Limits,
}

impl Saved {
    /// Adds to the hour of now.
    pub fn count(&mut self, time: i64, counts: Counts) {
        let hour = time.div_euclid(HOUR);
        // Also if the clock was set back.
        self.hours.retain(|(at, _)| (hour - 23..=hour).contains(at));
        match self.hours.back_mut() {
            Some((at, sum)) if *at == hour => *sum += counts,
            _ => self.hours.push_back((hour, counts)),
        }
    }

    pub fn day(&self) -> Counts {
        let mut day = Counts::default();
        self.hours.iter().for_each(|(_, counts)| day += *counts);
        day
    }
}

/// What the configuration of the system says, for NixOS.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct System {
    pub mode: Option<snitch_core::protocol::Mode>,
    pub home: Option<(f64, f64)>,
    pub rules: Vec<Rule>,
    pub lists: Vec<ListInfo>,
    pub dns: DnsSettings,
}

pub fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    let text = match std::fs::read(path) {
        Err(problem) if problem.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        text => text.with_context(|| path.display().to_string())?,
    };
    serde_json::from_slice(&text).map(Some).with_context(|| path.display().to_string())
}

/// In one step, so that a power cut leaves the old or the new one.
pub fn write_file(path: &Path, content: &[u8]) -> Result<()> {
    let new = path.with_extension("new");
    let mut file = std::fs::File::create(&new)?;
    file.write_all(content)?;
    file.sync_all()?;
    Ok(std::fs::rename(new, path)?)
}

/// Bytes of each entry in a minute or an hour.
pub type Sums = HashMap<(i64, u64), (u64, u64)>;

pub enum Task {
    Save {
        entries: Vec<Entry>,
        minutes: Sums,
    },
    /// With what is not saved yet.
    Traffic {
        period: Period,
        recent: Sums,
        reply: Sender<Reply>,
    },
    Forget(Vec<u64>),
    /// Seconds since 1970: what is older may go.
    Clean {
        now: i64,
        keep_days: u32,
    },
    /// Which [apps](snitch_core::notice) are known, to this file.
    Apps(PathBuf, Box<Apps>),
    Stop(Sender<()>),
}

pub struct History {
    pub tasks: Sender<Task>,
    pub entries: Vec<Entry>,
}

const MINUTE: i64 = 60;
const HOUR: i64 = 3600;
/// For how long minutes are kept, before they become hours.
const MINUTES_KEPT: i64 = 3 * 24 * HOUR;

fn open(path: &Path) -> Result<Connection> {
    let base = Connection::open(path)?;
    base.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         CREATE TABLE IF NOT EXISTS entry (id INTEGER PRIMARY KEY, last INTEGER, data TEXT) STRICT;
         CREATE TABLE IF NOT EXISTS traffic (
           time INTEGER, step INTEGER, entry INTEGER, sent INTEGER, received INTEGER,
           PRIMARY KEY (time, step, entry)
         ) STRICT, WITHOUT ROWID;",
    )?;
    Ok(base)
}

impl History {
    pub fn open(folder: &Path) -> Result<Self> {
        let path = folder.join("history.db");
        let base = open(&path).or_else(|problem| {
            // Better to start with an empty history than not at all.
            eprintln!("{}: {problem:#}. It is kept as history.broken", path.display());
            std::fs::rename(&path, folder.join("history.broken"))?;
            open(&path)
        })?;
        let entries = base
            .prepare("SELECT data FROM entry ORDER BY last DESC LIMIT 50000")?
            .query_map([], |row| row.get::<_, String>(0))?
            .flatten()
            .filter_map(|data| serde_json::from_str(&data).ok())
            .collect();
        let (tasks, queue) = channel();
        std::thread::Builder::new().name("history".into()).spawn(move || work(base, queue))?;
        Ok(Self { tasks, entries })
    }
}

fn work(mut base: Connection, queue: Receiver<Task>) {
    for task in queue {
        let result = match task {
            Task::Save { entries, minutes } => save(&mut base, &entries, &minutes),
            Task::Traffic { period, recent, reply } => traffic(&base, &period, &recent)
                .map(|traffic| drop(reply.send(Reply::Traffic(traffic)))),
            Task::Forget(ids) => forget(&mut base, &ids),
            Task::Clean { now, keep_days } => clean(&mut base, now, keep_days),
            Task::Apps(path, apps) => serde_json::to_vec(&apps)
                .map_err(Into::into)
                .and_then(|text| write_file(&path, &text)),
            Task::Stop(done) => {
                let _ = base.close();
                let _ = done.send(());
                return;
            }
        };
        if let Err(problem) = result {
            eprintln!("history: {problem:#}");
        }
    }
}

fn save(base: &mut Connection, entries: &[Entry], minutes: &Sums) -> Result<()> {
    let change = base.transaction()?;
    {
        let mut entry = change.prepare_cached("INSERT OR REPLACE INTO entry VALUES (?, ?, ?)")?;
        for one in entries {
            entry.execute(params![one.id as i64, one.last, serde_json::to_string(one)?])?;
        }
        let mut sum = change.prepare_cached(ADD)?;
        for ((time, id), (sent, received)) in minutes {
            sum.execute(params![time, MINUTE, *id as i64, *sent as i64, *received as i64])?;
        }
    }
    Ok(change.commit()?)
}

const ADD: &str = "INSERT INTO traffic VALUES (?, ?, ?, ?, ?)
    ON CONFLICT DO UPDATE SET sent = sent + excluded.sent, received = received + excluded.received";

/// Adds up bars and totals.
pub struct Adding<'a> {
    period: &'a Period,
    wanted: Option<HashSet<u64>>,
    bars: Vec<(u64, u64)>,
    totals: BTreeMap<u64, (u64, u64)>,
}

impl<'a> Adding<'a> {
    pub fn new(period: &'a Period) -> Self {
        let step = period.step.max(1);
        let count = ((period.to - period.from).max(0) + step - 1) / step;
        Self {
            period,
            wanted: period.entries.as_ref().map(|ids| ids.iter().copied().collect()),
            bars: vec![(0, 0); count.clamp(0, 10_000) as usize],
            totals: BTreeMap::new(),
        }
    }

    pub fn add(&mut self, time: i64, entry: u64, sent: u64, received: u64) {
        if self.wanted.as_ref().is_some_and(|wanted| !wanted.contains(&entry)) {
            return;
        }
        let bar = (time - self.period.from).div_euclid(self.period.step.max(1));
        let Some(bar) = usize::try_from(bar).ok().and_then(|bar| self.bars.get_mut(bar)) else {
            return;
        };
        let total = self.totals.entry(entry).or_default();
        for sum in [bar, total] {
            sum.0 += sent;
            sum.1 += received;
        }
    }

    pub fn done(self) -> Traffic {
        Traffic { bars: self.bars, totals: self.totals }
    }
}

fn traffic(base: &Connection, period: &Period, recent: &Sums) -> Result<Traffic> {
    let mut adding = Adding::new(period);
    let mut rows = base.prepare_cached(
        "SELECT time, entry, sent, received FROM traffic WHERE time >= ? AND time < ?",
    )?;
    let mut rows = rows.query([period.from, period.to])?;
    while let Some(row) = rows.next()? {
        let number = |at| row.get::<_, i64>(at);
        adding.add(number(0)?, number(1)? as u64, number(2)? as u64, number(3)? as u64);
    }
    for ((time, id), (sent, received)) in recent {
        adding.add(*time, *id, *sent, *received);
    }
    Ok(adding.done())
}

fn forget(base: &mut Connection, ids: &[u64]) -> Result<()> {
    let change = base.transaction()?;
    for id in ids {
        change.execute("DELETE FROM entry WHERE id = ?", [*id as i64])?;
        change.execute("DELETE FROM traffic WHERE entry = ?", [*id as i64])?;
    }
    Ok(change.commit()?)
}

fn clean(base: &mut Connection, now: i64, keep_days: u32) -> Result<()> {
    let change = base.transaction()?;
    let minutes = (now - MINUTES_KEPT) / HOUR * HOUR;
    change.execute(
        "INSERT INTO traffic
         SELECT time / 3600 * 3600, 3600, entry, sum(sent), sum(received) FROM traffic
         WHERE step = 60 AND time < ? GROUP BY time / 3600, entry
         ON CONFLICT DO UPDATE SET sent = sent + excluded.sent, received = received + excluded.received",
        [minutes],
    )?;
    change.execute("DELETE FROM traffic WHERE step = 60 AND time < ?", [minutes])?;
    let oldest = now - i64::from(keep_days.max(1)) * 24 * HOUR;
    change.execute("DELETE FROM traffic WHERE time < ?", [oldest])?;
    change.execute("DELETE FROM entry WHERE last < ?", [oldest])?;
    Ok(change.commit()?)
}

pub fn file(folder: &Path) -> PathBuf {
    folder.join("state.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_day_has_24_hours() {
        let mut saved = Saved::default();
        let one = Counts { lookups: 1, ..Counts::default() };
        for hour in 0..30 {
            saved.count(hour * HOUR, one);
            saved.count(hour * HOUR + 1, one);
        }
        assert_eq!((saved.hours.len(), saved.day().lookups), (24, 48));
        saved.count(3 * HOUR, one);
        assert_eq!(saved.day(), one);
    }

    #[test]
    fn minutes_become_hours() {
        let mut base = open(Path::new(":memory:")).unwrap();
        let now = 1_000_000 * HOUR;
        let old = now - MINUTES_KEPT - 2 * HOUR;
        let minutes: Sums =
            [((old, 1), (1, 10)), ((old + 60, 1), (2, 20)), ((now - 60, 2), (4, 40))].into();
        save(&mut base, &[], &minutes).unwrap();
        save(&mut base, &[], &minutes).unwrap();
        let ask = |base: &Connection, entries| {
            let period = Period { from: old, to: now, step: HOUR, entries };
            traffic(base, &period, &[((now - 60, 2), (1, 1))].into()).unwrap()
        };
        let before = ask(&base, None);
        assert_eq!(before.totals, [(1, (6, 60)), (2, (9, 81))].into());
        clean(&mut base, now, 365).unwrap();
        clean(&mut base, now, 365).unwrap();
        assert_eq!(ask(&base, None), before);
        assert_eq!(before.bars.first(), Some(&(6, 60)));
        assert_eq!(before.bars.last(), Some(&(9, 81)));
        assert_eq!(ask(&base, Some(vec![1])).totals.len(), 1);
        let rows: i64 =
            base.query_row("SELECT count(*) FROM traffic", [], |row| row.get(0)).unwrap();
        assert_eq!(rows, 2);
        clean(&mut base, now, 1).unwrap();
        assert_eq!(ask(&base, None).totals.len(), 1);
    }
}
