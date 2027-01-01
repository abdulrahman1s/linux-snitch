//! Data limits: what `snitch_core::limits` decides, for the connections of this computer.

use super::{Command, Engine, now};
use crate::store::Task;
use anyhow::Result;
use snitch_core::limits::{Limit, cannot_block};
use snitch_core::protocol::{Event, Period, Reply};
use std::collections::BTreeMap;
use std::sync::mpsc::channel;

/// Seconds that local time is ahead. Asks each time where this computer is now.
pub fn offset(time: i64) -> i64 {
    unsafe extern "C" {
        fn tzset();
    }
    // SAFETY: both only use what they are given and the time zone of this process, which
    // nothing else here changes.
    unsafe {
        tzset();
        let mut local = std::mem::zeroed();
        if libc::localtime_r(&raw const time, &raw mut local).is_null() {
            return 0;
        }
        local.tm_gmtoff
    }
}

impl Engine {
    /// Each second, after the traffic was counted.
    pub(super) fn tick_limits(&mut self, time: i64) {
        // One is enough to show it. Without any, it waits for the next one.
        let shows = self.watchers.iter().find(|watcher| watcher.notices);
        let change = self.saved.limits.tick(time, &offset, shows.is_some());
        for notice in change.notices {
            let _ = shows.map(|watcher| watcher.events.try_send(Event::Limit(Box::new(notice))));
        }
        if change.blocks {
            self.rules_changed();
        } else if change.stored {
            self.save();
            self.tell_state();
        }
    }

    pub(super) fn save_limit(&mut self, limit: Limit) -> Result<u64> {
        anyhow::ensure!(!cannot_block(&limit, &self.fixed), "problem-limit-needed");
        let id = self.saved.limits.save(limit, now(), &offset)?;
        self.limits_changed();
        Ok(id)
    }

    pub(super) fn limits_changed(&mut self) {
        self.complete_limits();
        self.rules_changed();
    }

    /// A limit counts from the start of its period, as far as the history knows. What is
    /// used while the history is read comes on top.
    pub(super) fn complete_limits(&self) {
        for (id, from, until) in self.saved.limits.incomplete() {
            let (reply, answer) = channel();
            let period = Period { from, to: until, step: until - from, entries: None };
            let recent = self.minutes.clone();
            let _ = self.history.send(Task::Traffic { period, recent, reply });
            let handle = self.handle();
            std::thread::spawn(move || {
                if let Ok(Reply::Traffic(traffic)) = answer.recv() {
                    handle.send(Command::Used { limit: id, from, totals: traffic.totals });
                }
            });
        }
    }

    pub(super) fn limit_completed(
        &mut self,
        limit: u64,
        from: i64,
        totals: &BTreeMap<u64, (u64, u64)>,
    ) {
        let amounts = totals.iter().filter_map(|(id, (sent, received))| {
            let entry = self.entries.get(id)?;
            Some((entry.app.id.as_str(), entry.address, sent + received))
        });
        self.saved.limits.complete(limit, from, amounts);
    }
}
