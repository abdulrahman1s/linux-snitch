//! The last connections, one line for each. The service keeps them only in memory, and a
//! client that follows them keeps the same.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet, VecDeque};

/// How many lines there are at most.
pub const MOST: usize = 4000;
/// A program that tries again and again gets one line for this many seconds.
const TOGETHER: i64 = 10;
/// How many lines back an equal one is looked for.
const BACK: usize = 32;
/// More new lines in one second than this are only counted.
const PER_SECOND: u32 = 100;

/// One or more connections of an [`Entry`](crate::protocol::Entry), which says the rest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Line {
    /// Grows with each line, from 1 on when the service starts.
    pub id: u64,
    /// Of the first one, in seconds since 1970.
    pub time: i64,
    pub entry: u64,
    pub allowed: bool,
    /// How many of the same there were shortly after each other.
    pub count: u32,
    /// Others after this one, which were too many at once to have lines.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub left_out: u32,
}

#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde wants it so")]
fn is_zero(number: &u32) -> bool {
    *number == 0
}

#[derive(Debug, Default)]
pub struct Log {
    /// By their `id`.
    lines: VecDeque<Line>,
    last: u64,
    /// New or counted further since the last [`Log::changes`].
    changed: BTreeSet<u64>,
    /// The current second, and how many lines it has.
    second: (i64, u32),
}

impl Log {
    pub fn lines(&self) -> impl DoubleEndedIterator<Item = &Line> + ExactSizeIterator {
        self.lines.iter()
    }

    /// In the way of a packet, so it does the same small work however many there are.
    pub fn add(&mut self, time: i64, entry: u64, allowed: bool) {
        let same = self.lines.iter_mut().rev().take(BACK).find(|line| {
            (line.entry, line.allowed) == (entry, allowed)
                && (0..TOGETHER).contains(&(time - line.time))
        });
        if let Some(line) = same {
            line.count = line.count.saturating_add(1);
            self.changed.insert(line.id);
            return;
        }
        if self.second.0 != time {
            self.second = (time, 0);
        }
        if self.second.1 >= PER_SECOND
            && let Some(line) = self.lines.back_mut()
        {
            line.left_out = line.left_out.saturating_add(1);
            self.changed.insert(line.id);
            return;
        }
        self.second.1 += 1;
        self.last += 1;
        self.lines.push_back(Line { id: self.last, time, entry, allowed, count: 1, left_out: 0 });
        self.changed.insert(self.last);
        self.shorten();
    }

    fn shorten(&mut self) {
        while self.lines.len() > MOST {
            if let Some(line) = self.lines.pop_front() {
                self.changed.remove(&line.id);
            }
        }
    }

    /// What is new since the last call.
    pub fn changes(&mut self) -> Vec<Line> {
        let changed = std::mem::take(&mut self.changed);
        changed.into_iter().filter_map(|id| self.lines.get(self.find(id).ok()?).copied()).collect()
    }

    fn find(&self, id: u64) -> Result<usize, usize> {
        self.lines.binary_search_by_key(&id, |line| line.id)
    }

    /// For clients: lines from the service, in any order and maybe not for the first time.
    pub fn merge(&mut self, lines: impl IntoIterator<Item = Line>) {
        for line in lines {
            match self.find(line.id) {
                // An answer can be older than what came by itself.
                Ok(at) => {
                    let known = &mut self.lines[at];
                    known.count = known.count.max(line.count);
                    known.left_out = known.left_out.max(line.left_out);
                }
                Err(at) => self.lines.insert(at, line),
            }
            self.shorten();
        }
    }

    pub fn forget(&mut self, entries: &[u64]) {
        let gone: HashSet<u64> = entries.iter().copied().collect();
        self.lines.retain(|line| !gone.contains(&line.entry));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts(log: &Log) -> Vec<(u64, u32)> {
        log.lines().map(|line| (line.entry, line.count)).collect()
    }

    #[test]
    fn equal_lines_become_one() {
        let mut log = Log::default();
        for time in 100..105 {
            log.add(time, 1, false);
            log.add(time, 2, false);
        }
        log.add(105, 1, true);
        assert_eq!(counts(&log), [(1, 5), (2, 5), (1, 1)]);
        // Not forever, or one that never stops would stay far below.
        log.add(110, 1, false);
        // The clock was set back.
        log.add(50, 1, false);
        assert_eq!(counts(&log)[3..], [(1, 1), (1, 1)]);
    }

    #[test]
    fn a_flood_stays_small() {
        let mut log = Log::default();
        for entry in 0..100_000 {
            log.add(7, entry, false);
        }
        assert_eq!(log.changes().len(), PER_SECOND as usize);
        assert_eq!(log.lines().last().unwrap().left_out, 100_000 - PER_SECOND);
        for time in 8..200 {
            for entry in 0..1000 {
                log.add(time, time as u64 * 1000 + entry, false);
            }
        }
        assert_eq!(log.lines().len(), MOST);
        assert!(log.changes().len() <= MOST);
        assert!(log.changed.is_empty());
    }

    #[test]
    fn a_client_has_the_same() {
        let (mut log, mut client) = (Log::default(), Log::default());
        let all = |log: &Log| log.lines().copied().collect::<Vec<_>>();
        log.add(1, 1, true);
        let earlier = all(&log);
        log.changes();
        log.add(2, 1, true);
        log.add(2, 2, true);
        client.merge(log.changes());
        client.merge(earlier);
        assert_eq!(all(&client), all(&log));
        assert!(log.changes().is_empty());
        for log in [&mut log, &mut client] {
            log.add(3, 3, true);
            log.forget(&[1, 3]);
        }
        assert_eq!(all(&client), all(&log));
        assert_eq!(counts(&log), [(2, 1)]);
        assert!(log.changes().is_empty(), "a line that is gone is not sent");
    }
}
