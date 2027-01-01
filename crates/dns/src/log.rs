//! What happened lately, for finding mistakes. Only in memory, and only for an hour after
//! someone turned it on.

use crate::wire::Question;
use snitch_core::dns::{DnsLogEntry, LOG_MINUTES, Protocol};
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

const MOST: usize = 2000;

pub fn milliseconds() -> i64 {
    let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    since.map_or(0, |since| since.as_millis() as i64)
}

#[derive(Default)]
struct Lines {
    until: Option<i64>,
    lines: VecDeque<DnsLogEntry>,
    next: u64,
    request: u64,
}

#[derive(Default)]
pub struct Log(Mutex<Lines>);

/// Where an answer came from.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum From {
    Cache,
    Stale,
    Local,
    Network,
    /// Its place, from 1, and how it was asked.
    Server(usize, Protocol),
}

impl Log {
    /// Its lines have higher numbers than those from before a restart.
    pub fn new() -> Self {
        Self(Mutex::new(Lines { next: milliseconds() as u64, ..Lines::default() }))
    }

    fn lines(&self) -> std::sync::MutexGuard<'_, Lines> {
        let mut lines = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if lines.until.is_some_and(|until| until <= milliseconds() / 1000) {
            *lines = Lines { next: lines.next, ..Lines::default() };
        }
        lines
    }

    pub fn set(&self, on: bool) {
        let until = milliseconds() / 1000 + LOG_MINUTES * 60;
        let mut lines = self.lines();
        if on {
            lines.until = Some(until);
        } else {
            *lines = Lines { next: lines.next, ..Lines::default() };
        }
    }

    pub fn until(&self) -> Option<i64> {
        self.lines().until
    }

    pub fn after(&self, id: u64) -> Vec<DnsLogEntry> {
        self.lines().lines.iter().filter(|line| line.id > id).cloned().collect()
    }

    fn add(&self, make: impl FnOnce(&mut u64) -> DnsLogEntry) {
        let mut lines = self.lines();
        if lines.until.is_none() {
            return;
        }
        let line = make(&mut lines.request);
        lines.next += 1;
        let id = lines.next;
        lines.lines.push_back(DnsLogEntry { id, time: milliseconds(), ..line });
        if lines.lines.len() > MOST {
            lines.lines.pop_front();
        }
    }

    pub fn answered(&self, question: &Question, from: From, took: Duration, result: String) {
        self.add(|request| {
            *request += 1;
            let (from, protocol) = match from {
                From::Cache | From::Stale => ("cache".into(), None),
                From::Local => ("local".into(), None),
                From::Network => ("network".into(), Some(Protocol::Udp)),
                From::Server(place, protocol) => (place.to_string(), Some(protocol)),
            };
            DnsLogEntry {
                request: *request,
                name: question.text(),
                kind: question.kind_text(),
                from,
                protocol,
                milliseconds: took.as_secs_f64() * 1000.0,
                result,
                ..DnsLogEntry::default()
            }
        });
    }

    /// Something about a connection to a server.
    pub fn say(&self, place: usize, protocol: Protocol, took: Duration, message: String) {
        self.add(|_| DnsLogEntry {
            from: place.to_string(),
            protocol: Some(protocol),
            milliseconds: took.as_secs_f64() * 1000.0,
            message,
            ..DnsLogEntry::default()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_while_it_is_on() {
        let log = Log::default();
        let say = |log: &Log| log.say(1, Protocol::Tls, Duration::ZERO, "hello".into());
        say(&log);
        assert!(log.after(0).is_empty() && log.until().is_none());
        log.set(true);
        (0..MOST + 5).for_each(|_| say(&log));
        let lines = log.after(0);
        assert_eq!((lines.len(), lines[0].id), (MOST, 6));
        assert_eq!(log.after(lines[MOST - 1].id - 2).len(), 2);
        log.set(false);
        log.set(true);
        assert!(log.after(0).is_empty());
        // Nobody sees an old number twice.
        say(&log);
        assert!(log.after(0)[0].id > MOST as u64);
        log.0.lock().unwrap().until = Some(1);
        assert!(log.after(0).is_empty() && log.until().is_none());
    }
}
