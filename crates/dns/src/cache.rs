//! Answers that are still true, and older ones for when no server can be reached.

use crate::wire::{Answer, Question, SERVFAIL};
use std::collections::HashMap;
use std::sync::Arc;

/// Questions that differ in one of these have other answers.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Key {
    pub question: Question,
    pub signatures: bool,
    pub unchecked: bool,
}

const MOST: usize = 20_000;
const MOST_BYTES: usize = 16 * 1024 * 1024;
/// What one entry needs besides its bytes, roughly.
const OVERHEAD: usize = 200;
/// Seconds after its end for which an answer is better than none (RFC 8767 allows days).
const STALE: u64 = 24 * 3600;
/// Seconds for which a failure is not tried again (RFC 9520).
const FAILURE: u32 = 5;
/// Short ones would be renewed all the time.
const LEAST_RENEWED: u32 = 10;

struct Entry {
    answer: Arc<Answer>,
    ttl: u32,
    /// In seconds, on a clock that also runs while the computer sleeps.
    stored: u64,
    /// When it was read last, by the number of the reading.
    used: u64,
    read: u32,
}

pub enum Found {
    Nothing,
    /// With its age in seconds.
    Fresh {
        answer: Arc<Answer>,
        age: u32,
        /// It is in use and ends soon.
        renew: bool,
    },
    Stale(Arc<Answer>),
}

pub struct Cache {
    entries: HashMap<Key, Entry>,
    bytes: usize,
    clock: u64,
    most: usize,
    most_bytes: usize,
}

impl Default for Cache {
    fn default() -> Self {
        Self { entries: HashMap::new(), bytes: 0, clock: 0, most: MOST, most_bytes: MOST_BYTES }
    }
}

/// Seconds since the computer started, with those in which it slept.
pub fn now() -> u64 {
    let mut time = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: the buffer is what the call expects.
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &raw mut time) };
    time.tv_sec as u64
}

fn size(key: &Key, entry: &Entry) -> usize {
    key.question.name.len() + entry.answer.size() + OVERHEAD
}

impl Cache {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn clear(&mut self) {
        self.entries = HashMap::new();
        self.bytes = 0;
    }

    pub fn get(&mut self, key: &Key, now: u64) -> Found {
        self.clock += 1;
        let Some(entry) = self.entries.get_mut(key) else { return Found::Nothing };
        entry.used = self.clock;
        let age = now.saturating_sub(entry.stored);
        let answer = entry.answer.clone();
        if age >= u64::from(entry.ttl) {
            return if answer.code != SERVFAIL && age < u64::from(entry.ttl) + STALE {
                Found::Stale(answer)
            } else {
                Found::Nothing
            };
        }
        entry.read = entry.read.saturating_add(1);
        let age = age as u32;
        let ends = (entry.ttl - age) * 10 <= entry.ttl;
        // Once is no use: then it may never be needed again.
        let renew = ends && entry.read > 1 && entry.ttl >= LEAST_RENEWED;
        Found::Fresh { answer, age, renew }
    }

    pub fn put(&mut self, key: Key, answer: Arc<Answer>, now: u64) {
        let ttl = if answer.code == SERVFAIL { FAILURE } else { answer.ttl };
        if ttl == 0 {
            return;
        }
        // An old truth is better than a new failure.
        if answer.code == SERVFAIL && matches!(self.get(&key, now), Found::Stale(_)) {
            return;
        }
        self.clock += 1;
        let entry = Entry { answer, ttl, stored: now, used: self.clock, read: 0 };
        self.bytes += size(&key, &entry);
        if let Some(old) = self.entries.insert(key.clone(), entry) {
            self.bytes -= size(&key, &old);
        }
        if self.entries.len() > self.most || self.bytes > self.most_bytes {
            self.shrink();
        }
    }

    /// Keeps the half that was used last, so that it does not happen all the time.
    fn shrink(&mut self) {
        let mut used: Vec<u64> = self.entries.values().map(|entry| entry.used).collect();
        let middle = used.len() / 2;
        let (_, limit, _) = used.select_nth_unstable(middle);
        let limit = *limit;
        self.entries.retain(|_, entry| entry.used >= limit);
        self.bytes = self.entries.iter().map(|(key, entry)| size(key, entry)).sum();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{self, A, NOERROR, NXDOMAIN, tests as make};

    fn key(name: &str) -> Key {
        let question = Question::new(name, A).unwrap();
        Key { question, signatures: false, unchecked: false }
    }

    fn answer(key: &Key, code: u16, ttl: u32) -> Arc<Answer> {
        let asked = wire::question(&key.question, false, false, false);
        let (records, zone) = (make::record(A, ttl, &[1, 2, 3, 4]), make::soa(ttl, ttl));
        let sections: [&[Vec<u8>]; 3] =
            if code == NOERROR { [&[records], &[], &[]] } else { [&[], &[zone], &[]] };
        Arc::new(Answer::read(&make::answer(&asked, code, sections), &key.question).unwrap())
    }

    fn state(cache: &mut Cache, key: &Key, now: u64) -> &'static str {
        match cache.get(key, now) {
            Found::Nothing => "nothing",
            Found::Fresh { renew: false, .. } => "fresh",
            Found::Fresh { renew: true, .. } => "renew",
            Found::Stale(_) => "stale",
        }
    }

    #[test]
    fn answers_end() {
        let mut cache = Cache::default();
        let key = key("example.com");
        assert_eq!(state(&mut cache, &key, 1000), "nothing");
        cache.put(key.clone(), answer(&key, NOERROR, 100), 1000);
        // The first one to use it does not make it popular.
        assert_eq!(state(&mut cache, &key, 1095), "fresh");
        assert_eq!(state(&mut cache, &key, 1089), "fresh");
        assert_eq!(state(&mut cache, &key, 1090), "renew");
        assert_eq!(state(&mut cache, &key, 1100), "stale");
        assert_eq!(state(&mut cache, &key, 1100 + STALE), "nothing");
        let other = Key { signatures: true, ..key };
        assert_eq!(state(&mut cache, &other, 1000), "nothing");
    }

    #[test]
    fn what_is_missing_and_what_failed() {
        let mut cache = Cache::default();
        let (missing, failed) = (key("missing.example"), key("failed.example"));
        cache.put(missing.clone(), answer(&missing, NXDOMAIN, 60), 0);
        cache.put(failed.clone(), answer(&failed, SERVFAIL, 60), 0);
        assert_eq!(state(&mut cache, &missing, 59), "fresh");
        assert_eq!(state(&mut cache, &failed, 4), "fresh");
        assert_eq!(state(&mut cache, &failed, 5), "nothing");
        // A failure does not take the place of what was true a moment ago.
        cache.put(missing.clone(), answer(&missing, SERVFAIL, 60), 70);
        assert_eq!(state(&mut cache, &missing, 71), "stale");
        cache.put(missing.clone(), answer(&missing, NOERROR, 0), 71);
        assert_eq!(state(&mut cache, &missing, 72), "stale");
    }

    #[test]
    fn it_does_not_grow_forever() {
        let mut cache = Cache { most: 100, ..Cache::default() };
        let used = key("used.example");
        cache.put(used.clone(), answer(&used, NOERROR, 1000), 0);
        for number in 0..1000 {
            let key = key(&format!("n{number}.example"));
            cache.put(key.clone(), answer(&key, NOERROR, 1000), 0);
            assert!(cache.len() <= 100);
            assert_eq!(state(&mut cache, &used, 1), "fresh");
        }
        let bytes: usize = cache.entries.iter().map(|(key, entry)| size(key, entry)).sum();
        assert_eq!(cache.bytes, bytes);
        cache.most_bytes = 2000;
        cache.put(used.clone(), answer(&used, NOERROR, 1000), 0);
        assert!(cache.len() < 60);
        cache.clear();
        assert_eq!((cache.len(), cache.bytes), (0, 0));
    }
}
