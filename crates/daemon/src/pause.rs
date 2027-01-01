//! When everything that goes out is allowed for a while. It has to end for certain, so it
//! is measured with a clock that nobody can set back and that goes on while the computer
//! sleeps: the seconds since it started.

use serde::{Deserialize, Serialize};
use snitch_core::pause::LONGEST;

/// For how long after the end connections are looked at again that were quiet at the end.
const AFTER: i64 = 3600;

/// Seconds since this computer started, with those in which it slept.
pub fn uptime() -> i64 {
    let mut time = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: it only writes to what it is given.
    let result = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &raw mut time) };
    // Later than every end, so that none lasts forever.
    if result == 0 { time.tv_sec } else { i64::MAX }
}

/// It is kept for a while after its end.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Pause {
    /// The start of the computer that `end` is about.
    boot: String,
    end: i64,
}

impl Pause {
    pub fn new(boot: &str, now: i64, minutes: u32) -> Self {
        Self { boot: boot.to_owned(), end: now.saturating_add(i64::from(minutes) * 60) }
    }

    /// From a file. Starting the computer again ends it, as no clock can be trusted then.
    pub fn load(mut self, boot: &str, now: i64) -> Option<Self> {
        if self.left(now) > i64::from(LONGEST) * 60 {
            self.end = now;
        }
        (!boot.is_empty() && self.boot == boot && self.matters(now)).then_some(self)
    }

    /// Seconds.
    pub fn left(&self, now: i64) -> i64 {
        self.end.saturating_sub(now).max(0)
    }

    pub fn stop(&mut self, now: i64) {
        self.end = self.end.min(now);
    }

    pub fn matters(&self, now: i64) -> bool {
        now.saturating_sub(self.end) < AFTER
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ends_by_time_or_by_hand() {
        let mut pause = Pause::new("a", 100, 5);
        assert_eq!([100, 399, 400, 9999].map(|now| pause.left(now)), [300, 1, 0, 0]);
        pause.stop(200);
        assert_eq!((pause.left(200), pause.left(100)), (0, 100));
        pause.stop(300);
        assert_eq!(pause, Pause { boot: "a".into(), end: 200 });
        assert!(pause.matters(200 + AFTER - 1) && !pause.matters(200 + AFTER));
        assert_eq!(pause.left(i64::MAX), 0);
    }

    #[test]
    fn a_restart_never_makes_it_longer() {
        let pause = Pause::new("a", 100, 5);
        let text = serde_json::to_string(&pause).unwrap();
        let load = |boot, now| serde_json::from_str::<Pause>(&text).unwrap().load(boot, now);
        // The service started again: the rest goes on.
        assert_eq!(load("a", 250), Some(pause.clone()));
        // It ended in the meantime, which is still good to know.
        assert_eq!(load("a", 500).unwrap().left(500), 0);
        assert_eq!(load("a", 400 + AFTER), None);
        // The computer started again, or nobody knows.
        assert_eq!(load("b", 10), None);
        assert_eq!(Pause::new("", 100, 5).load("", 100), None);
        // Longer than one can ask for.
        let wrong = Pause { boot: "a".into(), end: 100 + i64::from(LONGEST) * 60 + 1 };
        assert_eq!(wrong.load("a", 100).unwrap().left(100), 0);
        let day = Pause::new("a", 100, LONGEST);
        assert_eq!(day.clone().load("a", 100), Some(day));
    }

    #[test]
    fn the_clock_runs() {
        let before = uptime();
        assert!(before > 0 && uptime() >= before && uptime() < i64::MAX);
    }
}
