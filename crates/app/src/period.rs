//! Which times the chart shows, and where its bars are.

use snitch_core::protocol::Period;

/// Seconds for each bar, how many bars, and the text for the newest ones.
const LEVELS: [(i64, i64, &str, i64); 9] = [
    (1, 60, "last-seconds", 60),
    (10, 60, "last-minutes", 10),
    (60, 60, "last-minutes", 60),
    (300, 36, "last-hours", 3),
    (1800, 24, "last-hours", 12),
    (3600, 32, "last-hours", 32),
    (4 * 3600, 42, "last-days", 7),
    (86400, 31, "last-days", 31),
    (7 * 86400, 52, "last-days", 364),
];
const USUAL: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct View {
    level: usize,
    /// The end of the last bar. `None`: follows the clock.
    end: Option<i64>,
}

impl Default for View {
    fn default() -> Self {
        Self { level: USUAL, end: None }
    }
}

impl View {
    pub fn step(&self) -> i64 {
        LEVELS[self.level].0
    }
    /// Of the text while it follows the clock, with its number.
    pub fn label(&self) -> (&'static str, i64) {
        (LEVELS[self.level].2, LEVELS[self.level].3)
    }
    pub fn follows(&self) -> bool {
        self.end.is_none()
    }

    /// Bars start at full hours and days of the clock on the wall, `offset` seconds
    /// before UTC.
    pub fn period(&self, now: i64, offset: i64) -> Period {
        let (step, bars, ..) = LEVELS[self.level];
        let to = self.end.unwrap_or_else(|| {
            let local = now + offset;
            local - local.rem_euclid(step) + step - offset
        });
        Period { from: to - step * bars, to, step, entries: None }
    }

    pub fn zoom(&mut self, closer: bool) {
        self.level = match closer {
            true => self.level.saturating_sub(1),
            false => (self.level + 1).min(LEVELS.len() - 1),
        };
    }
    pub fn can_zoom(&self, closer: bool) -> bool {
        if closer { self.level > 0 } else { self.level + 1 < LEVELS.len() }
    }

    pub fn page(&mut self, forward: bool, now: i64, offset: i64) {
        let newest = Self { end: None, ..*self }.period(now, offset).to;
        let period = self.period(now, offset);
        let width = period.to - period.from;
        let to = period.to + if forward { width } else { -width };
        self.end = (to < newest).then_some(to);
    }

    pub fn now(&mut self) {
        self.end = None;
    }
}

/// The height of a bar, from 0 to 1. The root keeps small amounts visible next to large
/// ones; the exact amount is in the tooltip.
pub fn height(amount: u64, most: u64) -> f64 {
    if most == 0 { 0.0 } else { (amount as f64 / most as f64).sqrt() }
}

/// How many of `count` marks a rate lights up, each for about four times the last one.
pub fn marks(rate: u64, count: u32) -> u32 {
    if rate == 0 { 0 } else { (1 + rate.ilog2().saturating_sub(7) / 2).min(count) }
}

/// The bars before which a new day starts.
pub fn days(period: &Period, offset: i64) -> Vec<usize> {
    let day = |time: i64| (time + offset).div_euclid(86400);
    let bars = ((period.to - period.from) / period.step) as usize;
    if period.step >= 86400 {
        return Vec::new();
    }
    let start = |bar: usize| day(period.from + bar as i64 * period.step);
    (1..bars).filter(|bar| start(*bar) != start(bar - 1)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_123;

    #[test]
    fn bars_follow_the_clock() {
        let period = View::default().period(NOW, 1800);
        assert_eq!(period.to - period.from, 32 * 3600);
        assert_eq!((period.to + 1800) % 3600, 0);
        assert!(period.to > NOW && period.to - 3600 <= NOW);
    }

    #[test]
    fn paging() {
        let mut view = View::default();
        let newest = view.period(NOW, 0);
        view.page(false, NOW, 0);
        assert_eq!(view.period(NOW, 0).to, newest.from);
        assert!(!view.follows());
        view.page(true, NOW, 0);
        assert!(view.follows());
        view.page(true, NOW, 0);
        assert_eq!(view.period(NOW, 0), newest, "there is nothing after now");
    }

    #[test]
    fn zooming_ends() {
        let mut view = View::default();
        for _ in 0..20 {
            view.zoom(true);
        }
        assert!(!view.can_zoom(true) && view.step() == 1);
        for _ in 0..20 {
            view.zoom(false);
        }
        assert!(!view.can_zoom(false) && view.can_zoom(true));
    }

    #[test]
    fn midnight() {
        let view = View::default();
        let period = view.period(NOW, 7200);
        for bar in days(&period, 7200) {
            assert_eq!((period.from + bar as i64 * 3600 + 7200) % 86400, 0);
        }
        assert!(matches!(days(&period, 7200).len(), 1 | 2));
    }

    #[test]
    fn scales() {
        assert_eq!(height(0, 0), 0.0);
        assert_eq!(height(25, 100), 0.5);
        assert_eq!((marks(0, 7), marks(1, 7), marks(u64::MAX, 7)), (0, 1, 7));
        assert!(marks(100_000, 7) < marks(10_000_000, 7));
    }
}
