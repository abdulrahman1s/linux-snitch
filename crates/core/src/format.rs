//! Numbers and times as people read them, in their language.

use crate::{i18n, tr};

/// `1.50 MB`: three digits, in steps of a thousand.
pub fn bytes(value: u64) -> String {
    sized(value, false)
}

/// Without zeros at the end: `1.5 MB`, for amounts that people chose.
pub fn short(value: u64) -> String {
    sized(value, true)
}

fn sized(value: u64, short: bool) -> String {
    const UNITS: [&str; 6] = ["unit-b", "unit-kb", "unit-mb", "unit-gb", "unit-tb", "unit-pb"];
    let mut amount = value as f64;
    let mut unit = 0;
    while amount >= 999.5 && unit < UNITS.len() - 1 {
        amount /= 1000.0;
        unit += 1;
    }
    let decimals = match amount {
        _ if unit == 0 => 0,
        a if a < 9.995 => 2,
        a if a < 99.95 => 1,
        _ => 0,
    };
    let mut number = format!("{amount:.decimals$}");
    if short && decimals > 0 {
        number.truncate(number.trim_end_matches('0').trim_end_matches('.').len());
    }
    format!("{number}\u{a0}{}", i18n::text(UNITS[unit]))
}

pub fn rate(value: u64) -> String {
    tr!("per-second", amount = bytes(value))
}

/// How long ago, from seconds.
pub fn ago(seconds: i64) -> String {
    match seconds {
        i64::MIN..5 => tr!("ago-now"),
        5..60 => tr!("ago-seconds", count = seconds),
        60..3600 => tr!("ago-minutes", count = seconds / 60),
        3600..86400 => tr!("ago-hours", count = seconds / 3600),
        _ => tr!("ago-days", count = seconds / 86400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(bytes(0), "0\u{a0}B");
        assert_eq!(bytes(999), "999\u{a0}B");
        assert_eq!(bytes(1000), "1.00\u{a0}KB");
        assert_eq!(bytes(95_300_000), "95.3\u{a0}MB");
        assert_eq!(bytes(999_600), "1.00\u{a0}MB");
        assert_eq!(bytes(5_260_000_000), "5.26\u{a0}GB");
        let all = [100, 5_000_000_000, 1_500_000, 10_000_000].map(short);
        assert_eq!(all, ["100\u{a0}B", "5\u{a0}GB", "1.5\u{a0}MB", "10\u{a0}MB"]);
    }

    #[test]
    fn times() {
        assert_eq!(ago(-3), "just now");
        assert_eq!(ago(61), "1 minute ago");
        assert_eq!(ago(7300), "2 hours ago");
    }
}
