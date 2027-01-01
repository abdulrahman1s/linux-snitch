use super::*;
use crate::net::{Direction, Protocol};
use crate::rules::Remote;

const GB: u64 = 1_000_000_000;
const HOUR: i64 = 3600;
const NONE: [u8; 0] = [];

fn utc(_: i64) -> i64 {
    0
}

/// Seconds since 1970, from a date in UTC.
fn at(year: i64, month: i64, day: i64, hour: i64) -> i64 {
    (days(year, month) + day - 1) * DAY + hour * HOUR
}

/// Vienna in 2026: summer from 29 March to 25 October, 1:00 UTC.
fn vienna(time: i64) -> i64 {
    let summer = at(2026, 3, 29, 1)..at(2026, 10, 25, 1);
    if summer.contains(&time) { 2 * HOUR } else { HOUR }
}

/// Cairo in 2026, where the clock jumps at midnight: from 24 April 0:00 to 1:00, and back
/// at the end of 29 October.
fn cairo(time: i64) -> i64 {
    let summer = at(2026, 4, 23, 22)..at(2026, 10, 29, 21);
    if summer.contains(&time) { 3 * HOUR } else { 2 * HOUR }
}

fn limit(period: Every, start: u8) -> Limit {
    Limit { period, start, bytes: 10 * GB, ..Limit::default() }
}

fn of(app: &str, limit: Limit) -> Limit {
    Limit { app: Some(app.into()), ..limit }
}

fn internet() -> IpAddr {
    [1, 1, 1, 1].into()
}

fn connection(app: &str, address: &str) -> Connection {
    Connection {
        app: app.into(),
        process: String::new(),
        pid: 1,
        user: 0,
        direction: Direction::Out,
        host: None,
        address: address.parse().unwrap(),
        port: 443,
        protocol: Protocol::Tcp,
    }
}

#[test]
fn dates() {
    assert_eq!((days(1970, 1), days(2000, 3), days(1969, 12)), (0, 11_017, -31));
    for day in -1000..40_000 {
        let (year, month, in_month) = date(day);
        assert_eq!(days(year, month) + in_month - 1, day);
        assert!((1..=31).contains(&in_month) && (1..=12).contains(&month));
    }
}

#[test]
fn months_of_different_length() {
    let of = |start, time| limit(Every::Month, start).period_at(time, &utc);
    let until = |from, until| (from, until);
    assert_eq!(of(1, at(2026, 1, 31, 23)), until(at(2026, 1, 1, 0), at(2026, 2, 1, 0)));
    assert_eq!(of(31, at(2026, 1, 31, 0)), until(at(2026, 1, 31, 0), at(2026, 2, 28, 0)));
    assert_eq!(of(31, at(2026, 2, 28, 0)), until(at(2026, 2, 28, 0), at(2026, 3, 31, 0)));
    assert_eq!(of(31, at(2026, 4, 30, 5)), until(at(2026, 4, 30, 0), at(2026, 5, 31, 0)));
    assert_eq!(of(30, at(2028, 2, 29, 5)), until(at(2028, 2, 29, 0), at(2028, 3, 30, 0)));
    assert_eq!(of(15, at(2026, 1, 14, 23)), until(at(2025, 12, 15, 0), at(2026, 1, 15, 0)));
    assert_eq!(of(15, at(2026, 12, 15, 0)), until(at(2026, 12, 15, 0), at(2027, 1, 15, 0)));
}

#[test]
fn weeks() {
    // 1 January 2027 is a Friday.
    let now = at(2027, 1, 1, 12);
    for (start, from) in [(1, 28), (5, 32), (6, 26), (7, 27)] {
        let found = limit(Every::Week, start).period_at(now, &utc);
        assert_eq!(found, (at(2026, 12, from, 0), at(2026, 12, from + 7, 0)), "{start}");
    }
}

#[test]
fn summer_time() {
    let day = |offset: &dyn Fn(i64) -> i64, time| {
        let (from, until) = limit(Every::Day, 1).period_at(time, offset);
        (from, (until - from) / HOUR)
    };
    assert_eq!(day(&vienna, at(2026, 3, 29, 12)), (at(2026, 3, 28, 23), 23));
    assert_eq!(day(&vienna, at(2026, 10, 25, 12)), (at(2026, 10, 24, 22), 25));
    // There is no midnight on this day, and on that one the last hour is there twice.
    assert_eq!(day(&cairo, at(2026, 4, 24, 12)), (at(2026, 4, 23, 22), 23));
    assert_eq!(day(&cairo, at(2026, 10, 29, 12)), (at(2026, 10, 28, 21), 25));
    for offset in [&vienna as &dyn Fn(i64) -> i64, &cairo] {
        for period in Every::ALL {
            let limit = limit(period, 5);
            let mut end = None;
            // Each period starts where the one before ends, and every time is in its own.
            for time in (at(2026, 1, 1, 0)..at(2027, 1, 1, 0)).step_by(900) {
                let (from, until) = limit.period_at(time, offset);
                assert!((from..until).contains(&time), "{time}");
                assert!(end.is_none_or(|end| end == from || end == until), "{time}");
                end = Some(until);
            }
        }
    }
}

#[test]
fn counts_what_it_is_about() {
    let mut limits = Limits::default();
    let now = at(2026, 5, 5, 5);
    limits.save(of("a", limit(Every::Day, 1)), now, &utc).unwrap();
    limits.save(limit(Every::Month, 1), now, &utc).unwrap();
    limits.add(Some("a"), internet(), 5);
    limits.add(Some("b"), internet(), 7);
    limits.add(None, internet(), 1);
    for local in ["192.168.1.9", "fe80::1", "127.0.0.1", "224.0.0.1"] {
        limits.add(Some("a"), local.parse().unwrap(), 100);
    }
    assert_eq!(limits.used(), [(1, 5), (2, 13)]);
    // What was before: only once, and only for the period that it was asked for.
    let before = [("a", internet(), 10), ("a", [10, 0, 0, 1].into(), 50), ("b", internet(), 20)];
    let asked = limits.incomplete();
    assert_eq!(asked.len(), 2);
    limits.complete(1, asked[0].1 - 1, before.into_iter());
    assert_eq!(limits.used()[0], (1, 5));
    for _ in 0..2 {
        for (id, from, _) in &asked {
            limits.complete(*id, *from, before.into_iter());
        }
    }
    assert_eq!(limits.used(), [(1, 15), (2, 43)]);
    assert!(limits.incomplete().is_empty());
}

fn stored(limits: &Limits) -> Limits {
    serde_json::from_str(&serde_json::to_string(limits).unwrap()).unwrap()
}

#[test]
fn goes_on_after_a_restart() {
    let now = at(2026, 5, 5, 5);
    let mut limits = Limits::default();
    limits.save(limit(Every::Day, 1), now, &utc).unwrap();
    limits.add(None, internet(), 3);
    // The history was not read yet, and has the three bytes, too.
    let mut limits = stored(&limits);
    limits.restart();
    let (id, from, _) = limits.incomplete()[0];
    limits.complete(id, from, std::iter::once(("a", internet(), 9)));
    let mut limits = stored(&limits);
    limits.restart();
    assert!(limits.incomplete().is_empty());
    limits.add(None, internet(), 1);
    limits.tick(now + 60, &utc, true);
    assert_eq!(limits.used(), [(1, 10)]);
    // Off for a night.
    let mut limits = stored(&limits);
    limits.tick(now + DAY, &utc, true);
    assert_eq!(limits.used(), [(1, 0)]);
}

#[test]
fn tells_once_in_each_period() {
    let now = at(2026, 5, 5, 5);
    let mut limits = Limits::default();
    limits.save(limit(Every::Day, 1), now, &utc).unwrap();
    let levels = |change: Change| change.notices.iter().map(|one| one.level).collect::<Vec<_>>();
    limits.add(None, internet(), 8 * GB - 1);
    assert_eq!(levels(limits.tick(now, &utc, true)), NONE);
    limits.add(None, internet(), 1);
    // Nobody is there, and then the computer starts again.
    assert_eq!(limits.tick(now, &utc, false), Change { stored: true, ..Change::default() });
    let mut limits = stored(&limits);
    assert_eq!(levels(limits.tick(now, &utc, false)), NONE);
    assert_eq!(levels(limits.tick(now, &utc, true)), [EARLY]);
    let mut limits = stored(&limits);
    assert_eq!(levels(limits.tick(now, &utc, true)), NONE);
    limits.add(None, internet(), 2 * GB);
    assert_eq!(levels(limits.tick(now, &utc, true)), [FULL]);
    assert_eq!(levels(limits.tick(now, &utc, true)), NONE);
    // A higher one can be reached again.
    let higher = Limit { id: 1, bytes: 12 * GB, ..limit(Every::Day, 1) };
    limits.save(higher, now, &utc).unwrap();
    assert_eq!(levels(limits.tick(now, &utc, true)), NONE);
    limits.add(None, internet(), 3 * GB);
    assert_eq!(levels(limits.tick(now, &utc, true)), [FULL]);
    // Only the last one counts, if both were missed. And not that of yesterday.
    limits.tick(now + DAY, &utc, false);
    limits.add(None, internet(), 11 * GB);
    limits.tick(now + DAY, &utc, false);
    limits.add(None, internet(), GB);
    assert_eq!(levels(stored(&limits).tick(now + DAY, &utc, true)), [FULL]);
    assert_eq!(levels(limits.tick(now + 2 * DAY, &utc, true)), NONE);
}

#[test]
fn a_clock_that_is_wrong() {
    let now = at(2026, 5, 5, 5);
    let mut limits = Limits::default();
    limits.save(limit(Every::Day, 1), now, &utc).unwrap();
    let mut limits_at = |time: i64, bytes: u64| {
        limits.add(None, internet(), bytes);
        limits.tick(time, &utc, true);
        limits.used()[0].1
    };
    assert_eq!(limits_at(now, 5), 5);
    // The battery of the clock is empty, until the network tells the time.
    assert_eq!(limits_at(at(2020, 1, 1, 0), 1), 6);
    assert_eq!(limits_at(now, 1), 7);
    // It was too late, as with a clock in local time.
    assert_eq!(limits_at(now + DAY, 0), 0);
    assert_eq!(limits_at(now + DAY, 2), 2);
    assert_eq!(limits_at(now, 0), 9);
    // Set back over midnight, by a little.
    assert_eq!(limits_at(at(2026, 5, 6, 0), 0), 0);
    assert_eq!(limits_at(at(2026, 5, 6, 0) - 5, 0), 9);
    assert_eq!(limits_at(at(2026, 5, 6, 0), 0), 0);
    // Far in the future for two days, and then right: it follows, and keeps what was used.
    limits_at(at(2040, 1, 1, 0), 0);
    limits_at(at(2040, 1, 2, 0), 0);
    limits_at(at(2040, 1, 2, 0), 4);
    for second in 0..i64::from(PATIENCE) {
        assert_eq!(limits_at(at(2026, 5, 6, 1) + second, 0), 4);
    }
    limits_at(at(2026, 5, 6, 2), 0);
    assert_eq!(limits_at(at(2026, 5, 6, 3), 0), 4);
    assert_eq!(limits_at(at(2026, 5, 7, 0), 0), 0);
}

#[test]
fn goes_before_all_rules_but_those_of_the_system() {
    let now = at(2026, 5, 5, 5);
    let allow = || Rule { action: Action::Allow, ..Rule::default() };
    let names = Rule {
        app: Some("names".into()),
        origin: Origin::Factory,
        // Also if it is off.
        enabled: false,
        ..allow()
    };
    let rules = [
        names,
        Rule { remote: Remote::Multicast, origin: Origin::Factory, ..allow() },
        Rule { id: 1000, priority: true, ..allow() },
    ];
    let mut limits = Limits::default();
    let block = |limit| Limit { action: Reached::Block, ..limit };
    let id = limits.save(block(limit(Every::Day, 1)), now, &utc).unwrap();
    let denied = |limits: &Limits, app, address| {
        let found = limits.decide(&connection(app, address), &rules);
        assert!(found.is_none_or(|found| found == (Action::Deny, Source::Limit(id))));
        found.is_some()
    };
    assert!(!denied(&limits, "a", "1.1.1.1"));
    limits.add(None, internet(), 10 * GB);
    assert!(limits.tick(now, &utc, true).blocks);
    assert!(!limits.tick(now, &utc, true).blocks);
    assert!(denied(&limits, "a", "1.1.1.1") && denied(&limits, "a", "2606:4700::1111"));
    for address in ["192.168.1.1", "224.0.0.251", "127.0.0.1", "fe80::1"] {
        assert!(!denied(&limits, "a", address), "{address}");
    }
    assert!(!denied(&limits, "names", "1.1.1.1"));

    limits.lift(id, true).unwrap();
    assert!(limits.tick(now, &utc, true).blocks && !denied(&limits, "a", "1.1.1.1"));
    limits.lift(id, false).unwrap();
    assert!(denied(&limits, "a", "1.1.1.1"));
    // The next day, it works again.
    limits.lift(id, true).unwrap();
    limits.tick(now + DAY, &utc, true);
    assert!(!denied(&limits, "a", "1.1.1.1") && !limits.usages()[0].lifted);
    limits.add(None, internet(), 10 * GB);
    assert!(denied(&limits, "a", "1.1.1.1"));
    limits.save(Limit { id, ..limit(Every::Day, 1) }, now + DAY, &utc).unwrap();
    assert!(!denied(&limits, "a", "1.1.1.1"), "it only warns");

    limits.save(Limit { id, ..block(of("b", limit(Every::Day, 1))) }, now, &utc).unwrap();
    limits.add(Some("b"), internet(), 10 * GB);
    assert!(denied(&limits, "b", "1.1.1.1") && !denied(&limits, "a", "1.1.1.1"));
    assert!(cannot_block(&block(of("names", limit(Every::Day, 1))), &rules));
    assert!(!cannot_block(&of("names", limit(Every::Day, 1)), &rules));
    assert!(!cannot_block(&block(limit(Every::Day, 1)), &rules));
}

#[test]
fn changes_keep_what_was_used() {
    let now = at(2026, 5, 5, 5);
    let mut limits = Limits::default();
    let id = limits.save(limit(Every::Day, 1), now, &utc).unwrap();
    limits.complete(id, limits.incomplete()[0].1, std::iter::empty());
    limits.add(None, internet(), 7);
    let other = Limit { id, bytes: 99, ..limit(Every::Day, 1) };
    limits.save(other.clone(), now, &utc).unwrap();
    assert_eq!((limits.used(), limits.incomplete().len()), (vec![(1, 7)], 0));
    limits.replace(vec![other, Limit { id: 2, ..limit(Every::Week, 1) }], now, &utc);
    assert_eq!((limits.used(), limits.incomplete().len()), (vec![(1, 7), (2, 0)], 1));
    limits.save(Limit { id, ..limit(Every::Month, 1) }, now, &utc).unwrap();
    assert_eq!((limits.used()[0], limits.incomplete().len()), ((1, 0), 2));
    limits.delete(id).unwrap();
    assert!(limits.delete(id).is_err() && limits.lift(id, true).is_err());
    assert!(limits.save(Limit { id: 7, ..limit(Every::Day, 1) }, now, &utc).is_err());
    for wrong in [
        limit(Every::Week, 8),
        limit(Every::Month, 0),
        limit(Every::Month, 32),
        Limit { bytes: 0, ..limit(Every::Day, 1) },
        of("", limit(Every::Day, 1)),
    ] {
        assert!(limits.save(wrong.clone(), now, &utc).is_err(), "{wrong:?}");
    }
    for _ in 1..MOST {
        limits.save(limit(Every::Day, 1), now, &utc).unwrap();
    }
    assert!(limits.save(limit(Every::Day, 1), now, &utc).is_err());
}

#[test]
fn sizes() {
    for (text, bytes) in [
        ("5GB", 5 * GB),
        ("1.5 gb", 1_500_000_000),
        ("500MB", 500_000_000),
        ("2 TB", 2000 * GB),
        ("1GiB", 1 << 30),
        ("1kb", 1000),
    ] {
        assert_eq!(parse_size(text), Some(bytes), "{text}");
    }
    for wrong in ["", "5", "GB", "-5GB", "0GB", "5XB", "5 GBB", "1.2.3GB", "99999999TB", "5ib"] {
        assert_eq!(parse_size(wrong), None, "{wrong}");
    }
}

#[test]
fn says_it() {
    let limit = Limit { app_name: Some("Firefox".into()), ..of("a", limit(Every::Day, 1)) };
    let usage = |limit: &Limit, used| Usage { limit: limit.clone(), used, ..Usage::default() };
    assert_eq!(limit.amount_text(), "10\u{a0}GB a day");
    assert_eq!(usage(&limit, 3_200_000_000).text(), "3.2\u{a0}GB of 10\u{a0}GB today");
    let notice = Notice { usage: usage(&limit, 8 * GB), level: EARLY };
    assert_eq!(notice.title(), "Firefox has used 80% of its data");
    let all = Limit { app: None, app_name: None, action: Reached::Block, ..limit };
    let notice = Notice { usage: usage(&all, 10 * GB), level: FULL };
    assert!(notice.text().contains("until the end of the day"), "{}", notice.text());
}
