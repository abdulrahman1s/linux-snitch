//! Answers for people.

use crate::panel::action_name;
use snitch_core::format::{ago, bytes, rate};
use snitch_core::limits::Usage;
use snitch_core::net::{Direction, Protocol};
use snitch_core::pause;
use snitch_core::protocol::{Entry, ListInfo, ListKind, State};
use snitch_core::rules::{Action, Lifetime, Origin, Remote, Rule, Source};
use snitch_core::tidy::{Finding, Reason, UNUSED_DAYS};
use snitch_core::{i18n, tr};

/// Names of programs and servers come from others, and could hold commands for the
/// terminal. The marks that Fluent puts around them only help where the text may go
/// from right to left.
pub fn clean(text: &str) -> String {
    let marks = ['\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}'];
    let keep = i18n::language().right_to_left;
    text.chars()
        .filter(|c| keep || !marks.contains(c))
        // The others turn what follows around, so that it reads as something else.
        .map(|c| match c {
            '\n' => c,
            '\u{202a}'..='\u{202e}' => '\u{fffd}',
            c if c.is_control() => '\u{fffd}',
            c => c,
        })
        .collect()
}

pub fn now() -> i64 {
    let time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    time.map_or(0, |time| time.as_secs() as i64)
}

/// Columns, as wide as their longest text. The last one may be longer.
pub fn table(rows: &[Vec<String>]) -> String {
    let rows: Vec<Vec<String>> = rows
        .iter()
        .map(|row| row.iter().map(|cell| clean(cell).replace('\n', " ")).collect())
        .collect();
    let columns = rows.iter().map(Vec::len).max().unwrap_or(0);
    let width = |column: usize| {
        rows.iter().filter_map(|row| row.get(column)).map(|cell| cell.chars().count()).max()
    };
    let widths: Vec<usize> = (0..columns).map(|column| width(column).unwrap_or(0)).collect();
    let mut text = String::new();
    for row in &rows {
        let line: Vec<String> =
            row.iter().zip(&widths).map(|(cell, width)| format!("{cell:<width$}")).collect();
        text.push_str(line.join("  ").trim_end());
        text.push('\n');
    }
    text
}

pub fn status(state: &State, entries: &[Entry]) -> String {
    let none = || tr!("cli-none");
    let (up, down) = entries.iter().fold((0, 0), |sum, e| (sum.0 + e.up, sum.1 + e.down));
    let unconfirmed = entries.iter().filter(|entry| entry.unconfirmed).count();
    let used = state.rules.iter().filter(|rule| rule.enabled).count();
    let lists = |kind| {
        let all = state.lists.iter().filter(|list| list.kind == kind);
        tr!(
            "cli-active",
            active = all.clone().filter(|list| list.enabled).count(),
            count = all.count()
        )
    };
    let mut rows = vec![
        vec![tr!("cli-mode"), i18n::text(state.mode.key())],
        vec![tr!("cli-profile"), state.profile.clone().unwrap_or_else(none)],
        vec![tr!("cli-network"), state.network.as_ref().map_or_else(none, |n| n.name.clone())],
        vec![tr!("cli-traffic"), format!("↑ {}  ↓ {}", rate(up), rate(down))],
        vec![tr!("cli-rules"), tr!("cli-active", active = used, count = state.rules.len())],
        vec![tr!("cli-lists"), lists(ListKind::Blocklist)],
        vec![tr!("cli-groups"), lists(ListKind::Rules)],
        vec![tr!("cli-unconfirmed"), unconfirmed.to_string()],
    ];
    if let Some(until) = state.paused_until {
        let left = pause::clock(until - now());
        rows.insert(1, vec![tr!("cli-paused"), tr!("cli-paused-for", left = left)]);
    }
    rows.extend(state.problems.iter().map(|key| vec![tr!("cli-problem"), i18n::text(key)]));
    table(&rows)
}

/// Was it only a pause that let the last one through?
fn by_pause(entry: &Entry) -> bool {
    entry.last_paused > 0 && entry.last_paused >= entry.last_allowed.max(entry.last_denied)
}

pub fn allowed(entry: &Entry) -> String {
    tr!(if by_pause(entry) { "cli-allowed-by-pause" } else { "cli-allowed" })
}

pub fn verdict(entry: &Entry) -> String {
    let rule = match entry.decision {
        Some((Action::Allow, _)) => tr!("cli-allowed"),
        Some((Action::Deny, Source::Limit(id))) => tr!("cli-denied-limit", id = id.to_string()),
        Some((Action::Deny, _)) => tr!("cli-denied"),
        Some((Action::Ask, _)) => tr!("cli-asks"),
        None => tr!("cli-no-rule"),
    };
    if by_pause(entry) { tr!("cli-rule-and-pause", rule = rule) } else { rule }
}

pub fn connections(entries: &[Entry]) -> String {
    let now = now();
    let mut rows = vec![vec![
        tr!("cli-app"),
        String::new(),
        tr!("cli-server"),
        tr!("cli-port"),
        tr!("cli-sent"),
        tr!("cli-received"),
        tr!("cli-last"),
        tr!("cli-rule"),
    ]];
    rows.extend(entries.iter().map(|entry| {
        vec![
            app(entry),
            arrow(entry.direction).into(),
            entry.server(),
            port(entry),
            bytes(entry.sent),
            bytes(entry.received),
            ago(now - entry.last),
            verdict(entry),
        ]
    }));
    table(&rows)
}

pub fn app(entry: &Entry) -> String {
    match &entry.via {
        Some(via) => tr!("cli-via", app = entry.app.name.as_str(), via = via.as_str()),
        None => entry.app.name.clone(),
    }
}

pub fn arrow(direction: Direction) -> &'static str {
    match direction {
        Direction::Out => "→",
        Direction::In => "←",
    }
}

pub fn port(entry: &Entry) -> String {
    match entry.protocol {
        Protocol::Icmp | Protocol::Other => entry.protocol.name().into(),
        _ => format!("{}/{}", entry.port, entry.protocol.name()),
    }
}

pub fn rules(rules: &[Rule]) -> String {
    let yes = |yes: bool| if yes { "✓" } else { "–" }.to_owned();
    let mut rows = vec![vec![
        "ID".into(),
        tr!("cli-on"),
        tr!("cli-action"),
        tr!("cli-app"),
        tr!("cli-what"),
        tr!("cli-origin"),
    ]];
    rows.extend(rules.iter().map(|rule| {
        let app = rule.app_name.as_ref().or(rule.app.as_ref());
        vec![
            rule.id.to_string(),
            yes(rule.enabled),
            tr!(&format!("cli-action-{}", action_name(rule.action))),
            app.cloned().unwrap_or_else(|| tr!("cli-any-app")),
            what(rule),
            tr!(match rule.origin {
                Origin::User => "cli-origin-user",
                Origin::Alert => "cli-origin-alert",
                Origin::Factory => "cli-origin-factory",
                Origin::System => "cli-origin-system",
            }),
        ]
    }));
    table(&rows)
}

/// Rules that could go, and why.
pub fn findings(rules: &[Rule], found: &[Finding]) -> String {
    let mut rows = vec![vec![
        "ID".into(),
        tr!("cli-action"),
        tr!("cli-app"),
        tr!("cli-what"),
        tr!("cli-tidy-reason"),
    ]];
    let rule = |id: u64| rules.iter().find(|rule| rule.id == id);
    rows.extend(found.iter().filter_map(|one| {
        let rule = rule(one.id)?;
        let app = rule.app_name.as_ref().or(rule.app.as_ref());
        Some(vec![
            rule.id.to_string(),
            tr!(&format!("cli-action-{}", action_name(rule.action))),
            app.cloned().unwrap_or_else(|| tr!("cli-any-app")),
            what(rule),
            match one.reason {
                Reason::Redundant { by } => tr!("cli-tidy-redundant", id = by.to_string()),
                Reason::NoProfile => tr!("cli-tidy-no-profile"),
                Reason::Unused => tr!("cli-tidy-unused", count = UNUSED_DAYS),
            },
        ])
    }));
    table(&rows)
}

/// The conditions of a rule besides the app, in short.
fn what(rule: &Rule) -> String {
    let some = |names: &[String]| match names {
        [first, rest @ ..] if !rest.is_empty() => {
            tr!("cli-more", first = first.as_str(), count = rest.len())
        }
        names => names.concat(),
    };
    let mut parts = vec![match &rule.remote {
        Remote::Any => tr!("cli-any-server"),
        Remote::Domains(names) => tr!("cli-domain", name = some(names)),
        Remote::Hosts(names) => some(names),
        Remote::Addresses(ranges) => {
            some(&ranges.iter().map(ToString::to_string).collect::<Vec<_>>())
        }
        Remote::LocalNetwork => tr!("cli-local"),
        Remote::Multicast => tr!("cli-multicast"),
        Remote::Broadcast => tr!("cli-broadcast"),
    }];
    parts.extend(rule.direction.map(|direction| arrow(direction).to_owned()));
    parts.extend(rule.protocol.map(|protocol| protocol.name().to_owned()));
    parts.extend(
        rule.ports.map(
            |(low, high)| {
                if low == high { low.to_string() } else { format!("{low}-{high}") }
            },
        ),
    );
    parts.extend(rule.profile.as_ref().map(|name| tr!("cli-in-profile", name = name.as_str())));
    parts.extend(rule.priority.then(|| tr!("cli-priority")));
    parts.extend(match rule.lifetime {
        Lifetime::Forever => None,
        Lifetime::Process { .. } => Some(tr!("cli-until-quit")),
        Lifetime::Boot(_) => Some(tr!("cli-until-restart")),
        Lifetime::Until(end) => {
            Some(tr!("cli-minutes-left", count = ((end - now()) / 60).max(0) + 1))
        }
    });
    parts.join(", ")
}

/// The rules of a group, and why others are not among them.
pub fn group(info: &ListInfo, rules: &[Rule]) -> String {
    let mut rows = vec![vec![tr!("cli-on"), tr!("cli-action"), tr!("cli-app"), tr!("cli-what")]];
    rows.extend(rules.iter().map(|rule| {
        let counts = rule.enabled && (rule.action == Action::Deny || info.may_allow);
        vec![
            if counts { "✓" } else { "–" }.into(),
            tr!(&format!("cli-action-{}", action_name(rule.action))),
            rule.app.clone().unwrap_or_else(|| tr!("cli-any-app")),
            what(rule),
        ]
    }));
    let skipped = info.skipped.iter().map(|(why, count)| tr!(why.key(), count = *count));
    let skipped: Vec<String> = skipped.collect();
    let mut text = table(&rows);
    if !skipped.is_empty() {
        text += &clean(&format!("\n{}:\n  {}\n", tr!("cli-skipped"), skipped.join("\n  ")));
    }
    text
}

pub fn lists(lists: &[ListInfo], kind: ListKind) -> String {
    let now = now();
    let mut rows = vec![vec![
        "ID".into(),
        tr!("cli-on"),
        tr!("cli-name"),
        tr!("cli-size"),
        tr!("cli-updated"),
        "URL".into(),
    ]];
    if kind == ListKind::Rules {
        rows[0].splice(4..4, [tr!("cli-skipped"), tr!("cli-may-allow")]);
        rows[0][3] = tr!("cli-rules");
    }
    rows.extend(lists.iter().map(|list| {
        let updated = match &list.problem {
            Some(problem) => problem.clone(),
            None if list.updated == 0 => tr!("cli-never"),
            None => ago(now - list.updated),
        };
        let yes = |yes: bool| if yes { "✓" } else { "–" }.to_owned();
        let mut row = vec![
            list.id.to_string(),
            yes(list.enabled),
            list.name.clone(),
            list.size.to_string(),
            updated,
            list.url.clone(),
        ];
        if kind == ListKind::Rules {
            let skipped: usize = list.skipped.values().sum();
            row.splice(4..4, [skipped.to_string(), yes(list.may_allow)]);
        }
        row
    }));
    table(&rows)
}

pub fn limits(usages: &[Usage]) -> String {
    let now = now();
    let mut rows = vec![vec![
        "ID".into(),
        tr!("cli-app"),
        tr!("cli-limit"),
        tr!("cli-used"),
        "%".into(),
        tr!("cli-state"),
        String::new(),
    ]];
    rows.extend(usages.iter().map(|usage| {
        vec![
            usage.limit.id.to_string(),
            usage.limit.app_text(),
            usage.limit.amount_text(),
            bytes(usage.used),
            usage.percent().to_string(),
            usage.state_text(),
            usage.again_text(now),
        ]
    }));
    table(&rows) + &clean(&format!("\n{}\n", tr!("limit-about")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_controls_the_terminal() {
        assert_eq!(clean("a\u{1b}[31mb\u{2068}c\u{2069}"), "a\u{fffd}[31mbc");
        assert_eq!(table(&[vec!["a\nb".into(), "c".into()]]), "a b  c\n");
    }
}
