//! The tools that only look.

use super::{data, meant};
use crate::args::mode_name;
use crate::panel::action_name;
use crate::show::now;
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use snitch_core::client::Client;
use snitch_core::identity::App;
use snitch_core::net::{Direction, in_domain};
use snitch_core::protocol::{
    Entry, Event, ListInfo, ListKind, Mode, Period, Reply, Request, State,
};
use snitch_core::rules::{Action, Connection, Lifetime, Remote, Rule, Source};
use snitch_core::{about, i18n, tidy};
use std::collections::HashMap;

/// So that an answer stays small: a long one costs the user money and hides what matters.
pub const USUAL: usize = 25;
pub const MOST: usize = 200;
const APPS: usize = 15;
const NAMES: usize = 20;
const LAST: usize = 10;

pub fn arguments<T: DeserializeOwned>(given: Value) -> Result<T> {
    serde_json::from_value(given).context("wrong arguments")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Nothing {}

fn limited(limit: Option<usize>) -> Result<usize> {
    let limit = limit.unwrap_or(USUAL);
    ensure!((1..=MOST).contains(&limit), "wrong arguments: limit is from 1 to {MOST}");
    Ok(limit)
}

/// `None`: never.
fn ago(time: i64) -> Option<i64> {
    (time > 0).then(|| (now() - time).max(0))
}

fn contains(text: &str, part: &str) -> bool {
    text.to_lowercase().contains(&part.to_lowercase())
}

// ── What is shown in more than one place ─────────────────────────

fn app(app: &App) -> Value {
    json!({ "id": data(&app.id), "name": data(&app.name) })
}

fn connection(entry: &Entry) -> Value {
    json!({
        "id": entry.id,
        "app": app(&entry.app),
        "started_by": entry.via.as_deref().map(data),
        "server": data(&entry.server()),
        "direction": entry.direction,
        "protocol": entry.protocol,
        "port": entry.port,
        "country": entry.place.as_ref().map(|place| data(&place.country)).filter(|name| !name.is_empty()),
        "sent": entry.sent,
        "received": entry.received,
        "times_allowed": entry.allowed,
        "times_denied": entry.denied,
        "last_seconds_ago": ago(entry.last),
        "decision": entry.decision.map_or("no-rule", |(action, _)| action_name(action)),
    })
}

pub fn rule(rule: &Rule) -> Value {
    let named = |kind: &str, names: Vec<String>| {
        let more = names.len().saturating_sub(NAMES);
        let names: Vec<String> = names.iter().take(NAMES).map(|name| data(name)).collect();
        json!({ "kind": kind, "names": names, "more": (more > 0).then_some(more) })
    };
    let (ends, left) = match &rule.lifetime {
        Lifetime::Forever => ("never", None),
        Lifetime::Process { .. } => ("app-quits", None),
        Lifetime::Boot(_) => ("restart", None),
        Lifetime::Until(end) => ("time", Some((end - now()).max(0))),
    };
    json!({
        "id": rule.id,
        "enabled": rule.enabled,
        "action": rule.action,
        "app": rule.app.as_ref().map(|id| {
            json!({ "id": data(id), "name": rule.app_name.as_deref().map(data) })
        }),
        "program": rule.process.as_deref().map(data),
        "user": rule.user,
        "direction": rule.direction,
        "servers": match &rule.remote {
            Remote::Any => json!({ "kind": "any" }),
            Remote::Domains(names) => named("domains", names.clone()),
            Remote::Hosts(names) => named("hosts", names.clone()),
            Remote::Addresses(ranges) => {
                named("addresses", ranges.iter().map(ToString::to_string).collect())
            }
            Remote::LocalNetwork => json!({ "kind": "local-network" }),
            Remote::Multicast => json!({ "kind": "multicast" }),
            Remote::Broadcast => json!({ "kind": "broadcast" }),
        },
        "protocol": rule.protocol,
        "ports": rule.ports.map(|(low, high)| {
            if low == high { low.to_string() } else { format!("{low}-{high}") }
        }),
        "profile": rule.profile.as_deref().map(data),
        "ends": ends,
        "ends_in_seconds": left,
        "priority": rule.priority,
        "note": Some(data(&rule.notes_text())).filter(|note| !note.is_empty()),
        "from": rule.origin,
        "times_used": rule.uses,
        "last_used_seconds_ago": ago(rule.last_used),
    })
}

pub fn list(list: &ListInfo) -> Value {
    // The rest of the address can hold a key that is nobody's business.
    let address = list.url.split_once("://").map_or("", |(_, rest)| rest);
    let server = address.split(['/', '?', '#']).next().unwrap_or_default();
    json!({
        "id": list.id,
        "name": data(&list.name),
        "enabled": list.enabled,
        "entries": list.size,
        "from_server": data(server.rsplit('@').next().unwrap_or_default()),
        "updated_seconds_ago": ago(list.updated),
        "problem": list.problem.as_deref().map(data),
        "may_allow": (list.kind == ListKind::Rules).then_some(list.may_allow),
    })
}

/// The user is asked for the password once, the first time an assistant wants to know something.
pub fn client() -> Result<Client> {
    let mut client = Client::connect()?;
    crate::unlock(&mut client)?;
    Ok(client)
}

// ── The tools ────────────────────────────────────────────────────

pub fn status(given: Value) -> Result<Value> {
    let Nothing {} = arguments(given)?;
    let entries = crate::entries(&mut client()?)?;
    let (mut state, mut day, mut alerts) = (None, None, 0);
    client()?.watch(false, |event| {
        match event {
            Event::State(new) => state = Some(new),
            Event::Alert(_) => alerts += 1,
            Event::AlertOver(_) => alerts -= 1,
            Event::Tick { day: counts, .. } => day = Some(counts),
            Event::Forgotten(_)
            | Event::Log(_)
            | Event::Limit(_)
            | Event::NewApp(_)
            | Event::Notice(_) => {}
        }
        day.is_none()
    })?;
    let (Some(state), Some(day)) = (state, day) else { bail!("the service stopped") };
    let used = |all: usize, active: usize| json!({ "active": active, "total": all });
    let lists = |kind| {
        let of_kind = state.lists.iter().filter(|list| list.kind == kind);
        used(of_kind.clone().count(), of_kind.filter(|list| list.enabled).count())
    };
    Ok(json!({
        "version": state.version,
        "mode": mode_name(state.mode),
        "paused_seconds_left": state.paused_until.map_or(0, |end| (end - now()).max(0)),
        "profile": state.profile.as_deref().map(data),
        "last_24_hours": {
            "denied_by_lists": day.denied_by_lists,
            "denied_otherwise": day.denied_otherwise,
            "names_looked_up": day.lookups,
            "sent": day.sent,
            "received": day.received,
        },
        "rules": used(state.rules.len(), state.rules.iter().filter(|rule| rule.enabled).count()),
        "block_lists": lists(ListKind::Blocklist),
        "groups": lists(ListKind::Rules),
        "alerts_waiting": alerts,
        "unconfirmed_connections": entries.iter().filter(|entry| entry.unconfirmed).count(),
        "password_needed_for": state.settings.confirm,
        "problems": state.problems.iter().map(|key| data(&i18n::text(key))).collect::<Vec<_>>(),
    }))
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Sort {
    #[default]
    Recent,
    Sent,
    Received,
    Denied,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wanted {
    app: Option<String>,
    server: Option<String>,
    #[serde(default)]
    denied: bool,
    direction: Option<Direction>,
    since_minutes: Option<i64>,
    #[serde(default)]
    sort: Sort,
    limit: Option<usize>,
}

/// Of an app or an entry, to compare them.
#[derive(Default)]
struct Sum {
    connections: usize,
    last: i64,
    sent: u64,
    received: u64,
    denied: u64,
}

impl Sum {
    fn add(&mut self, entry: &Entry) {
        self.connections += 1;
        self.last = self.last.max(entry.last);
        self.sent += entry.sent;
        self.received += entry.received;
        self.denied += entry.denied;
    }
    fn key(&self, sort: Sort) -> (u64, i64) {
        let first = match sort {
            Sort::Recent => 0,
            Sort::Sent => self.sent,
            Sort::Received => self.received,
            Sort::Denied => self.denied,
        };
        (first, self.last)
    }
}

pub fn connections(given: Value) -> Result<Value> {
    let wanted: Wanted = arguments(given)?;
    let limit = limited(wanted.limit)?;
    let mut client = client()?;
    let mut entries = crate::entries(&mut client)?;
    if let Some(minutes) = wanted.since_minutes {
        ensure!(
            (1..=527_040).contains(&minutes),
            "wrong arguments: since_minutes is at most a year"
        );
        let (to, step) = (now(), minutes * 60);
        let period = Period { from: to - step, to, step, entries: None };
        let Reply::Traffic(traffic) = client.request(&Request::Traffic(period))? else {
            bail!("the service has another version");
        };
        entries.retain(|entry| entry.last >= to - step);
        if wanted.denied {
            entries.retain(|entry| entry.last_denied >= to - step);
        }
        for entry in &mut entries {
            (entry.sent, entry.received) =
                traffic.totals.get(&entry.id).copied().unwrap_or_default();
        }
    }
    entries.retain(|entry| {
        wanted
            .app
            .as_ref()
            .is_none_or(|app| contains(&entry.app.name, app) || contains(&entry.app.id, app))
            && wanted.server.as_ref().is_none_or(|server| {
                contains(&entry.server(), server) || entry.address.to_string().contains(server)
            })
            && wanted.direction.is_none_or(|direction| direction == entry.direction)
            && (!wanted.denied || entry.denied > 0)
    });
    entries.sort_by_cached_key(|entry| {
        let mut sum = Sum::default();
        sum.add(entry);
        std::cmp::Reverse(sum.key(wanted.sort))
    });
    let mut sums: HashMap<&str, (&App, Sum)> = HashMap::new();
    for entry in &entries {
        let (_, sum) = sums.entry(&entry.app.id).or_insert((&entry.app, Sum::default()));
        sum.add(entry);
    }
    let mut apps: Vec<(&App, Sum)> = sums.into_values().collect();
    apps.sort_by_key(|(app, sum)| (std::cmp::Reverse(sum.key(wanted.sort)), app.id.clone()));
    let summary = |(one, sum): &(&App, Sum)| {
        json!({
            "app": app(one),
            "connections": sum.connections,
            "sent": sum.sent,
            "received": sum.received,
            "times_denied": sum.denied,
            "last_seconds_ago": ago(sum.last),
        })
    };
    Ok(json!({
        "total": entries.len(),
        "apps_total": apps.len(),
        "apps": apps.iter().take(APPS).map(summary).collect::<Vec<_>>(),
        "connections": entries.iter().take(limit).map(connection).collect::<Vec<_>>(),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Which {
    connection: Option<u64>,
    app: Option<String>,
}

pub fn details(given: Value) -> Result<Value> {
    let mut client = client()?;
    match arguments(given)? {
        Which { connection: Some(id), app: None } => one_connection(&mut client, id),
        Which { connection: None, app: Some(app) } => one_app(&mut client, &app),
        _ => bail!("wrong arguments: give either connection or app"),
    }
}

fn one_connection(client: &mut Client, id: u64) -> Result<Value> {
    let entries = crate::entries(client)?;
    let entry =
        entries.iter().find(|entry| entry.id == id).context("there is no such connection")?;
    let mut shown = connection(entry);
    shown["address"] = json!(entry.address);
    shown["domain"] = data(&entry.domain()).into();
    shown["city"] =
        json!(entry.place.as_ref().map(|place| data(&place.city)).filter(|name| !name.is_empty()));
    shown["program"] = data(&entry.path).into();
    shown["user"] = entry.user.into();
    shown["first_seconds_ago"] = json!(ago(entry.first));
    shown["about"] = json!(about::server(entry).map(|(_, key)| data(&i18n::text(key))));
    let state = client.state()?;
    Ok(json!({
        "app": app(&entry.app),
        "kind": entry.app.kind,
        "about": about::program(entry).map(|key| data(&i18n::text(key))),
        "connection": shown,
        "decision": decision(client, &state, entry)?,
    }))
}

/// Which one it was, and why not another.
fn decision(client: &mut Client, state: &State, entry: &Entry) -> Result<Value> {
    let connection = Connection {
        app: entry.app.id.clone(),
        process: entry.process.clone(),
        pid: entry.pid,
        user: entry.user,
        direction: entry.direction,
        host: entry.host.clone(),
        address: entry.address,
        port: entry.port,
        protocol: entry.protocol,
    };
    let source = entry.decision.map(|(_, source)| source);
    let profile = state.profile.as_deref();
    let fitting = state
        .rules
        .iter()
        .filter(|rule| source != Some(Source::Rule(rule.id)) && rule.matches(&connection, profile));
    let others: Vec<u64> = fitting.map(|rule| rule.id).take(NAMES).collect();
    let named = |id| {
        let list = state.lists.iter().find(|list| list.id == id);
        list.map(|list| json!({ "id": id, "name": data(&list.name) }))
    };
    let (by, decider, list, why) = match source {
        Some(Source::Rule(id)) => {
            let found = state.rules.iter().find(|rule| rule.id == id);
            ("rule", found.map(rule), None, found.map_or("This rule is gone by now.", why))
        }
        Some(Source::Limit(_)) => (
            "limit",
            None,
            None,
            "A data limit is used up, so it denies until its next period starts.",
        ),
        Some(Source::Blocklist(id)) => (
            "block-list",
            None,
            named(id),
            "The server is on this block list, and no rule is more specific about it.",
        ),
        Some(Source::Group(id, at)) => {
            let Reply::Rules(rules) = client.request(&Request::GroupRules(id))? else {
                bail!("the service has another version");
            };
            let found = rules.get(at as usize).map(|found| {
                let mut found = rule(found);
                found["from"] = "group".into();
                found
            });
            let why = "A rule of this group is about it. Groups only count where no rule of the \
                user and no block list says anything.";
            ("group", found, named(id), why)
        }
        None => (
            "mode",
            None,
            None,
            match state.mode {
                Mode::SilentAllow => {
                    "No rule or list is about it, and the mode allows what has no rule."
                }
                Mode::SilentDeny => {
                    "No rule or list is about it, and the mode denies what has no rule."
                }
                Mode::Alert => "No rule or list is about it, so the mode asks the user.",
            },
        ),
    };
    let action = entry.decision.map_or(
        match state.mode {
            Mode::Alert => Action::Ask,
            Mode::SilentAllow => Action::Allow,
            Mode::SilentDeny => Action::Deny,
        },
        |(action, _)| action,
    );
    Ok(json!({
        "action": action, "by": by, "why": why, "rule": decider, "list": list, "other_rules": others,
    }))
}

fn why(rule: &Rule) -> &'static str {
    if rule.priority {
        return "This rule has priority, so it goes before all that have none.";
    }
    match rule.remote {
        Remote::Addresses(_) => "This rule names the address, and nothing is more specific.",
        Remote::Hosts(_) => {
            "This rule names exactly this server. Only an address goes before that."
        }
        Remote::Domains(_) => {
            "This rule names a domain that the server is in, and no rule names the server or a \
             smaller domain."
        }
        Remote::LocalNetwork | Remote::Multicast | Remote::Broadcast => {
            "This rule is about this kind of network, and no rule names the server."
        }
        Remote::Any => {
            "This rule is about all servers, and no rule or list about this server is more specific."
        }
    }
}

fn one_app(client: &mut Client, given: &str) -> Result<Value> {
    let mut entries = crate::entries(client)?;
    let ids = entries.iter().map(|entry| entry.app.id.as_str());
    let names = entries.iter().filter(|entry| data(&entry.app.name).eq_ignore_ascii_case(given));
    let mut names = names.map(|entry| entry.app.id.as_str());
    let id = match (meant(ids, given), names.next()) {
        (Some(id), _) => id,
        (None, Some(id)) => {
            ensure!(names.all(|other| other == id), "several apps have this name: give the ID");
            id
        }
        _ => bail!("there is no app with this ID or name: look for it with connections"),
    };
    let id = id.to_owned();
    entries.retain(|entry| entry.app.id == id);
    entries.sort_by_key(|entry| std::cmp::Reverse(entry.last));
    let first = entries.first().context("this app is gone")?;
    let state = client.state()?;
    let rules: Vec<&Rule> =
        state.rules.iter().filter(|rule| rule.app.as_ref() == Some(&id)).collect();
    let mut sum = Sum::default();
    entries.iter().for_each(|entry| sum.add(entry));
    Ok(json!({
        "app": app(&first.app),
        "kind": first.app.kind,
        "about": about::program(first).map(|key| data(&i18n::text(key))),
        "summary": {
            "connections": entries.len(),
            "sent": sum.sent,
            "received": sum.received,
            "times_allowed": entries.iter().map(|entry| entry.allowed).sum::<u64>(),
            "times_denied": sum.denied,
            "last_ones": entries.iter().take(LAST).map(connection).collect::<Vec<_>>(),
            "rules_total": rules.len(),
            "rules": rules.iter().take(NAMES).map(|one| rule(one)).collect::<Vec<_>>(),
        },
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WantedRules {
    app: Option<String>,
    server: Option<String>,
    action: Option<Action>,
    #[serde(default)]
    only_suggestions: bool,
    limit: Option<usize>,
}

pub fn rules(given: Value) -> Result<Value> {
    let wanted: WantedRules = arguments(given)?;
    let limit = limited(wanted.limit)?;
    let state = client()?.state()?;
    let found: HashMap<u64, Value> =
        tidy::check(&state, now()).iter().map(|one| (one.id, crate::finding(one))).collect();
    let names = |rule: &Rule, server: &str| match &rule.remote {
        Remote::Domains(names) => {
            names.iter().any(|name| in_domain(server, name) || name.contains(server))
        }
        Remote::Hosts(names) => names.iter().any(|name| name.contains(server)),
        Remote::Addresses(ranges) => {
            server.parse().is_ok_and(|address| ranges.iter().any(|range| range.contains(address)))
        }
        _ => false,
    };
    let server = wanted.server.map(|server| server.to_lowercase());
    let fits = |rule: &&Rule| {
        wanted.app.as_ref().is_none_or(|app| {
            [&rule.app, &rule.app_name].into_iter().flatten().any(|name| contains(name, app))
        }) && server.as_ref().is_none_or(|server| names(rule, server))
            && wanted.action.is_none_or(|action| action == rule.action)
            && (!wanted.only_suggestions || found.contains_key(&rule.id))
    };
    let fitting: Vec<&Rule> = state.rules.iter().filter(fits).collect();
    let show = |one: &&Rule| {
        let mut shown = rule(one);
        if let Some(finding) = found.get(&one.id) {
            shown["suggestion"] = json!({
                "reason": finding["reason"], "by": finding["by"], "removable": finding["removable"],
            });
        }
        shown
    };
    Ok(json!({
        "total": fitting.len(),
        "rules": fitting.iter().take(limit).map(show).collect::<Vec<_>>(),
    }))
}

pub fn lists(given: Value) -> Result<Value> {
    let Nothing {} = arguments(given)?;
    let state = client()?.state()?;
    let of_kind = |kind| {
        let lists = state.lists.iter().filter(|list| list.kind == kind);
        lists.take(MOST).map(list).collect::<Vec<_>>()
    };
    let profile = |profile: &snitch_core::protocol::Profile| {
        json!({
            "name": data(&profile.name),
            "active": state.profile.as_ref() == Some(&profile.name),
            "mode": profile.mode.map(mode_name),
        })
    };
    Ok(json!({
        "block_lists": of_kind(ListKind::Blocklist),
        "groups": of_kind(ListKind::Rules),
        "profiles": state.profiles.iter().take(MOST).map(profile).collect::<Vec<_>>(),
    }))
}

pub fn alerts(given: Value) -> Result<Value> {
    let Nothing {} = arguments(given)?;
    let alerts = crate::waiting(client()?)?;
    let shown = alerts.iter().take(USUAL).map(|alert| {
        let left = (alert.expires - now()).max(0);
        json!({ "seconds_left": left, "connection": connection(&alert.entry) })
    });
    Ok(json!({ "total": alerts.len(), "alerts": shown.collect::<Vec<_>>() }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_in_addresses_stay_here() {
        let info = ListInfo {
            url: "https://me:secret@lists.example.org/a?key=secret".into(),
            ..ListInfo::default()
        };
        assert_eq!(list(&info)["from_server"], "lists.example.org");
    }

    #[test]
    fn long_rules_are_shortened() {
        let names = (0..50).map(|number| format!("{number}.example.org")).collect();
        let long = Rule { remote: Remote::Hosts(names), ..Rule::default() };
        let servers = &rule(&long)["servers"];
        assert_eq!(servers["names"].as_array().map(Vec::len), Some(NAMES));
        assert_eq!(servers["more"], 30);
    }
}
