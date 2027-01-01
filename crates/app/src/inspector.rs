//! The panel on the right: a summary, or what is known about the chosen rows.

use crate::filter::{Scope, denied};
use crate::icons;
use crate::model::{Item, Key, Level, Model, app_name, country_title};
use crate::origin::{Found, Source};
use gtk::prelude::*;
use gtk::{glib, pango};
use snitch_core::about;
use snitch_core::identity::App;
use snitch_core::limits::{EARLY, FULL, Limit, Usage};
use snitch_core::net::Direction;
use snitch_core::protocol::{Entry, ListKind, State};
use snitch_core::rules::{Action as Verdict, Connection, Origin, Remote, Rule, Source as Decided};
use snitch_core::{format, tr};
use snitch_manage::AskCard;
use snitch_map::{city_name, country_name};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

/// What a click on a line does.
#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    Incoming,
    Denied,
    Unconfirmed,
    Search(Scope, String),
    Rule(u64),
    Rules(String),
    /// The form for it. Without an `id` it is a new one.
    Limit(Box<Limit>),
    Back,
}

#[derive(Clone, Debug, PartialEq)]
enum Picture {
    App(App),
    Site(String),
    Symbol(&'static str),
    /// The code of a country.
    Flag(String),
    None,
}

impl Picture {
    fn show(&self, image: &gtk::Image) {
        match self {
            Self::App(app) => icons::show(image, app),
            Self::Site(domain) => icons::show_site(image, domain),
            Self::Symbol(name) => icons::show_symbol(image, name),
            Self::Flag(code) => icons::show_flag(image, code),
            Self::None => {}
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Line {
    Heading(String),
    /// An icon with a text.
    Stat {
        icon: &'static str,
        text: String,
    },
    /// Something with its traffic.
    Ranked {
        picture: Picture,
        name: String,
        detail: String,
    },
    /// How much of a data limit is used.
    Used {
        name: String,
        detail: String,
        percent: u64,
        level: u8,
    },
    Fact {
        name: String,
        values: Vec<String>,
    },
    /// A text that needs the whole width.
    About {
        name: String,
        text: String,
    },
    Note(String),
}

impl Line {
    fn kind(&self) -> u8 {
        match self {
            Self::Heading(_) => 0,
            Self::Stat { .. } => 1,
            Self::Ranked { .. } => 2,
            Self::Note(_) => 3,
            Self::Used { .. } => 4,
            Self::About { .. } => 5,
            // A label for each value, so that each is aligned by itself.
            Self::Fact { values, .. } => 6 + values.len() as u8,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Section {
    title: String,
    lines: Vec<(Line, Option<Action>)>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Content {
    icon: Picture,
    title: String,
    subtitle: String,
    amounts: (u64, u64),
    rates: (u64, u64),
    sections: Vec<Section>,
}

/// The three with the most traffic.
fn top<'a, K: std::hash::Hash + Eq + Ord + Clone>(
    model: &Model,
    items: &[&'a Item],
    key: impl Fn(&'a Item) -> Option<K>,
) -> Vec<(K, u64, u64, &'a Item)> {
    let mut sums: HashMap<K, (u64, u64, &Item)> = HashMap::new();
    for item in items {
        let Some(key) = key(item) else { continue };
        let (up, down) = model.amounts(&item.entry);
        let sum = sums.entry(key).or_insert((0, 0, item));
        sum.0 += up;
        sum.1 += down;
    }
    let mut list: Vec<_> =
        sums.into_iter().map(|(key, (up, down, item))| (key, up, down, item)).collect();
    list.sort_by(|a, b| (b.1 + b.2).cmp(&(a.1 + a.2)).then_with(|| a.0.cmp(&b.0)));
    list.retain(|(_, up, down, _)| up + down > 0);
    list.truncate(3);
    list
}

fn traffic(up: u64, down: u64) -> String {
    tr!("down-and-up", up = format::bytes(up), down = format::bytes(down))
}

fn sums(model: &Model, items: &[&Item]) -> ((u64, u64), (u64, u64)) {
    items.iter().fold(((0, 0), (0, 0)), |(amounts, rates), item| {
        let (up, down) = model.amounts(&item.entry);
        ((amounts.0 + up, amounts.1 + down), (rates.0 + item.entry.up, rates.1 + item.entry.down))
    })
}

/// The limits of an app, then those of all together, and a way to add one.
fn limits(state: &State, app: Option<&App>, now: i64) -> Section {
    let of = |id: Option<String>| state.limits.iter().filter(move |usage| usage.limit.app == id);
    let line = |usage: &Usage| {
        let limit = &usage.limit;
        let name = if app.is_some() && limit.app.is_some() {
            usage.text()
        } else {
            tr!("limit-of", app = limit.app_text(), used = usage.text())
        };
        let again = usage.again_text(now);
        let detail = if limit.enabled {
            tr!("limit-state", state = usage.state_text(), again = again)
        } else {
            usage.state_text()
        };
        let (percent, level) = (usage.percent().min(100), usage.level());
        (Line::Used { name, detail, percent, level }, Some(Action::Limit(Box::new(limit.clone()))))
    };
    let mut lines = Vec::new();
    if let Some(app) = app {
        lines.extend(of(Some(app.id.clone())).map(line));
        let new = Limit {
            app: Some(app.id.clone()),
            app_name: Some(app.name.clone()),
            bytes: 5_000_000_000,
            ..Limit::default()
        };
        if lines.is_empty() {
            let text = tr!("limits-set");
            lines.push((Line::Stat { icon: "limit", text }, Some(Action::Limit(Box::new(new)))));
        }
    }
    lines.extend(of(None).filter(|usage| usage.limit.enabled).map(line));
    Section { title: tr!("limits-section"), lines }
}

pub fn summary(model: &Model, items: &[&Item], state: Option<&State>, now: i64) -> Content {
    let programs: HashSet<&str> = items.iter().map(|item| item.entry.app.id.as_str()).collect();
    let domains: HashSet<&str> = items.iter().map(|item| item.domain.as_str()).collect();
    let (amounts, rates) = sums(model, items);
    let count = |fits: fn(&Item) -> bool| items.iter().filter(|item| fits(item)).count();
    let stat = |icon, key: &str, count, action| {
        (Line::Stat { icon, text: tr!(key, count = count) }, Some(action))
    };
    let mut statistics = Vec::new();
    let mut ranking = |title: &str, lines: Vec<(Line, Option<Action>)>| {
        if !lines.is_empty() {
            statistics.push((Line::Heading(tr!(title)), None));
            statistics.extend(lines);
        }
    };
    let programs_top = top(model, items, |item| Some(item.entry.app.id.as_str()));
    ranking(
        "top-programs",
        programs_top
            .into_iter()
            .map(|(_, up, down, item)| {
                let app = item.entry.app.clone();
                let name = app_name(&app);
                let action = Action::Search(Scope::Program, app.name.clone());
                (
                    Line::Ranked { picture: Picture::App(app), name, detail: traffic(up, down) },
                    Some(action),
                )
            })
            .collect(),
    );
    let plain = |scope: Scope, list: Vec<(&str, u64, u64, &Item)>| -> Vec<_> {
        list.into_iter()
            .map(|(name, up, down, item)| {
                let name = match scope {
                    Scope::Country => country_name(name).to_owned(),
                    _ => name.to_owned(),
                };
                let picture = match scope {
                    Scope::Server => Picture::Site(name.clone()),
                    Scope::Country => Picture::Flag(country_code(item)),
                    _ => Picture::None,
                };
                let action = Action::Search(scope, name.clone());
                (Line::Ranked { picture, name, detail: traffic(up, down) }, Some(action))
            })
            .collect()
    };
    let named = |item: &'_ Item| item.entry.host.is_some();
    let domains_top = top(model, items, |item| named(item).then_some(item.domain.as_str()));
    ranking("top-domains", plain(Scope::Server, domains_top));
    let countries = top(model, items, |item| {
        let country = item.entry.place.as_ref().map(|place| place.country.as_str());
        country.filter(|country| !country.is_empty())
    });
    ranking("top-countries", plain(Scope::Country, countries));
    let mut sections = vec![Section {
        title: tr!("connections"),
        lines: vec![
            stat("denied", "count-denied", count(denied), Action::Denied),
            stat(
                "unconfirmed",
                "count-unconfirmed",
                count(|item| item.entry.unconfirmed),
                Action::Unconfirmed,
            ),
            stat(
                "incoming",
                "count-incoming",
                count(|item| item.entry.direction == Direction::In),
                Action::Incoming,
            ),
        ],
    }];
    sections.extend(state.map(|state| limits(state, None, now)));
    if !statistics.is_empty() {
        sections.push(Section { title: tr!("statistics"), lines: statistics });
    }
    Content {
        icon: Picture::Symbol("summary"),
        title: tr!("summary"),
        subtitle: tr!(
            "summary-counts",
            programs = tr!("count-programs", count = programs.len()),
            domains = tr!("count-domains", count = domains.len())
        ),
        amounts,
        rates,
        sections,
    }
}

/// Up to four values, and how many more there are.
fn listed(values: impl Iterator<Item = String>) -> Vec<String> {
    let values: BTreeSet<String> = values.filter(|value| !value.is_empty()).collect();
    let more = values.len().saturating_sub(4);
    let mut values: Vec<String> = values.into_iter().take(4).collect();
    if more > 0 {
        values.push(tr!("and-more", count = more));
    }
    values
}

fn user_name(id: u32, demo: bool) -> String {
    match id {
        0 => "root".into(),
        _ if demo => "alice".into(),
        _ if Some(id) == own_user() => glib::user_name().to_string_lossy().into_owned(),
        _ => id.to_string(),
    }
}

fn own_user() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").ok().map(|own| own.uid())
}

fn country_code(item: &Item) -> String {
    item.entry.place.as_ref().map_or_else(String::new, |place| place.code.clone())
}

fn programs(items: &[&Item]) -> String {
    let apps: HashSet<&str> = items.iter().map(|item| item.entry.app.id.as_str()).collect();
    tr!("count-programs", count = apps.len())
}

/// What the program or the servers are for, if all of them are known by one name.
fn explained(keys: &[Key], items: &[&Item]) -> Vec<(Line, Option<Action>)> {
    let [key] = keys else { return Vec::new() };
    let line = |name: String, key: &str| (Line::About { name, text: tr!(key) }, None);
    let servers: BTreeSet<_> = items.iter().map(|item| about::server(&item.entry)).collect();
    let most = if key.level() == Level::App { 1 } else { 3 };
    let mut lines = Vec::new();
    if let (Level::App, Some(first)) = (key.level(), items.first()) {
        let text = about::program(&first.entry);
        let same = items.iter().all(|item| about::program(&item.entry) == text);
        lines.extend(text.filter(|_| same).map(|text| line(app_name(&first.entry.app), text)));
    }
    if servers.len() <= most {
        lines.extend(servers.into_iter().flatten().map(|(name, text)| line(name, text)));
    }
    lines
}

/// The connection that a question could be about: the last one, if all are of one app
/// and go to the same domain. The text stays the same while that is chosen.
pub fn asked_about(keys: &[Key], items: &[&Item]) -> Option<(String, Entry)> {
    let [key] = keys else { return None };
    let last = items.iter().max_by_key(|item| item.entry.last)?;
    let what = |item: &Item| {
        let entry = &item.entry;
        (entry.app.id.clone(), item.domain.clone(), entry.direction)
    };
    let same = |item: &&Item| what(item) == what(last);
    items.iter().all(same).then(|| (format!("{key:?}"), last.entry.clone()))
}

pub fn details(
    model: &Model,
    keys: &[Key],
    items: &[&Item],
    state: Option<&State>,
    origin: Option<&Found>,
    now: i64,
) -> Content {
    let (amounts, rates) = sums(model, items);
    let newest = items.iter().max_by_key(|item| item.entry.last).map(|item| &item.entry);
    let (icon, title, subtitle) = match (keys, newest) {
        ([key], Some(entry)) => {
            let app = app_name(&entry.app);
            match key.level() {
                Level::App => {
                    let servers: HashSet<String> =
                        items.iter().map(|item| item.entry.server()).collect();
                    (
                        Picture::App(entry.app.clone()),
                        app,
                        tr!("count-servers", count = servers.len()),
                    )
                }
                Level::Domain | Level::Server => {
                    let inside = key.app().map_or_else(|| programs(items), |_| app);
                    (Picture::Site(entry.domain()), key.name().to_owned(), inside)
                }
                Level::Country => {
                    let code = entry.place.as_ref().map(|place| place.code.clone());
                    let picture = code.map_or(Picture::Symbol("globe"), Picture::Flag);
                    (picture, country_title(key.name()), programs(items))
                }
            }
        }
        _ => (Picture::Symbol("summary"), tr!("count-chosen", count = keys.len()), String::new()),
    };
    let facts = |list: Vec<(&str, Vec<String>)>| {
        list.into_iter()
            .filter(|(_, values)| !values.is_empty())
            .map(|(name, values)| (Line::Fact { name: tr!(name), values }, None))
            .collect::<Vec<_>>()
    };
    let demo = crate::is_demo();
    let entries = || items.iter().map(|item| &item.entry);
    let time = |time: i64| if time > 0 { format::ago(now - time) } else { String::new() };
    let one = |value: String| if value.is_empty() { Vec::new() } else { vec![value] };
    let service = |item: &&Item| {
        let entry = &item.entry;
        match entry.port {
            0 => entry.protocol.name().to_owned(),
            port => format!("{} {port}", entry.protocol.name()),
        }
    };
    let place = |item: &&Item| {
        let place = item.entry.place.as_ref();
        place.map_or_else(String::new, |place| {
            let parts = [city_name(&place.city), country_name(&place.country)];
            let parts: Vec<&str> = parts.into_iter().filter(|part| !part.is_empty()).collect();
            parts.join(&tr!("list-comma"))
        })
    };
    let mut sections = vec![Section { title: tr!("about"), lines: explained(keys, items) }];
    let one_app = entries().all(|entry| items[0].entry.app.id == entry.app.id);
    let program = Section {
        title: tr!("program"),
        lines: facts(vec![
            ("fact-file", listed(entries().map(|entry| entry.path.clone()))),
            ("fact-via", listed(entries().filter_map(|entry| entry.via.clone()))),
            ("fact-user", listed(entries().map(|entry| user_name(entry.user, demo)))),
            ("fact-process", one(newest.map_or_else(String::new, |entry| entry.pid.to_string()))),
            (
                "fact-id",
                newest
                    .filter(|_| keys.len() == 1)
                    .map_or_else(Vec::new, |entry| one(entry.app.id.clone())),
            ),
        ]),
    };
    // Which program it is comes first, but of many there is little to say.
    if one_app {
        sections.push(program.clone());
        sections.push(Section { title: tr!("origin"), lines: origin.map_or_else(Vec::new, from) });
    }
    sections.push(Section {
        title: tr!("connections"),
        lines: facts(vec![
            ("fact-last", one(time(entries().map(|entry| entry.last).max().unwrap_or(0)))),
            ("fact-first", one(time(entries().map(|entry| entry.first).min().unwrap_or(0)))),
            (
                "fact-allowed",
                one(times(
                    entries().map(|entry| entry.allowed).sum(),
                    time(entries().map(|entry| entry.last_allowed).max().unwrap_or(0)),
                )),
            ),
            (
                "fact-denied",
                one(times(
                    entries().map(|entry| entry.denied).sum(),
                    time(entries().map(|entry| entry.last_denied).max().unwrap_or(0)),
                )),
            ),
            ("pause-fact", one(time(entries().map(|entry| entry.last_paused).max().unwrap_or(0)))),
        ]),
    });
    if let Some(state) = state {
        sections.push(Section { title: tr!("rules"), lines: rules(items, state) });
        let app = items.first().map(|item| &item.entry.app);
        let same = |app: &&App| items.iter().all(|item| item.entry.app.id == app.id);
        if let Some(app) = app.filter(same) {
            sections.push(limits(state, Some(app), now));
        }
    }
    sections.push(Section {
        title: tr!("server"),
        lines: facts(vec![
            ("fact-names", listed(entries().filter_map(|entry| entry.host.clone()))),
            ("fact-addresses", listed(entries().map(|entry| entry.address.to_string()))),
            ("fact-services", listed(items.iter().map(service))),
            ("fact-places", listed(items.iter().map(place))),
        ]),
    });
    if !one_app {
        sections.push(program);
    }
    Content { icon, title, subtitle, amounts, rates, sections }
}

/// Who stands behind the program file.
fn from(found: &Found) -> Vec<(Line, Option<Action>)> {
    let Found::Known(origin) = found else {
        return vec![(Line::Note(tr!("origin-searching")), None)];
    };
    let mut lines = Vec::new();
    let mut fact = |name: &str, values: Vec<String>| {
        if values.iter().any(|value| !value.is_empty()) {
            lines.push((Line::Fact { name: tr!(name), values }, None));
        }
    };
    if origin.source == Source::Nobody {
        return vec![(Line::Note(tr!("origin-nobody")), None)];
    }
    fact("fact-source", vec![tr!(origin.source.key())]);
    fact("fact-package", vec![origin.package.clone()]);
    fact("fact-from", vec![origin.from.clone()]);
    fact("fact-signed", origin.signed.clone());
    if origin.built_here {
        fact("fact-signed", vec![tr!("origin-built-here")]);
    }
    let (icon, text) = match origin.same {
        Some(true) => ("said-allow", "origin-same"),
        Some(false) => ("said-deny", "origin-changed"),
        None => return lines,
    };
    lines.push((Line::Stat { icon, text: tr!(text) }, None));
    lines
}

fn times(count: u64, last: String) -> String {
    match count {
        0 => String::new(),
        _ => tr!("times-and-last", times = tr!("count-times", count = count), last = last),
    }
}

/// The ones that decide about these connections now, then the others that fit them.
fn rules(items: &[&Item], state: &State) -> Vec<(Line, Option<Action>)> {
    let deciding: BTreeSet<u64> = items
        .iter()
        .filter_map(|item| match item.entry.decision {
            Some((_, Decided::Rule(id))) => Some(id),
            _ => None,
        })
        .collect();
    let apps: BTreeSet<&str> = items.iter().map(|item| item.entry.app.id.as_str()).collect();
    let connections: Vec<_> = items.iter().map(|item| connection(&item.entry)).collect();
    let icon = |action: Verdict| match action {
        Verdict::Allow => "said-allow",
        Verdict::Deny => "said-deny",
        Verdict::Ask => "said-ask",
    };
    let line = |rule: &Rule| {
        let action = (rule.origin != Origin::System).then_some(Action::Rule(rule.id));
        let text = match rule.app {
            Some(_) => describe(rule),
            None => tr!("rule-every-app", server = describe(rule)),
        };
        (Line::Stat { icon: icon(rule.action), text }, action)
    };
    let mut lines: Vec<_> =
        state.rules.iter().filter(|rule| deciding.contains(&rule.id)).map(line).collect();
    let others = state.rules.iter().filter(|rule| {
        !deciding.contains(&rule.id)
            && rule.app.as_deref().is_none_or(|app| apps.contains(app))
            && connections.iter().any(|one| rule.matches(one, state.profile.as_deref()))
    });
    lines.extend(others.take(MOST_RULES.saturating_sub(lines.len())).map(line));
    let lists: BTreeMap<u64, Verdict> = items
        .iter()
        .filter_map(|item| match item.entry.decision {
            Some((action, Decided::Blocklist(id) | Decided::Group(id, _))) => Some((id, action)),
            _ => None,
        })
        .collect();
    for list in &state.lists {
        let Some(action) = lists.get(&list.id) else { continue };
        let icon = icon(*action);
        let text = match list.kind {
            ListKind::Rules => tr!("rules-of-group", name = list.name.as_str()),
            _ => tr!("rules-of-list", name = list.name.as_str()),
        };
        lines.push((Line::Stat { icon, text }, None));
    }
    let limits = state.limits.iter().filter(|usage| {
        let id = Decided::Limit(usage.limit.id);
        items.iter().any(|item| matches!(item.entry.decision, Some((_, source)) if source == id))
    });
    for limit in limits.map(|usage| &usage.limit) {
        let text = tr!("limits-decides", limit = limit.amount_text());
        let action = Action::Limit(Box::new(limit.clone()));
        lines.insert(0, (Line::Stat { icon: "limit", text }, Some(action)));
    }
    let outgoing = items.iter().any(|item| item.entry.direction == Direction::Out);
    if outgoing && state.paused_until.is_some() {
        lines.insert(0, (Line::Note(tr!("pause-rules")), None));
    } else if lines.is_empty() {
        lines.push((Line::Note(tr!("no-rules", mode = tr!(state.mode.key()))), None));
    }
    if let (1, Some(app)) = (apps.len(), apps.first()) {
        let text = tr!("all-rules");
        lines.push((Line::Stat { icon: "rules", text }, Some(Action::Rules((*app).to_owned()))));
    }
    lines
}

/// So that the other sections are not too far down. All are on the page for rules.
const MOST_RULES: usize = 12;

/// What the rules are asked about.
fn connection(entry: &Entry) -> Connection {
    Connection {
        app: entry.app.id.clone(),
        process: entry.process.clone(),
        pid: entry.pid,
        user: entry.user,
        direction: entry.direction,
        host: entry.host.clone(),
        address: entry.address,
        port: entry.port,
        protocol: entry.protocol,
    }
}

fn describe(rule: &Rule) -> String {
    let some = |names: &[String]| match names {
        [one] => one.clone(),
        [first, ..] => tr!("first-and-more", first = first.as_str(), count = names.len() - 1),
        [] => tr!("no-server"),
    };
    let server = match &rule.remote {
        Remote::Any => tr!("any-server"),
        Remote::Domains(names) | Remote::Hosts(names) => some(names),
        Remote::Addresses(ranges) => {
            some(&ranges.iter().map(ToString::to_string).collect::<Vec<_>>())
        }
        Remote::LocalNetwork => tr!("local-network"),
        Remote::Multicast | Remote::Broadcast => tr!("many-at-once"),
    };
    let Some((low, high)) = rule.ports else { return server };
    let mut port = if low == high { low.to_string() } else { format!("{low}–{high}") };
    // Two rules often differ in nothing else.
    if let Some(protocol) = rule.protocol {
        port = format!("{port}/{}", protocol.name());
    }
    tr!("server-port", server = server, port = port)
}

/// The widgets of a line that change while it stays.
struct Shown {
    texts: Vec<gtk::Label>,
    bar: Option<gtk::ProgressBar>,
}

pub struct Inspector {
    pub widget: gtk::ScrolledWindow,
    icon: gtk::Image,
    back: gtk::Button,
    title: gtk::Label,
    subtitle: gtk::Label,
    up: gtk::Label,
    down: gtk::Label,
    sections: gtk::Box,
    ask: AskCard,
    content: RefCell<Option<Content>>,
    shown: RefCell<Vec<Shown>>,
    rates: Cell<bool>,
    /// The names of facts are as wide as the widest, so that the values are in one column.
    names: gtk::SizeGroup,
    closed: RefCell<HashSet<String>>,
    tell: Rc<dyn Fn(Action)>,
}

/// One in a path or a name would seem to be a part of it.
fn without_hyphens() -> pango::AttrList {
    let list = pango::AttrList::new();
    list.insert(pango::AttrInt::new_insert_hyphens(false));
    list
}

fn label(class: &str) -> gtk::Label {
    gtk::Label::builder()
        .xalign(0.0)
        .wrap(true)
        .wrap_mode(pango::WrapMode::WordChar)
        .css_classes([class])
        .build()
}

impl Inspector {
    pub fn new(tell: impl Fn(Action) + 'static) -> Rc<Self> {
        let title = label("headline");
        let subtitle = label("subline");
        let icon = gtk::Image::builder().pixel_size(26).valign(gtk::Align::Center).build();
        let names = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .hexpand(true)
            .valign(gtk::Align::Center)
            .build();
        names.append(&title);
        names.append(&subtitle);
        let back: gtk::Button = icons::button("close", &tr!("back-to-summary"));
        back.set_valign(gtk::Align::Start);
        let head = gtk::Box::builder().spacing(10).css_classes(["head"]).build();
        head.append(&icon);
        head.append(&names);
        head.append(&back);

        let pill = |name: &str| {
            let amount = gtk::Label::builder().hexpand(true).xalign(1.0).build();
            amount.add_css_class("numeric");
            let row = gtk::Box::builder().spacing(4).build();
            row.append(&icons::symbol(name));
            row.append(&amount);
            let button = gtk::Button::builder()
                .child(&row)
                .hexpand(true)
                .css_classes(["pill", name])
                .tooltip_text(tr!("amount-or-rate"))
                .build();
            (button, amount)
        };
        let ((up_pill, up), (down_pill, down)) = (pill("up"), pill("down"));
        let pills = gtk::Box::builder().spacing(5).homogeneous(true).css_classes(["pills"]).build();
        pills.append(&up_pill);
        pills.append(&down_pill);

        let sections = gtk::Box::builder().orientation(gtk::Orientation::Vertical).build();
        let all = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .css_classes(["inspector"])
            .build();
        all.append(&head);
        all.append(&pills);
        let ask = AskCard::new(None);
        all.append(ask.widget());
        all.append(&sections);
        let widget = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .child(&all)
            .width_request(290)
            .build();
        widget.vadjustment().connect_value_changed(|_| icons::look_for_sites());
        let inspector = Rc::new(Self {
            widget,
            icon,
            back,
            title,
            subtitle,
            up,
            down,
            sections,
            ask,
            content: RefCell::default(),
            shown: RefCell::default(),
            rates: Cell::new(false),
            names: gtk::SizeGroup::new(gtk::SizeGroupMode::Horizontal),
            closed: RefCell::default(),
            tell: Rc::new(tell),
        });
        for button in [up_pill, down_pill] {
            button.connect_clicked(glib::clone!(
                #[weak]
                inspector,
                move |_| {
                    inspector.rates.set(!inspector.rates.get());
                    inspector.show_amounts();
                }
            ));
        }
        inspector.back.connect_clicked(glib::clone!(
            #[weak]
            inspector,
            move |_| (inspector.tell)(Action::Back)
        ));
        inspector
    }

    pub fn ask_about(&self, entry: Option<(String, Entry)>) {
        self.ask.set_entry(entry);
    }

    fn show_amounts(&self) {
        let Some(((up, down), rates)) =
            self.content.borrow().as_ref().map(|content| (content.amounts, content.rates))
        else {
            return;
        };
        if self.rates.get() {
            self.up.set_text(&format::rate(rates.0));
            self.down.set_text(&format::rate(rates.1));
        } else {
            self.up.set_text(&format::bytes(up));
            self.down.set_text(&format::bytes(down));
        }
    }

    pub fn show(self: &Rc<Self>, content: Content) {
        let before = self.content.replace(Some(content.clone()));
        if before.as_ref() == Some(&content) {
            return;
        }
        self.title.set_text(&content.title);
        self.subtitle.set_text(&content.subtitle);
        self.subtitle.set_visible(!content.subtitle.is_empty());
        self.back.set_visible(content.title != tr!("summary"));
        if before.as_ref().is_none_or(|before| before.icon != content.icon) {
            content.icon.show(&self.icon);
        }
        self.show_amounts();
        // While only numbers change, the widgets stay, with the keyboard and the pointer
        // on them.
        let shape = |content: &Content| -> Vec<(String, Vec<(u8, bool)>)> {
            let lines = |section: &Section| {
                section.lines.iter().map(|(line, action)| (line.kind(), action.is_some())).collect()
            };
            content.sections.iter().map(|section| (section.title.clone(), lines(section))).collect()
        };
        let pictures = |content: &Content| -> Vec<Picture> {
            let lines = content.sections.iter().flat_map(|section| &section.lines);
            lines
                .map(|(line, _)| match line {
                    Line::Ranked { picture, .. } => picture.clone(),
                    Line::Stat { icon, .. } => Picture::Symbol(icon),
                    _ => Picture::None,
                })
                .collect()
        };
        let same = before.is_some_and(|before| {
            shape(&before) == shape(&content) && pictures(&before) == pictures(&content)
        });
        if same {
            let lines = content.sections.iter().flat_map(|section| &section.lines);
            for (shown, (line, _)) in self.shown.borrow().iter().zip(lines) {
                let texts: Vec<&str> = match line {
                    Line::Heading(text) | Line::Note(text) | Line::Stat { text, .. } => vec![text],
                    Line::Ranked { name, detail, .. } | Line::Used { name, detail, .. } => {
                        vec![name, detail]
                    }
                    Line::About { name, text } => vec![name, text],
                    Line::Fact { name, values } => {
                        std::iter::once(name).chain(values).map(String::as_str).collect()
                    }
                };
                for (label, text) in shown.texts.iter().zip(texts) {
                    label.set_text(text);
                }
                if let (Some(bar), Line::Used { percent, level, .. }) = (&shown.bar, line) {
                    show_used(bar, *percent, *level);
                }
            }
            return;
        }
        while let Some(child) = self.sections.first_child() {
            self.sections.remove(&child);
        }
        let mut shown = Vec::new();
        for section in &content.sections {
            if !section.lines.is_empty() {
                self.sections.append(&self.section(section, &mut shown));
            }
        }
        self.shown.replace(shown);
    }

    fn section(self: &Rc<Self>, section: &Section, shown: &mut Vec<Shown>) -> gtk::Widget {
        let lines = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .css_classes(["lines"])
            .build();
        for (line, action) in &section.lines {
            let (widget, texts) = line_widget(line);
            let bar = match line {
                Line::Used { .. } => widget.last_child().and_downcast(),
                _ => None,
            };
            shown.push(Shown { texts, bar });
            let at = shown.len() - 1;
            if let (Line::Fact { .. }, [name, ..]) = (line, &shown[at].texts[..]) {
                self.names.add_widget(name);
            }
            if action.is_some() {
                let button =
                    gtk::Button::builder().child(&widget).css_classes(["flat", "line"]).build();
                button.connect_clicked(glib::clone!(
                    #[weak(rename_to = inspector)]
                    self,
                    move |_| inspector.act(at)
                ));
                lines.append(&button);
            } else {
                lines.append(&widget);
            }
        }
        let open = !self.closed.borrow().contains(&section.title);
        let arrow =
            gtk::Image::from_icon_name(if open { "pan-down-symbolic" } else { "pan-end-symbolic" });
        let head = gtk::Box::builder().spacing(4).build();
        head.append(&arrow);
        head.append(&gtk::Label::new(Some(&section.title)));
        let button = gtk::Button::builder().child(&head).css_classes(["flat", "section"]).build();
        let revealer = gtk::Revealer::builder().child(&lines).reveal_child(open).build();
        let title = section.title.clone();
        button.connect_clicked(glib::clone!(
            #[weak(rename_to = inspector)]
            self,
            #[weak]
            revealer,
            #[weak]
            arrow,
            move |_| {
                let open = !revealer.reveals_child();
                revealer.set_reveal_child(open);
                arrow.set_icon_name(Some(if open {
                    "pan-down-symbolic"
                } else {
                    "pan-end-symbolic"
                }));
                let mut closed = inspector.closed.borrow_mut();
                if open {
                    closed.remove(&title)
                } else {
                    closed.insert(title.clone())
                };
            }
        ));
        let all = gtk::Box::builder().orientation(gtk::Orientation::Vertical).build();
        all.append(&button);
        all.append(&revealer);
        all.upcast()
    }

    fn act(&self, at: usize) {
        let action = self.content.borrow().as_ref().and_then(|content| {
            let sections = content.sections.iter().filter(|section| !section.lines.is_empty());
            sections.flat_map(|section| &section.lines).nth(at)?.1.clone()
        });
        if let Some(action) = action {
            (self.tell)(action);
        }
    }
}

fn show_used(bar: &gtk::ProgressBar, percent: u64, level: u8) {
    bar.set_fraction(percent as f64 / 100.0);
    let class = match level {
        FULL => "full",
        EARLY => "early",
        _ => "",
    };
    bar.set_css_classes(&["used", class]);
}

fn line_widget(line: &Line) -> (gtk::Widget, Vec<gtk::Label>) {
    let text = |class: &str, text: &str| {
        let label = label(class);
        label.set_text(text);
        label
    };
    let beside = |icon: &gtk::Image, labels: &[gtk::Label]| {
        let column = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .valign(gtk::Align::Center)
            .build();
        for label in labels {
            column.append(label);
        }
        let row = gtk::Box::builder().spacing(10).build();
        row.append(icon);
        row.append(&column);
        (row.upcast(), labels.to_vec())
    };
    match line {
        Line::Heading(title) => {
            let label = text("ranking", title);
            (label.clone().upcast(), vec![label])
        }
        Line::Note(note) => {
            let label = text("note", note);
            (label.clone().upcast(), vec![label])
        }
        Line::Stat { icon, text: words } => {
            let image = icons::symbol(icon);
            image.add_css_class(icon);
            beside(&image, &[text("stat", words)])
        }
        Line::Ranked { picture, name, detail } => {
            let icon = gtk::Image::builder().pixel_size(16).valign(gtk::Align::Start).build();
            picture.show(&icon);
            beside(&icon, &[text("stat", name), text("detail", detail)])
        }
        Line::Used { name, detail, percent, level } => {
            let bar = gtk::ProgressBar::builder()
                .accessible_role(gtk::AccessibleRole::Presentation)
                .build();
            show_used(&bar, *percent, *level);
            let column =
                gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(3).build();
            let labels = vec![text("stat", name), text("detail", detail)];
            labels.iter().for_each(|label| column.append(label));
            column.append(&bar);
            (column.upcast(), labels)
        }
        Line::About { name, text: words } => {
            let column = gtk::Box::builder().orientation(gtk::Orientation::Vertical).build();
            let labels = vec![text("fact", name), text("value", words)];
            labels.iter().for_each(|label| column.append(label));
            (column.upcast(), labels)
        }
        Line::Fact { name, values } => {
            let row = gtk::Box::builder().spacing(8).css_classes(["fact-line"]).build();
            let column = gtk::Box::builder()
                .orientation(gtk::Orientation::Vertical)
                .valign(gtk::Align::Center)
                .hexpand(true)
                .build();
            let name = text("fact", name);
            name.set_wrap(false);
            name.set_valign(gtk::Align::Start);
            row.append(&name);
            row.append(&column);
            let mut labels = vec![name];
            for value in values {
                let label = text("value", value);
                label.set_attributes(Some(&without_hyphens()));
                label.set_selectable(true);
                label.set_focusable(false);
                labels.push(label);
            }
            labels[1..].iter().for_each(|label| column.append(label));
            (row.upcast(), labels)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::tests::entry;

    #[test]
    fn nobody_real_in_the_demo() {
        let own = own_user().unwrap();
        assert_eq!(user_name(0, true), "root");
        assert_eq!(user_name(own.max(1), true), "alice");
        assert_eq!(user_name(u32::MAX, true), "alice");
        assert_eq!(user_name(u32::MAX, false), u32::MAX.to_string());
    }

    #[test]
    fn what_is_known() {
        let mut model = Model::default();
        model.replace(vec![
            entry(1, "Steam", "store.steampowered.com", 9),
            entry(2, "Steam", "github.com", 9),
            entry(3, "Other", "www.example.com", 9),
        ]);
        let names = |key: Key, ids: &[u64]| -> Vec<String> {
            let items: Vec<&Item> = ids.iter().map(|id| &model.items[id]).collect();
            let lines = explained(&[key], &items);
            lines
                .into_iter()
                .filter_map(|(line, _)| match line {
                    Line::About { name, .. } => Some(name),
                    _ => None,
                })
                .collect()
        };
        let app = |id: &str| Key::of(&[(Level::App, id)]);
        assert_eq!(names(app("app:Steam"), &[1]), ["Steam", "steampowered.com"]);
        // Too many to tell them all.
        assert_eq!(names(app("app:Steam"), &[1, 2]), ["Steam"]);
        let domain = Key::of(&[(Level::App, "app:Steam"), (Level::Domain, "github.com")]);
        assert_eq!(names(domain, &[2]), ["github.com"]);
        assert!(names(app("app:Other"), &[3]).is_empty());
    }

    #[test]
    fn rules_that_fit() {
        let item = Item::new(entry(1, "Brave", "www.example.com", 9));
        let domain = |name: &str| Remote::Domains(vec![name.into()]);
        let rule = |id, app: Option<&str>, remote| Rule {
            id,
            action: Verdict::Deny,
            app: app.map(str::to_owned),
            remote,
            ..Rule::default()
        };
        let state = State {
            rules: vec![
                rule(1, Some("app:Brave"), Remote::Any),
                rule(2, None, domain("example.com")),
                rule(3, Some("app:Brave"), domain("other.net")),
                rule(4, Some("app:Steam"), Remote::Any),
                Rule { enabled: false, ..rule(5, None, Remote::Any) },
            ],
            ..State::default()
        };
        let found: Vec<u64> = rules(&[&item], &state)
            .into_iter()
            .filter_map(|(_, action)| match action {
                Some(Action::Rule(id)) => Some(id),
                _ => None,
            })
            .collect();
        assert_eq!(found, [1, 2]);
    }

    #[test]
    fn data_limits() {
        let usage = |id, app: Option<&str>| Usage {
            limit: Limit { id, app: app.map(Into::into), bytes: 1000, ..Limit::default() },
            used: 850,
            ..Usage::default()
        };
        let limits_of = vec![usage(1, None), usage(2, Some("app:Steam")), usage(3, Some("app:B"))];
        let state = State { limits: limits_of, ..State::default() };
        let ids = |app: Option<&str>| -> Vec<u64> {
            let app = app.map(|name| entry(1, name, "steam.net", 9).app);
            let lines = limits(&state, app.as_ref(), 0).lines;
            lines
                .into_iter()
                .map(|(_, action)| match action {
                    Some(Action::Limit(limit)) => limit.id,
                    _ => panic!("{action:?}"),
                })
                .collect()
        };
        assert_eq!(ids(None), [1]);
        assert_eq!(ids(Some("Steam")), [2, 1]);
        // 0: to add one.
        assert_eq!(ids(Some("Other")), [0, 1]);
    }

    #[test]
    fn one_connection_to_ask_about() {
        let mut model = Model::default();
        model.replace(vec![
            entry(1, "Steam", "a.example.com", 5),
            entry(2, "Steam", "b.example.com", 9),
            entry(3, "Steam", "other.net", 7),
            entry(4, "Brave", "a.example.com", 8),
        ]);
        let about = |keys: &[Key], ids: &[u64]| {
            let items: Vec<&Item> = ids.iter().map(|id| &model.items[id]).collect();
            asked_about(keys, &items).map(|(_, entry)| entry.id)
        };
        let app = || Key::of(&[(Level::App, "app:Steam")]);
        assert_eq!(about(&[app()], &[1, 2]), Some(2));
        assert_eq!(about(&[app()], &[1, 2, 3]), None);
        let domain = Key::of(&[(Level::Domain, "example.com")]);
        assert_eq!(about(&[domain], &[1, 4]), None, "two apps");
        assert_eq!(about(&[app(), app()], &[1]), None);
        assert_eq!(about(&[], &[1]), None);
    }

    #[test]
    fn a_summary() {
        let mut model = Model::default();
        model.replace(vec![
            entry(1, "Brave", "www.example.com", 9),
            entry(2, "Brave", "other.net", 9),
            entry(3, "Steam", "steam.net", 9),
        ]);
        let items: Vec<&Item> = model.items.values().collect();
        let content = summary(&model, &items, None, 0);
        assert_eq!(content.amounts, (60, 600));
        let names: Vec<&str> = content.sections[1]
            .lines
            .iter()
            .filter_map(|(line, _)| match line {
                Line::Ranked { name, .. } => Some(name.as_str()),
                _ => None,
            })
            .collect();
        // Brave and Steam are equal, so the order is that of their IDs.
        assert_eq!(names, ["Brave", "Steam", "steam.net", "other.net", "example.com", "Germany"]);
    }
}
