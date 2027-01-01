//! From the entries of the service to the rows of the list: apps, their domains, and the
//! servers of these. Only what is open gets rows.

use crate::filter::{Filter, denied};
use snitch_core::identity::{App, Kind};
use snitch_core::net::{Direction, Zone, zone};
use snitch_core::protocol::Entry;
use snitch_core::rules::{Action, Lifetime, Remote, Rule};
use snitch_core::tr;
use snitch_map::{city_name, country_name};
use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};

pub struct Item {
    pub entry: Entry,
    pub domain: String,
    /// The names that a search looks at, in lower case.
    pub program: String,
}

impl Item {
    pub fn new(entry: Entry) -> Self {
        let program = format!(
            "{}\n{}\n{}",
            entry.app.name.to_lowercase(),
            entry.path.to_lowercase(),
            entry.via.as_deref().unwrap_or_default().to_lowercase()
        );
        Self { domain: entry.domain(), program, entry }
    }
}

/// What the rows of one depth stand for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Level {
    App,
    Domain,
    Server,
    /// By its English name. Empty if nothing is known, as for the local network.
    Country,
}

impl Level {
    pub fn name(self, item: &Item) -> Cow<'_, str> {
        let entry = &item.entry;
        match self {
            Self::App => entry.app.id.as_str().into(),
            Self::Domain => item.domain.as_str().into(),
            Self::Server => match &entry.host {
                Some(host) => host.as_str().into(),
                None => entry.address.to_string().into(),
            },
            Self::Country => entry.place.as_ref().map_or("", |place| place.country.as_str()).into(),
        }
    }
}

/// What is at the top of the list, and what is inside of that.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Group {
    #[default]
    App,
    Domain,
    Country,
}

impl Group {
    pub const ALL: [Self; 3] = [Self::App, Self::Domain, Self::Country];

    pub fn key(self) -> &'static str {
        match self {
            Self::App => "group-app",
            Self::Domain => "group-domain",
            Self::Country => "group-country",
        }
    }

    fn levels(self) -> &'static [Level] {
        match self {
            Self::App => &[Level::App, Level::Domain, Level::Server],
            Self::Domain => &[Level::Domain, Level::App, Level::Server],
            Self::Country => &[Level::Country, Level::App, Level::Domain, Level::Server],
        }
    }
}

/// The way to a row: from the one at the top to itself.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Key(Vec<(Level, String)>);

impl Key {
    pub fn of(path: &[(Level, &str)]) -> Self {
        Self(path.iter().map(|(level, name)| (*level, (*name).to_owned())).collect())
    }

    fn with(&self, level: Level, name: &str) -> Self {
        let mut path = self.0.clone();
        path.push((level, name.to_owned()));
        Self(path)
    }

    fn part(&self, wanted: Level) -> Option<&str> {
        self.0.iter().find(|(level, _)| *level == wanted).map(|(_, name)| name.as_str())
    }

    /// The row itself. There is none without a level.
    pub fn level(&self) -> Level {
        self.0.last().map_or(Level::App, |(level, _)| *level)
    }

    pub fn name(&self) -> &str {
        self.0.last().map_or("", |(_, name)| name.as_str())
    }

    pub fn app(&self) -> Option<&str> {
        self.part(Level::App)
    }

    pub fn depth(&self) -> usize {
        self.0.len().saturating_sub(1)
    }

    fn parent(&self) -> Option<Self> {
        let (_, above) = self.0.split_last()?;
        (!above.is_empty()).then(|| Self(above.to_vec()))
    }

    pub fn holds(&self, item: &Item) -> bool {
        self.0.iter().all(|(level, name)| level.name(item) == name.as_str())
    }

    /// The other side in the rule that the switch of this row makes. There are no rules
    /// about countries, and one about all servers of an app would say more than the row.
    pub fn remote(&self) -> Option<Remote> {
        let address = |text: &str| text.parse().ok().map(|range| Remote::Addresses(vec![range]));
        if let Some(name) = self.part(Level::Server) {
            return Some(address(name).unwrap_or_else(|| Remote::Hosts(vec![name.to_owned()])));
        }
        if let Some(name) = self.part(Level::Domain) {
            return Some(address(name).unwrap_or_else(|| Remote::Domains(vec![name.to_owned()])));
        }
        self.part(Level::Country).is_none().then_some(Remote::Any)
    }
}

/// What the rules say about everything in a row.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Said {
    #[default]
    Nothing,
    Allowed,
    Denied,
    Both,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Verdict {
    /// The rule for exactly this row.
    pub rule: Option<(u64, Action)>,
    pub said: Said,
    pub unconfirmed: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub key: Key,
    pub title: String,
    pub app: App,
    /// The code of its country.
    pub country: String,
    pub via: Option<String>,
    pub open: Option<bool>,
    pub up: u64,
    pub down: u64,
    pub sent: u64,
    pub received: u64,
    pub last: i64,
    pub last_denied: i64,
    pub incoming: bool,
    pub verdict: Verdict,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Order {
    #[default]
    Activity,
    Name,
    Total,
    Sent,
    Received,
}

impl Order {
    pub const ALL: [Self; 5] =
        [Self::Activity, Self::Name, Self::Total, Self::Sent, Self::Received];
    pub fn key(self) -> &'static str {
        match self {
            Self::Activity => "sort-activity",
            Self::Name => "sort-name",
            Self::Total => "sort-total",
            Self::Sent => "sort-sent",
            Self::Received => "sort-received",
        }
    }
}

#[derive(Default)]
pub struct Model {
    pub items: HashMap<u64, Item>,
    pub open: HashSet<Key>,
    pub order: Order,
    pub group: Group,
    /// Instead of all traffic: that of the chosen part of the chart.
    pub totals: Option<BTreeMap<u64, (u64, u64)>>,
    /// By the app, if they are about one, and the other side.
    own_rules: HashMap<(Option<String>, String), (u64, Action)>,
}

/// To find the rule of a row. As text, because a remote has no hash.
fn scope(remote: &Remote) -> Option<String> {
    Some(match remote {
        Remote::Any => "*".into(),
        Remote::Domains(names) if names.len() == 1 => format!("d {}", names[0]),
        Remote::Hosts(names) if names.len() == 1 => format!("h {}", names[0]),
        Remote::Addresses(ranges) if ranges.len() == 1 => format!("a {}", ranges[0]),
        _ => return None,
    })
}

impl Model {
    pub fn replace(&mut self, entries: Vec<Entry>) {
        self.items = entries.into_iter().map(|entry| (entry.id, Item::new(entry))).collect();
    }

    pub fn update(&mut self, entries: Vec<Entry>) {
        // Whoever had traffic a second ago and is not mentioned now has none.
        for item in self.items.values_mut() {
            item.entry.up = 0;
            item.entry.down = 0;
        }
        for entry in entries {
            self.items.insert(entry.id, Item::new(entry));
        }
    }

    pub fn forget(&mut self, ids: &[u64]) {
        for id in ids {
            self.items.remove(id);
        }
    }

    pub fn set_rules(&mut self, rules: &[Rule]) {
        let plain = |rule: &&Rule| {
            rule.enabled
                && rule.direction.is_none()
                && rule.process.is_none()
                && rule.user.is_none()
                && rule.protocol.is_none()
                && rule.ports.is_none()
                && rule.profile.is_none()
                && rule.lifetime == Lifetime::Forever
                && rule.action != Action::Ask
        };
        self.own_rules.clear();
        for rule in rules.iter().filter(plain) {
            if let Some(scope) = scope(&rule.remote) {
                self.own_rules.insert((rule.app.clone(), scope), (rule.id, rule.action));
            }
        }
    }

    pub fn amounts(&self, entry: &Entry) -> (u64, u64) {
        match &self.totals {
            Some(totals) => totals.get(&entry.id).copied().unwrap_or_default(),
            None => (entry.sent, entry.received),
        }
    }

    /// Bytes in this second, of these entries or of all.
    pub fn rates(&self, entries: Option<&[u64]>) -> (u64, u64) {
        let add = |(up, down), item: &Item| (up + item.entry.up, down + item.entry.down);
        match entries {
            Some(ids) => ids.iter().filter_map(|id| self.items.get(id)).fold((0, 0), add),
            None => self.items.values().fold((0, 0), add),
        }
    }

    pub fn rows(&self, filter: &Filter) -> Vec<Row> {
        let items: Vec<_> = self.items.values().filter(|item| filter.fits(item)).collect();
        let mut rows = Vec::new();
        self.level(&Key::default(), self.group.levels(), &items, &mut rows);
        rows
    }

    /// The row of an app that was used last, with everything above it, from the top.
    pub fn way_to(&self, app: &str) -> Vec<Key> {
        let of_it = self.items.values().filter(|item| item.entry.app.id == app);
        let newest = of_it.max_by_key(|item| (item.entry.last, item.entry.id));
        newest.map_or_else(Vec::new, |item| self.way(item, Level::App))
    }

    /// The row of a server, with everything above it, from the top.
    pub fn way_to_server(&self, entry: u64) -> Vec<Key> {
        self.items.get(&entry).map_or_else(Vec::new, |item| self.way(item, Level::Server))
    }

    fn way(&self, item: &Item, to: Level) -> Vec<Key> {
        let mut way: Vec<Key> = Vec::new();
        for level in self.group.levels() {
            let above = way.last().cloned().unwrap_or_default();
            way.push(above.with(*level, &level.name(item)));
            if *level == to {
                break;
            }
        }
        way
    }

    fn level(&self, above: &Key, levels: &[Level], items: &[&Item], rows: &mut Vec<Row>) {
        let Some((this, below)) = levels.split_first() else { return };
        let mut groups: HashMap<Cow<str>, Vec<&Item>> = HashMap::new();
        for item in items {
            groups.entry(this.name(item)).or_default().push(item);
        }
        let mut level: Vec<(Row, Vec<&Item>)> = groups
            .into_iter()
            .map(|(name, items)| (self.row(above.with(*this, &name), below, &items), items))
            .collect();
        level.sort_by_cached_key(|(row, _)| {
            let amount = match self.order {
                // Whatever is in use all the time must not jump around.
                Order::Activity => (row.last / 60).max(0) as u64,
                Order::Name => 0,
                Order::Total => row.sent + row.received,
                Order::Sent => row.sent,
                Order::Received => row.received,
            };
            (Reverse(amount), row.title.to_lowercase(), row.title.clone())
        });
        for (row, items) in level {
            let (key, open) = (row.key.clone(), row.open == Some(true));
            rows.push(row);
            if open {
                self.level(&key, below, &items, rows);
            }
        }
    }

    fn row(&self, key: Key, below: &[Level], items: &[&Item]) -> Row {
        let newest = items.iter().max_by_key(|item| (item.entry.last, item.entry.id));
        let newest = &newest.expect("a group has items").entry;
        let title = match key.level() {
            Level::App => app_name(&newest.app),
            Level::Country => country_title(key.name()),
            Level::Domain | Level::Server => key.name().to_owned(),
        };
        let more = match below.first() {
            None => false,
            // A domain that is its own only server needs no row below it.
            Some(Level::Server) => {
                items.iter().any(|item| Level::Server.name(item) != item.domain.as_str())
            }
            Some(_) => true,
        };
        let open = more.then(|| self.open.contains(&key));
        let sum = |value: fn(&Entry) -> u64| items.iter().map(|item| value(&item.entry)).sum();
        let (sent, received) = items.iter().fold((0, 0), |(sent, received), item| {
            let (up, down) = self.amounts(&item.entry);
            (sent + up, received + down)
        });
        let some_denied = items.iter().any(|item| denied(item));
        let some_allowed = items.iter().any(|item| !denied(item));
        let rule = key
            .remote()
            .and_then(|remote| scope(&remote))
            .and_then(|scope| self.own_rules.get(&(key.app().map(str::to_owned), scope)).copied());
        Row {
            title,
            app: newest.app.clone(),
            country: newest.place.as_ref().map_or_else(String::new, |place| place.code.clone()),
            via: newest.via.clone().filter(|_| key.level() == Level::App),
            open,
            up: sum(|entry| entry.up),
            down: sum(|entry| entry.down),
            sent,
            received,
            last: newest.last,
            last_denied: items.iter().map(|item| item.entry.last_denied).max().unwrap_or(0),
            incoming: items.iter().all(|item| item.entry.direction == Direction::In),
            verdict: Verdict {
                rule,
                said: match (some_allowed, some_denied) {
                    (true, true) => Said::Both,
                    (true, false) => Said::Allowed,
                    (false, true) => Said::Denied,
                    (false, false) => Said::Nothing,
                },
                unconfirmed: items.iter().any(|item| item.entry.unconfirmed),
            },
            key,
        }
    }

    /// The entries of these rows, without those of rows inside of others.
    pub fn inside<'a>(&'a self, keys: &'a [Key], filter: &'a Filter) -> Vec<&'a Item> {
        self.items
            .values()
            .filter(|item| filter.fits(item) && keys.iter().any(|key| key.holds(item)))
            .collect()
    }

    pub fn toggle(&mut self, key: &Key) {
        if !self.open.remove(key) {
            self.open.insert(key.clone());
        }
    }
}

/// As the window shows it.
pub fn country_title(english: &str) -> String {
    if english.is_empty() { tr!("group-no-country") } else { country_name(english).to_owned() }
}

pub fn app_name(app: &App) -> String {
    match app.kind {
        Kind::Unknown => tr!("app-unknown"),
        Kind::Kernel => tr!("app-kernel"),
        _ => app.name.clone(),
    }
}

/// Where the list differs: after `start` rows that stay, `removed` go and the `added` come.
pub fn difference(old: &[&Key], new: &[&Key]) -> (usize, usize, usize) {
    let start = old.iter().zip(new).take_while(|(a, b)| a == b).count();
    let (old, new) = (&old[start..], &new[start..]);
    let end = old.iter().rev().zip(new.iter().rev()).take_while(|(a, b)| a == b).count();
    (start, old.len() - end, new.len() - end)
}

/// The row that the left arrow goes to from a closed one.
pub fn parent(key: &Key) -> Option<Key> {
    key.parent()
}

/// A group of servers in the same place, for the map.
pub struct Spot {
    pub latitude: f64,
    pub longitude: f64,
    pub label: String,
    pub denied: bool,
    pub active: bool,
    pub ids: Vec<u64>,
}

pub fn spots<'a>(items: impl Iterator<Item = &'a Item>, now: i64) -> BTreeMap<u64, Spot> {
    let mut spots = BTreeMap::new();
    for item in items.filter(|item| zone(item.entry.address) == Zone::Internet) {
        let Some(place) = &item.entry.place else { continue };
        // About ten kilometres.
        let (y, x) = ((place.latitude * 10.0).round(), (place.longitude * 10.0).round());
        let id = ((y + 900.0) as u64) * 10_000 + (x + 1800.0) as u64;
        let spot = spots.entry(id).or_insert_with(|| Spot {
            latitude: place.latitude,
            longitude: place.longitude,
            label: String::new(),
            denied: true,
            active: false,
            ids: Vec::new(),
        });
        if spot.label.is_empty() {
            spot.label = match place.city.as_str() {
                "" => country_name(&place.country).to_owned(),
                city => city_name(city).to_owned(),
            };
        }
        spot.denied &= denied(item);
        spot.active |= item.entry.up + item.entry.down > 0 || now - item.entry.last < 60;
        spot.ids.push(item.entry.id);
    }
    spots
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use snitch_core::net::Protocol;
    use snitch_core::protocol::Place;

    pub fn entry(id: u64, app: &str, host: &str, last: i64) -> Entry {
        Entry {
            hidden: false,
            id,
            app: App { id: format!("app:{app}"), name: app.into(), icon: None, kind: Kind::App },
            process: String::new(),
            path: String::new(),
            pid: 1,
            user: 1000,
            via: None,
            direction: Direction::Out,
            protocol: Protocol::Tcp,
            port: 443,
            host: (!host.is_empty()).then(|| host.into()),
            address: "93.184.216.34".parse().unwrap(),
            place: Some(Place {
                latitude: 50.1,
                longitude: 8.7,
                city: "Frankfurt".into(),
                country: "Germany".into(),
                code: "DE".into(),
            }),
            first: 0,
            last,
            sent: 10 * id,
            received: 100 * id,
            up: 0,
            down: 0,
            allowed: 1,
            denied: 0,
            last_allowed: last,
            last_denied: 0,
            last_paused: 0,
            decision: None,
            unconfirmed: false,
        }
    }

    fn model() -> Model {
        let mut model = Model::default();
        model.replace(vec![
            entry(1, "Brave", "www.example.com", 600),
            entry(2, "Brave", "cdn.example.com", 660),
            entry(3, "Brave", "", 60),
            entry(4, "Steam", "steam.net", 6000),
        ]);
        model
    }

    fn titles(model: &Model, filter: &Filter) -> Vec<String> {
        let indented = |row: &Row| format!("{}{}", " ".repeat(row.key.depth()), row.title);
        model.rows(filter).iter().map(indented).collect()
    }

    #[test]
    fn the_speed_of_some_or_all() {
        let mut model = Model::default();
        let busy = |id, up, down| Entry { up, down, ..entry(id, "Brave", "", 600) };
        model.replace(vec![busy(1, 5, 50), busy(2, 7, 70)]);
        assert_eq!(model.rates(None), (12, 120));
        assert_eq!(model.rates(Some(&[2, 9])), (7, 70), "one that is gone counts nothing");
        assert_eq!(model.rates(Some(&[])), (0, 0));
    }

    #[test]
    fn opening() {
        let mut model = model();
        let all = Filter::default();
        assert_eq!(titles(&model, &all), ["Steam", "Brave"]);
        let brave = Key::of(&[(Level::App, "app:Brave")]);
        model.toggle(&brave);
        model.toggle(&brave.with(Level::Domain, "example.com"));
        assert_eq!(
            titles(&model, &all),
            [
                "Steam",
                "Brave",
                " example.com",
                "  cdn.example.com",
                "  www.example.com",
                " 93.184.216.34"
            ]
        );
        let rows = model.rows(&all);
        assert_eq!((rows[1].sent, rows[1].received), (60, 600));
        assert_eq!(rows[5].open, None, "an address is its own only server");
        model.toggle(&brave);
        assert_eq!(titles(&model, &all).len(), 2);
    }

    #[test]
    fn by_domain() {
        let mut model = model();
        model.group = Group::Domain;
        let all = Filter::default();
        assert_eq!(titles(&model, &all), ["steam.net", "example.com", "93.184.216.34"]);
        let domain = Key::of(&[(Level::Domain, "example.com")]);
        let app = domain.with(Level::App, "app:Brave");
        model.toggle(&domain);
        model.toggle(&app);
        assert_eq!(
            titles(&model, &all)[1..5],
            ["example.com", " Brave", "  cdn.example.com", "  www.example.com"]
        );
        assert_eq!(app.parent(), Some(domain.clone()));
        // A rule for all apps, and one for this.
        let remote = || Remote::Domains(vec!["example.com".into()]);
        assert_eq!((domain.app(), domain.remote()), (None, Some(remote())));
        assert_eq!((app.app(), app.remote()), (Some("app:Brave"), Some(remote())));
        model.set_rules(&[Rule {
            id: 7,
            action: Action::Deny,
            remote: remote(),
            ..Rule::default()
        }]);
        let rows = model.rows(&all);
        assert_eq!(rows[1].verdict.rule, Some((7, Action::Deny)));
        assert_eq!(rows[2].verdict.rule, None, "it is not about this app alone");
    }

    #[test]
    fn by_country() {
        let mut model = model();
        let mut home = entry(5, "Brave", "", 9000);
        home.address = "192.168.1.1".parse().unwrap();
        home.place = None;
        model.update(vec![home]);
        model.group = Group::Country;
        let way = model.way_to("app:Steam");
        assert_eq!(way.len(), 2);
        model.open.extend(way.iter().cloned());
        assert_eq!(
            titles(&model, &Filter::default()),
            [&tr!("group-no-country"), "Germany", " Steam", "  steam.net", " Brave"]
        );
        assert_eq!(model.inside(&way[1..], &Filter::default()).len(), 1);
        assert_eq!(way[0].remote(), None);
        assert_eq!(way[1].remote(), None, "the app has servers elsewhere");
        let domain = way[1].with(Level::Domain, "steam.net");
        assert_eq!(domain.remote(), Some(Remote::Domains(vec!["steam.net".into()])));
    }

    #[test]
    fn order() {
        let mut model = model();
        model.order = Order::Name;
        assert_eq!(titles(&model, &Filter::default()), ["Brave", "Steam"]);
        model.totals = Some([(4, (5, 5))].into());
        model.order = Order::Total;
        assert_eq!(titles(&model, &Filter::default()), ["Steam", "Brave"]);
    }

    #[test]
    fn switches() {
        let mut model = model();
        let app = Key::of(&[(Level::App, "app:Brave")]);
        let domain = app.with(Level::Domain, "example.com");
        let address = app.with(Level::Domain, "93.184.216.34");
        let rule = |id, key: &Key, action| Rule {
            id,
            action,
            app: Some("app:Brave".into()),
            remote: key.remote().unwrap(),
            ..Rule::default()
        };
        model.toggle(&app);
        model.set_rules(&[
            rule(7, &domain, Action::Deny),
            rule(8, &address, Action::Allow),
            Rule { ports: Some((1, 2)), ..rule(9, &app, Action::Deny) },
        ]);
        let rows = model.rows(&Filter::default());
        let own = |key: &Key| rows.iter().find(|row| row.key == *key).unwrap().verdict.rule;
        assert_eq!(own(&app), None, "a rule for one port is not about the whole app");
        assert_eq!(own(&domain), Some((7, Action::Deny)));
        assert_eq!(own(&address), Some((8, Action::Allow)));
    }

    #[test]
    fn traffic_stops() {
        let mut model = model();
        let mut busy = entry(1, "Brave", "www.example.com", 700);
        busy.up = 5;
        model.update(vec![busy]);
        assert_eq!(model.items[&1].entry.up, 5);
        model.update(vec![]);
        assert_eq!(model.items[&1].entry.up, 0);
    }

    #[test]
    fn differences() {
        let keys: Vec<Key> = (0..6).map(|n| Key::of(&[(Level::App, &n.to_string())])).collect();
        let at = |list: &[usize]| list.iter().map(|n| &keys[*n]).collect::<Vec<_>>();
        assert_eq!(difference(&at(&[0, 1, 2]), &at(&[0, 1, 2])), (3, 0, 0));
        assert_eq!(difference(&at(&[0, 1, 2]), &at(&[0, 3, 4, 1, 2])), (1, 0, 2));
        assert_eq!(difference(&at(&[0, 1, 2]), &at(&[1, 0, 2])), (0, 2, 2));
        assert_eq!(difference(&at(&[0, 0, 0]), &at(&[0, 0])), (2, 1, 0));
    }

    #[test]
    fn places() {
        let model = model();
        let spots = spots(model.items.values(), 6010);
        assert_eq!(spots.len(), 1);
        let spot = spots.values().next().unwrap();
        assert_eq!((spot.label.as_str(), spot.ids.len(), spot.active), ("Frankfurt", 4, true));
    }

    #[test]
    fn many_entries_are_fast() {
        let entries = (0..50_000)
            .map(|id| entry(id, &format!("App {}", id % 200), &format!("h{id}.example.com"), 0));
        let mut model = Model::default();
        model.replace(entries.collect());
        let start = std::time::Instant::now();
        assert_eq!(model.rows(&Filter::default()).len(), 200);
        // A debug build on a busy computer. It is a second between two updates.
        assert!(start.elapsed().as_millis() < 1000, "{:?}", start.elapsed());
    }
}
