//! The page with one line for each connection, the newest at the top.

use crate::filter::Filter;
use crate::icons;
use crate::model::{Item, Key, Level, Model, app_name, country_title};
use gtk::prelude::*;
use gtk::subclass::prelude::*;
use gtk::{glib, pango};
use snitch_core::identity::App;
use snitch_core::log::{Line, Log};
use snitch_core::net::{Direction, Protocol};
use snitch_core::tr;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::rc::Rc;

/// Which lines are wanted.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Look {
    pub filter: Filter,
    /// Only what is in these rows of the list, if there are any.
    pub inside: Vec<Key>,
    /// The chosen part of the chart.
    pub time: Option<Range<i64>>,
}

impl Look {
    fn fits(&self, line: &Line) -> bool {
        (!self.filter.denied || !line.allowed)
            && self.filter.since.is_none_or(|since| line.time >= since)
            && self.time.as_ref().is_none_or(|time| time.contains(&line.time))
    }

    /// Without what each line says for itself: a server that is allowed now may have
    /// been denied then.
    fn about_servers(&self) -> Filter {
        Filter { denied: false, since: None, active: None, ..self.filter.clone() }
    }
}

/// What is the same in all lines of an entry.
#[derive(Debug, PartialEq)]
pub struct Server {
    app: App,
    name: String,
    domain: String,
    address: String,
    service: String,
    incoming: bool,
}

impl Server {
    fn new(item: &Item) -> Self {
        let entry = &item.entry;
        Self {
            app: entry.app.clone(),
            name: entry.server(),
            domain: item.domain.clone(),
            address: entry.address.to_string(),
            service: match entry.protocol {
                Protocol::Icmp | Protocol::Other => entry.protocol.name().into(),
                _ => format!("{} {}", entry.protocol.name(), entry.port),
            },
            incoming: entry.direction == Direction::In,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Row {
    /// Counted since 1970, in the time zone of the user.
    Day {
        day: i64,
        /// How often it was there already, as the clock can be set back.
        again: usize,
        title: String,
    },
    Line(Line, Rc<Server>),
}

/// What makes it the same row as before.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Same {
    Day(i64, usize),
    Line(u64),
}

impl Row {
    fn same(&self) -> Same {
        match self {
            Self::Day { day, again, .. } => Same::Day(*day, *again),
            Self::Line(line, _) => Same::Line(line.id),
        }
    }
}

/// `day` says in which one a time is, and `title` what it is called.
pub fn rows(
    log: &Log,
    model: &Model,
    look: &Look,
    day: impl Fn(i64) -> i64,
    title: impl Fn(i64) -> String,
) -> Vec<Row> {
    let filter = look.about_servers();
    let mut servers: HashMap<u64, Option<Rc<Server>>> = HashMap::new();
    let mut days: HashMap<i64, usize> = HashMap::new();
    let mut last = None;
    let mut rows = Vec::new();
    for line in log.lines().rev().filter(|line| look.fits(line)) {
        let server = servers.entry(line.entry).or_insert_with(|| {
            let item = model.items.get(&line.entry).filter(|item| {
                filter.fits(item)
                    && (look.inside.is_empty() || look.inside.iter().any(|key| key.holds(item)))
            });
            item.map(|item| Rc::new(Server::new(item)))
        });
        let Some(server) = server else { continue };
        let this = day(line.time);
        if last != Some(this) {
            last = Some(this);
            let times = days.entry(this).or_default();
            rows.push(Row::Day { day: this, again: *times, title: title(line.time) });
            *times += 1;
        }
        rows.push(Row::Line(*line, server.clone()));
    }
    rows
}

/// At this place, so many rows go and these of the new ones come.
#[derive(Debug, PartialEq)]
struct Change {
    at: usize,
    removed: usize,
    added: Range<usize>,
}

/// New lines come at one end while old ones go at the other, so one change would be the
/// whole list, and it would lose its place.
fn changes(old: &[Same], new: &[Same]) -> Vec<Change> {
    let (before, after): (HashSet<_>, HashSet<_>) = (old.iter().collect(), new.iter().collect());
    let (mut from, mut to, mut at) = (0, 0, 0);
    let mut changes = Vec::new();
    loop {
        let removed = old[from..].iter().take_while(|one| !after.contains(one)).count();
        let added = new[to..].iter().take_while(|one| !before.contains(one)).count();
        if removed + added > 0 {
            changes.push(Change { at, removed, added: to..to + added });
        }
        from += removed;
        to += added;
        at += added;
        match (old.get(from), new.get(to)) {
            (None, None) => return changes,
            (Some(one), Some(other)) if one == other => {
                from += 1;
                to += 1;
                at += 1;
            }
            // In another order, which only happens when the log began anew.
            _ => return vec![Change { at: 0, removed: old.len(), added: 0..new.len() }],
        }
    }
}

mod imp {
    use super::*;
    use std::cell::OnceCell;
    use std::sync::OnceLock;

    #[derive(Default)]
    pub struct LogRow {
        pub row: RefCell<Option<Row>>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for LogRow {
        const NAME: &'static str = "SnitchLogRow";
        type Type = super::LogRow;
    }

    impl ObjectImpl for LogRow {
        fn signals() -> &'static [glib::subclass::Signal] {
            static SIGNALS: OnceLock<Vec<glib::subclass::Signal>> = OnceLock::new();
            SIGNALS.get_or_init(|| vec![glib::subclass::Signal::builder("changed").build()])
        }
    }

    pub struct Parts {
        pub day: gtk::Label,
        pub line: gtk::Box,
        pub time: gtk::Label,
        pub mark: gtk::Image,
        pub icon: gtk::Image,
        pub app: gtk::Label,
        pub arrow: gtk::Label,
        pub server: gtk::Label,
        pub count: gtk::Label,
        pub left_out: gtk::Label,
        pub service: gtk::Label,
    }

    #[derive(Default)]
    pub struct LogWidget {
        pub parts: OnceCell<Parts>,
        pub bound: RefCell<Option<(super::LogRow, glib::SignalHandlerId)>>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for LogWidget {
        const NAME: &'static str = "SnitchLogWidget";
        type Type = super::LogWidget;
        type ParentType = gtk::Box;
    }

    impl ObjectImpl for LogWidget {
        fn constructed(&self) {
            self.parent_constructed();
            let label = |class: &str| {
                let label = gtk::Label::builder().xalign(0.0).css_classes([class]).build();
                label.set_valign(gtk::Align::Center);
                label
            };
            let short = |class: &str, end| {
                let label = label(class);
                label.set_ellipsize(end);
                label
            };
            let parts = Parts {
                day: label("day"),
                line: gtk::Box::builder().spacing(7).hexpand(true).build(),
                time: label("time"),
                mark: gtk::Image::builder().pixel_size(12).css_classes(["mark"]).build(),
                icon: gtk::Image::builder().pixel_size(16).build(),
                app: short("app", pango::EllipsizeMode::End),
                arrow: label("arrow"),
                server: short("server", pango::EllipsizeMode::Middle),
                count: label("badge"),
                left_out: short("dim", pango::EllipsizeMode::End),
                service: short("service", pango::EllipsizeMode::End),
            };
            parts.service.set_hexpand(true);
            parts.service.set_xalign(1.0);
            let line = &parts.line;
            line.append(&parts.time);
            line.append(&parts.mark);
            line.append(&parts.icon);
            line.append(&parts.app);
            line.append(&parts.arrow);
            line.append(&parts.server);
            line.append(&parts.count);
            line.append(&parts.left_out);
            line.append(&parts.service);
            self.obj().append(&parts.day);
            self.obj().append(line);
            let _ = self.parts.set(parts);
        }
    }
    impl WidgetImpl for LogWidget {}
    impl BoxImpl for LogWidget {}
}

glib::wrapper! {
    pub struct LogRow(ObjectSubclass<imp::LogRow>);
}

impl LogRow {
    fn new(row: Row) -> Self {
        let object: Self = glib::Object::new();
        object.imp().row.replace(Some(row));
        object
    }
    fn row(&self) -> Row {
        self.imp().row.borrow().clone().expect("given in new")
    }
    fn set_row(&self, row: Row) {
        let before = self.imp().row.replace(Some(row.clone()));
        if before != Some(row) {
            self.emit_by_name::<()>("changed", &[]);
        }
    }
}

glib::wrapper! {
    pub struct LogWidget(ObjectSubclass<imp::LogWidget>)
        @extends gtk::Box, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Orientable;
}

/// As the user writes times.
fn clock(time: i64) -> String {
    glib::DateTime::from_unix_local(time)
        .and_then(|time| time.format("%X"))
        .map_or_else(|_| String::new(), Into::into)
}

/// The whole line in words, for a screen reader and the tooltip.
fn words(line: &Line, server: &Server) -> String {
    let key = match (server.incoming, line.allowed) {
        (false, true) => "log-allowed",
        (false, false) => "log-denied",
        (true, true) => "log-incoming-allowed",
        (true, false) => "log-incoming-denied",
    };
    let (app, name) = (app_name(&server.app), server.name.as_str());
    tr!(key, app = app, server = name, time = clock(line.time))
}

impl LogWidget {
    fn bind(&self, item: &gtk::ListItem, object: &LogRow) {
        self.show(item, &object.row());
        let handler = object.connect_local(
            "changed",
            false,
            glib::clone!(
                #[weak(rename_to = widget)]
                self,
                #[weak]
                item,
                #[weak]
                object,
                #[upgrade_or]
                None,
                move |_| {
                    widget.show(&item, &object.row());
                    None
                }
            ),
        );
        self.imp().bound.replace(Some((object.clone(), handler)));
    }

    fn unbind(&self) {
        if let Some((object, handler)) = self.imp().bound.take() {
            object.disconnect(handler);
        }
    }

    fn show(&self, item: &gtk::ListItem, row: &Row) {
        let Some(parts) = self.imp().parts.get() else { return };
        let is_line = matches!(row, Row::Line(..));
        parts.day.set_visible(!is_line);
        parts.line.set_visible(is_line);
        item.set_selectable(is_line);
        item.set_activatable(is_line);
        item.set_focusable(is_line);
        let (line, server) = match row {
            Row::Day { title, .. } => {
                parts.day.set_text(title);
                item.set_accessible_label(title);
                self.set_css_classes(&["log-line"]);
                self.set_tooltip_text(None);
                return;
            }
            Row::Line(line, server) => (line, server),
        };
        parts.time.set_text(&clock(line.time));
        // The colour alone would not tell everyone.
        let (class, mark) = match (line.allowed, server.incoming) {
            (false, _) => ("denied", Some("snitch-deny-symbolic")),
            (true, true) => ("incoming", Some("snitch-incoming-symbolic")),
            (true, false) => ("allowed", None),
        };
        self.set_css_classes(&["log-line", class]);
        parts.mark.set_icon_name(mark);
        icons::show(&parts.icon, &server.app);
        parts.app.set_text(&app_name(&server.app));
        // To the server, which is on the left where one reads from the right.
        let rtl = self.direction() == gtk::TextDirection::Rtl;
        parts.arrow.set_text(if server.incoming == rtl { "→" } else { "←" });
        parts.server.set_text(&server.name);
        parts.count.set_visible(line.count > 1);
        parts.count.set_text(&format!("×{}", line.count));
        parts.left_out.set_visible(line.left_out > 0);
        parts.left_out.set_text(&tr!("log-left-out", count = line.left_out));
        parts.service.set_text(&server.service);
        let words = words(line, server);
        let times = if line.count > 1 {
            format!("{words} ({})", tr!("count-times", count = line.count))
        } else {
            words
        };
        item.set_accessible_label(&times);
        self.set_tooltip_text(Some(&format!("{times}\n{}, {}", server.address, server.service)));
    }
}

/// Further down than this, the user reads something there.
const TOP: f64 = 4.0;

pub enum Action {
    /// The entry of a line.
    Chosen(u64),
    /// Of everything again.
    All,
}

pub struct LogPage {
    pub widget: gtk::Box,
    title: gtk::Label,
    subtitle: gtk::Label,
    all: gtk::Button,
    view: gtk::ListView,
    store: gtk::gio::ListStore,
    selection: gtk::SingleSelection,
    empty: gtk::Label,
    /// How many came while the user was further down. Goes there.
    newer: gtk::Button,
    look: RefCell<Look>,
    /// The newest line that was seen at the top.
    seen: Cell<u64>,
    /// The list changes, which is not the user choosing something.
    changing: Cell<bool>,
    too_old: Cell<bool>,
}

impl LogPage {
    pub fn new(tell: impl Fn(Action) + 'static) -> Rc<Self> {
        let store = gtk::gio::ListStore::new::<LogRow>();
        let selection = gtk::SingleSelection::builder()
            .model(&store)
            .autoselect(false)
            .can_unselect(true)
            .build();
        let view = gtk::ListView::builder()
            .model(&selection)
            .factory(&factory())
            .css_classes(["log"])
            .build();
        view.update_property(&[gtk::accessible::Property::Label(&tr!("page-log"))]);
        let label = |class: &str| {
            let label = gtk::Label::builder().xalign(0.0).css_classes([class]).build();
            label.set_ellipsize(pango::EllipsizeMode::End);
            label
        };
        let (title, subtitle) = (label("headline"), label("subline"));
        let names =
            gtk::Box::builder().orientation(gtk::Orientation::Vertical).hexpand(true).build();
        names.append(&title);
        names.append(&subtitle);
        let all: gtk::Button = icons::button("close", &tr!("log-all"));
        all.set_valign(gtk::Align::Center);
        let head = gtk::Box::builder().spacing(10).css_classes(["log-head"]).build();
        head.append(&names);
        head.append(&all);

        let scrolled = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .vexpand(true)
            .child(&view)
            .build();
        let empty = gtk::Label::builder()
            .css_classes(["dim"])
            .wrap(true)
            .justify(gtk::Justification::Center)
            .margin_start(20)
            .margin_end(20)
            .can_target(false)
            .build();
        let newer = gtk::Button::builder()
            .css_classes(["pill", "suggested-action", "newer"])
            .halign(gtk::Align::Center)
            .valign(gtk::Align::Start)
            .visible(false)
            .build();
        let over = gtk::Overlay::builder().child(&scrolled).build();
        over.add_overlay(&empty);
        over.add_overlay(&newer);
        let widget = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .css_classes(["log-page"])
            .build();
        widget.append(&head);
        widget.append(&over);

        let page = Rc::new(Self {
            widget,
            title,
            subtitle,
            all,
            view,
            store,
            selection,
            empty,
            newer,
            look: RefCell::default(),
            seen: Cell::new(0),
            changing: Cell::new(false),
            too_old: Cell::new(false),
        });
        let tell = Rc::new(tell);
        page.selection.connect_selected_item_notify(glib::clone!(
            #[weak]
            page,
            #[strong]
            tell,
            move |selection| {
                let row = selection.selected_item().and_downcast::<LogRow>();
                if let Some(Row::Line(line, _)) = row.map(|row| row.row())
                    && !page.changing.get()
                {
                    tell(Action::Chosen(line.entry));
                }
            }
        ));
        page.all.connect_clicked(move |_| tell(Action::All));
        page.newer.connect_clicked(glib::clone!(
            #[weak]
            page,
            move |_| page.view.scroll_to(0, gtk::ListScrollFlags::NONE, None)
        ));
        scrolled.vadjustment().connect_value_changed(glib::clone!(
            #[weak]
            page,
            move |_| page.show_newer()
        ));
        page
    }

    /// The service does not know what a log is.
    pub fn set_too_old(&self, too_old: bool) {
        self.too_old.set(too_old);
    }

    /// Something else was chosen in the list.
    pub fn unselect(&self) {
        self.selection.set_selected(gtk::INVALID_LIST_POSITION);
    }

    fn at_top(&self) -> bool {
        self.view.vadjustment().is_none_or(|place| place.value() <= TOP)
    }

    /// The newest first, each with its place.
    fn lines(&self) -> impl Iterator<Item = u64> {
        self.store.iter::<LogRow>().flatten().filter_map(|object| {
            match &*object.imp().row.borrow() {
                Some(Row::Line(line, _)) => Some(line.id),
                _ => None,
            }
        })
    }

    fn show_newer(&self) {
        if self.at_top() {
            self.seen.set(self.lines().next().unwrap_or(0).max(self.seen.get()));
        }
        let count = self.lines().take_while(|id| *id > self.seen.get()).count();
        self.newer.set_visible(count > 0);
        if count > 0 {
            self.newer.set_label(&tr!("log-newer", count = count));
        }
    }

    pub fn show(&self, rows: Vec<Row>, look: Look, nothing_known: bool) {
        let other = *self.look.borrow() != look;
        let top = other || self.at_top();
        self.show_head(&rows, &look);
        self.look.replace(look);
        self.empty.set_visible(rows.is_empty());
        if rows.is_empty() {
            self.empty.set_text(&tr!(match (self.too_old.get(), nothing_known) {
                (true, _) => "log-too-old",
                (_, true) => "log-empty",
                _ => "nothing-fits",
            }));
        }

        let old: Vec<LogRow> = self.store.iter::<LogRow>().flatten().collect();
        let before: Vec<Same> = old.iter().map(|object| object.row().same()).collect();
        let after: Vec<Same> = rows.iter().map(Row::same).collect();
        let changes = changes(&before, &after);
        let known: HashMap<Same, LogRow> = before.into_iter().zip(old).collect();
        let objects: Vec<LogRow> = rows
            .into_iter()
            .map(|row| match known.get(&row.same()) {
                Some(object) => {
                    object.set_row(row);
                    object.clone()
                }
                None => LogRow::new(row),
            })
            .collect();
        self.changing.set(true);
        for Change { at, removed, added } in &changes {
            self.store.splice(*at as u32, *removed as u32, &objects[added.clone()]);
        }
        self.changing.set(false);
        if top && !changes.is_empty() && !objects.is_empty() {
            self.view.scroll_to(0, gtk::ListScrollFlags::NONE, None);
            self.seen.set(self.lines().next().unwrap_or(0).max(self.seen.get()));
        }
        self.show_newer();
    }

    fn show_head(&self, rows: &[Row], look: &Look) {
        let lines = || {
            rows.iter().filter_map(|row| match row {
                Row::Line(line, server) => Some((line, server)),
                Row::Day { .. } => None,
            })
        };
        let title = match &look.inside[..] {
            [] => tr!("page-log"),
            [key] => match key.level() {
                Level::App => {
                    lines().next().map_or_else(|| tr!("page-log"), |(_, one)| app_name(&one.app))
                }
                Level::Country => country_title(key.name()),
                Level::Domain | Level::Server => key.name().to_owned(),
            },
            more => tr!("count-chosen", count = more.len()),
        };
        self.title.set_text(&title);
        let domains: HashSet<&str> = lines().map(|(_, server)| server.domain.as_str()).collect();
        let connections: u64 = lines().map(|(line, _)| u64::from(line.count)).sum();
        self.subtitle.set_text(&tr!(
            "log-counts",
            connections = tr!("count-connections", count = connections),
            domains = tr!("count-domains", count = domains.len())
        ));
        self.all.set_visible(!look.inside.is_empty());
    }
}

fn factory() -> gtk::SignalListItemFactory {
    let factory = gtk::SignalListItemFactory::new();
    let item = |object: &glib::Object| {
        object.clone().downcast::<gtk::ListItem>().expect("the list makes these")
    };
    let widget = move |object: &glib::Object| {
        item(object).child().and_downcast::<LogWidget>().expect("set up before")
    };
    factory.connect_setup(move |_, object| {
        item(object).set_child(Some(&glib::Object::new::<LogWidget>()));
    });
    factory.connect_bind(move |_, object| {
        let row = item(object).item().and_downcast::<LogRow>().expect("the store has these");
        widget(object).bind(&item(object), &row);
    });
    factory.connect_unbind(move |_, object| widget(object).unbind());
    factory
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::{Scope, Token};
    use crate::model::tests::entry;

    fn model() -> Model {
        let mut model = Model::default();
        model.replace(vec![
            entry(1, "Brave", "www.example.com", 9),
            entry(2, "Brave", "other.net", 9),
            entry(3, "Steam", "steam.net", 9),
        ]);
        model
    }

    /// Days of a hundred seconds: a day as `-DAY`, a line as its entry.
    fn shown(log: &Log, look: &Look) -> Vec<i64> {
        let rows = rows(log, &model(), look, |time| time / 100, |time| time.to_string());
        rows.iter()
            .map(|row| match row {
                Row::Day { day, .. } => -day,
                Row::Line(line, _) => line.entry as i64,
            })
            .collect()
    }

    #[test]
    fn newest_first_by_day() {
        let mut log = Log::default();
        for (time, entry, allowed) in
            [(150, 1, true), (199, 2, false), (200, 3, true), (250, 9, true), (260, 1, false)]
        {
            log.add(time, entry, allowed);
        }
        let all = Look::default();
        assert_eq!(shown(&log, &all), [-2, 1, 3, -1, 2, 1], "9 is not known");
        let look = |change: fn(&mut Look)| {
            let mut look = Look::default();
            change(&mut look);
            shown(&log, &look)
        };
        assert_eq!(look(|look| look.filter.denied = true), [-2, 1, -1, 2], "not as it is now");
        assert_eq!(look(|look| look.filter.since = Some(200)), [-2, 1, 3]);
        assert!(look(|look| look.filter.incoming = true).is_empty());
        assert_eq!(look(|look| look.time = Some(199..201)), [-2, 3, -1, 2]);
        assert_eq!(look(|look| look.inside = vec![Key::of(&[(Level::App, "app:Steam")])]), [-2, 3]);
        let words = look(|look| look.filter.typing = Token::new(Scope::Names, "example"));
        assert_eq!(words, [-2, 1, -1, 1]);
    }

    #[test]
    fn only_the_ends_change() {
        let lines = |ids: &[u64]| ids.iter().map(|id| Same::Line(*id)).collect::<Vec<_>>();
        let apply = |old: &[Same], new: &[Same]| {
            let mut list = old.to_vec();
            for Change { at, removed, added } in changes(old, new) {
                list.splice(at..at + removed, new[added].iter().copied());
            }
            assert_eq!(list, new);
        };
        let (old, new) = (lines(&[5, 4, 3, 2, 1]), lines(&[7, 6, 5, 4, 3]));
        let expected =
            [Change { at: 0, removed: 0, added: 0..2 }, Change { at: 5, removed: 2, added: 5..5 }];
        assert_eq!(changes(&old, &new), expected);
        assert!(changes(&new, &new).is_empty());
        for (old, new) in [
            (&old[..], &new[..]),
            (&[], &new),
            (&old, &[]),
            (&old, &lines(&[9, 4, 8, 1])),
            (&old, &lines(&[1, 5])),
        ] {
            apply(old, new);
        }
    }
}
