//! Puts the parts together: what comes from the service goes to all of them, and what
//! the user does in one of them changes the others.

use crate::connection::{Callback, Connection, Message, Trouble};
use crate::filter::{self, Filter, Scope, Token};
use crate::hints::Hints;
use crate::inspector::{self, Inspector};
use crate::log::{self, LogPage, Look};
use crate::model::{self, Group, Key, Level, Model, Order, Spot};
use crate::notices::Notices;
use crate::notify::Notifier;
use crate::origin::Origins;
use crate::period::{self, View};
use crate::tree::{self, Tree};
use crate::widgets::{Chart, Glass, PauseBar, chart};
use crate::{ID, Options, icons, shot, sites};
use adw::prelude::*;
use gtk::{gdk, gio, glib, pango};
use snitch_core::log::Log;
use snitch_core::net::Direction;
use snitch_core::protocol::{Event, Mode, Period, Reply, Request, State, Traffic};
use snitch_core::rules::{Action, Lifetime, Origin, Rule};
use snitch_core::{format, pause, tr};
use snitch_manage::{Alerts, Backend, DnsView, ListsView, ProfilesView, RulesView, SettingsView};
use snitch_map::{MapView, Point};
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::rc::Rc;
use std::time::Duration;

pub const PAGES: [&str; 7] = ["map", "log", "rules", "lists", "dns", "profiles", "settings"];

const DEFAULT_SIZE: (i32, i32) = (1180, 680);

pub struct Window {
    window: adw::ApplicationWindow,
    connection: Connection,
    hold: RefCell<Option<gio::ApplicationHoldGuard>>,
    screenshot: RefCell<Option<std::path::PathBuf>>,
    wanted_app: RefCell<Option<String>>,
    wanted_search: RefCell<Option<String>>,
    /// Apps to choose once they are loaded, by their `id`.
    wanted_ids: RefCell<Vec<String>>,

    model: RefCell<Model>,
    filter: RefCell<Filter>,
    state: RefCell<Option<State>>,
    spots: RefCell<BTreeMap<u64, Spot>>,
    /// The chosen bars of the chart.
    view: Cell<View>,
    shown: RefCell<Option<Period>>,
    asking: Cell<bool>,
    ask_again: Cell<bool>,
    ticks: Cell<u32>,
    loaded: Cell<bool>,

    outer: gtk::Stack,
    offline: adw::StatusPage,
    locked: adw::StatusPage,
    /// The password is asked for, or was not entered since the window was opened.
    asked_unlock: Cell<bool>,
    toasts: adw::ToastOverlay,
    banner: adw::Banner,
    paused: PauseBar,
    tree: OnceCell<Rc<Tree>>,
    empty: gtk::Label,
    search: gtk::Text,
    hints: OnceCell<Rc<Hints>>,
    /// Empties the search.
    clear: gtk::Button,
    tokens: gtk::FlowBox,
    incoming: gtk::ToggleButton,
    denied: gtk::ToggleButton,
    times: gtk::MenuButton,
    mode: gtk::MenuButton,
    sent: gtk::Label,
    received: gtk::Label,
    /// Of the time in the chart.
    amounts: Cell<(u64, u64)>,
    /// Shows how quick it is now instead.
    rates: Cell<bool>,
    chart: Chart,
    period: gtk::Label,
    zoom_in: gtk::Button,
    zoom_out: gtk::Button,
    later: gtk::Button,
    now: gtk::Button,
    pages: gtk::Stack,
    map: MapView,
    inspector: OnceCell<Rc<Inspector>>,
    panel: gtk::Revealer,
    glass: OnceCell<Glass>,
    rules: RulesView,
    log: RefCell<Log>,
    log_page: OnceCell<Rc<LogPage>>,
    /// What the log is about: what was chosen in the list, but not with a line of the log.
    log_inside: RefCell<Vec<Key>>,
    /// The chosen part of the chart.
    log_time: RefCell<Option<Range<i64>>>,
    /// A line is being looked for in the list.
    revealing: Cell<bool>,
    lists: ListsView,
    profiles: ProfilesView,
    settings: SettingsView,
    dns: DnsView,
    alerts: Alerts,
    notices: OnceCell<Rc<Notices>>,
    origins: Rc<Origins>,
    me: std::rc::Weak<Self>,
}

fn now() -> i64 {
    glib::real_time() / 1_000_000
}

/// Seconds that the clock on the wall is ahead.
fn offset() -> i64 {
    glib::DateTime::now_local().map_or(0, |time| time.utc_offset().as_seconds())
}

fn written(time: i64, pattern: &str) -> String {
    glib::DateTime::from_unix_local(time)
        .and_then(|time| time.format(pattern))
        .map_or_else(|_| String::new(), Into::into)
}

fn vertical() -> gtk::Box {
    gtk::Box::builder().orientation(gtk::Orientation::Vertical).build()
}

impl Window {
    pub fn new(app: &adw::Application, options: &Options) -> Rc<Self> {
        let window = adw::ApplicationWindow::builder()
            .application(app)
            .title("Linux Snitch")
            .icon_name(ID)
            .css_classes(["snitch"])
            .width_request(620)
            .height_request(420)
            .build();
        let (width, height) = options.size.unwrap_or(DEFAULT_SIZE);
        window.set_default_size(width, height);

        let this = Rc::new_cyclic(|weak: &std::rc::Weak<Self>| {
            let receiver = weak.clone();
            let connection = Connection::open(move |message| {
                if let Some(window) = receiver.upgrade() {
                    window.receive(message);
                }
            });
            let backend = Backend::new({
                let connection = connection.clone();
                move |request, done| connection.send(request, done)
            });
            Self {
                window,
                connection,
                hold: RefCell::default(),
                screenshot: RefCell::new(options.screenshot.clone()),
                wanted_app: RefCell::default(),
                wanted_search: RefCell::default(),
                wanted_ids: RefCell::default(),
                model: RefCell::default(),
                filter: RefCell::default(),
                state: RefCell::default(),
                spots: RefCell::default(),
                view: Cell::default(),
                shown: RefCell::default(),
                asking: Cell::new(false),
                ask_again: Cell::new(false),
                ticks: Cell::new(0),
                loaded: Cell::new(false),
                outer: gtk::Stack::builder()
                    .transition_type(gtk::StackTransitionType::Crossfade)
                    .build(),
                offline: adw::StatusPage::builder().icon_name("snitch-offline-symbolic").build(),
                locked: adw::StatusPage::builder()
                    .icon_name("snitch-dns-symbolic")
                    .title(tr!("locked"))
                    .description(tr!("locked-about"))
                    .build(),
                asked_unlock: Cell::new(false),
                toasts: adw::ToastOverlay::new(),
                banner: adw::Banner::new(""),
                paused: PauseBar::new(),
                tree: OnceCell::new(),
                empty: gtk::Label::builder()
                    .css_classes(["dim"])
                    .wrap(true)
                    .justify(gtk::Justification::Center)
                    .margin_start(20)
                    .margin_end(20)
                    .can_target(false)
                    .visible(false)
                    .build(),
                search: gtk::Text::builder().hexpand(true).placeholder_text(tr!("search")).build(),
                hints: OnceCell::new(),
                clear: icons::button("clear", &tr!("search-clear")),
                tokens: gtk::FlowBox::builder()
                    .css_classes(["tokens"])
                    .selection_mode(gtk::SelectionMode::None)
                    .max_children_per_line(8)
                    .column_spacing(3)
                    .row_spacing(3)
                    .visible(false)
                    .build(),
                incoming: icons::button("incoming", &tr!("filter-incoming")),
                denied: icons::button("denied", &tr!("filter-denied")),
                times: icons::button("clock", &tr!("filter-time")),
                mode: gtk::MenuButton::builder().focus_on_click(false).build(),
                sent: gtk::Label::builder().hexpand(true).xalign(1.0).build(),
                received: gtk::Label::builder().hexpand(true).xalign(1.0).build(),
                amounts: Cell::default(),
                rates: Cell::default(),
                chart: Chart::new(),
                period: gtk::Label::builder()
                    .hexpand(true)
                    .ellipsize(pango::EllipsizeMode::End)
                    .build(),
                zoom_in: icons::button("zoom-in", &tr!("zoom-in")),
                zoom_out: icons::button("zoom-out", &tr!("zoom-out")),
                later: icons::button("later", &tr!("later")),
                now: icons::button("now", &tr!("now")),
                pages: gtk::Stack::builder()
                    .transition_type(gtk::StackTransitionType::Crossfade)
                    .transition_duration(120)
                    .hexpand(true)
                    .vexpand(true)
                    .build(),
                map: MapView::new(),
                inspector: OnceCell::new(),
                panel: gtk::Revealer::builder()
                    .transition_type(gtk::RevealerTransitionType::SlideLeft)
                    .reveal_child(true)
                    .build(),
                glass: OnceCell::new(),
                rules: RulesView::new(&backend),
                log: RefCell::default(),
                log_page: OnceCell::new(),
                log_inside: RefCell::default(),
                log_time: RefCell::default(),
                revealing: Cell::new(false),
                lists: ListsView::new(&backend),
                profiles: ProfilesView::new(&backend),
                settings: SettingsView::new(&backend),
                dns: DnsView::new(&backend),
                alerts: Alerts::new(app, &backend),
                notices: OnceCell::new(),
                origins: Rc::default(),
                me: weak.clone(),
            }
        });
        this.build();
        if options.screenshot.is_none() {
            this.start_notices(app);
        }
        if !options.demo {
            let window = Rc::downgrade(&this);
            icons::start_sites(move |wanted| {
                window.upgrade().map_or_else(Default::default, |window| {
                    sites::fetchable(window.model.borrow().items.values(), wanted)
                })
            });
        }
        this
    }

    fn start_notices(self: &Rc<Self>, app: &adw::Application) {
        let notifier = Notifier::new();
        let connection = self.connection.clone();
        let window = Rc::downgrade(self);
        let notices = Notices::new(
            &notifier,
            move |request, done| connection.send(request, done),
            move |apps, token| {
                if let Some(window) = window.upgrade() {
                    if let Some(token) = token {
                        window.window.set_startup_id(&token);
                    }
                    window.show_apps(apps);
                }
            },
        );
        let _ = self.notices.set(notices);
        app.connect_shutdown(move |_| notifier.close_all());
    }

    /// Opens the window with these chosen.
    fn show_apps(self: &Rc<Self>, apps: Vec<String>) {
        self.wanted_ids.replace(apps);
        self.present(&Options::default());
        if self.loaded.get() {
            self.show_wanted();
        }
    }

    /// Keeps running without a window, to show alerts.
    pub fn stay(&self) {
        if let Some(app) = self.window.application() {
            self.hold.replace(Some(app.hold()));
        }
    }

    pub fn present(self: &Rc<Self>, options: &Options) {
        if let Some(page) = &options.page {
            self.go(page);
        }
        if let Some(group) = options.group {
            let _ = WidgetExt::activate_action(
                &self.window,
                "win.group",
                Some(&group.key().to_variant()),
            );
        }
        if let Some(name) = &options.app {
            self.wanted_app.replace(Some(name.to_lowercase()));
            if self.loaded.get() {
                self.show_wanted();
            }
        }
        if let Some(text) = &options.search {
            self.wanted_search.replace(Some(text.clone()));
            if self.loaded.get() {
                self.show_wanted();
            }
        }
        self.window.present();
        self.refresh();
    }

    // ---- What it looks like

    fn build(self: &Rc<Self>) {
        let (tree, inspector) = (
            Tree::new(glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |action| window.tree_action(action)
            )),
            Inspector::new(glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |action| window.inspector_action(action)
            )),
        );
        let _ = self.tree.set(tree);
        let _ = self.inspector.set(inspector);
        let _ = self.log_page.set(LogPage::new(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |action| match action {
                log::Action::Chosen(entry) => window.reveal(entry),
                log::Action::All => window.tree().choose([]),
            }
        )));
        let _ = self.hints.set(Hints::new(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |token| window.take(token)
        )));

        for (name, page) in [
            ("map", self.map.upcast_ref::<gtk::Widget>()),
            ("log", self.log_page().widget.upcast_ref()),
            ("rules", self.rules.upcast_ref()),
            ("lists", self.lists.upcast_ref()),
            ("profiles", self.profiles.upcast_ref()),
            ("settings", self.settings.upcast_ref()),
            ("dns", self.dns.upcast_ref()),
        ] {
            self.pages.add_named(page, Some(name));
        }
        let glass = Glass::new(&self.inspector().widget, &self.map);
        glass.set_shines(true);
        self.panel.set_child(Some(&glass));
        let _ = self.glass.set(glass);

        let centre = vertical();
        centre.append(&self.banner);
        centre.append(&self.paused.widget);
        centre.append(&self.pages);
        let main = gtk::Box::default();
        main.append(&self.side());
        main.append(&gtk::Separator::new(gtk::Orientation::Vertical));
        main.append(&centre);
        main.append(&self.panel);

        let gone = adw::ToolbarView::builder().content(&self.offline).build();
        gone.add_top_bar(&adw::HeaderBar::builder().show_title(false).build());
        self.outer.add_named(&gtk::Box::default(), Some("waiting"));
        self.outer.add_named(&main, Some("main"));
        self.outer.add_named(&gone, Some("offline"));
        let unlock = gtk::Button::builder()
            .label(tr!("locked-show"))
            .halign(gtk::Align::Center)
            .css_classes(["suggested-action"])
            .build();
        unlock.connect_clicked(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.unlock()
        ));
        self.locked.set_child(Some(&unlock));
        let closed = adw::ToolbarView::builder().content(&self.locked).build();
        closed.add_top_bar(&adw::HeaderBar::builder().show_title(false).build());
        self.outer.add_named(&closed, Some("locked"));
        // In the background nobody has asked to see anything.
        self.window.connect_show(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| {
                if window.is_locked() {
                    window.unlock();
                }
            }
        ));
        self.toasts.set_child(Some(&self.outer));
        self.window.set_content(Some(&self.toasts));

        self.map.connect_selected(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, ids| window.place_chosen(&ids)
        ));
        let style = adw::StyleManager::default();
        self.map.set_dark(style.is_dark());
        style.connect_dark_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |style| {
                window.map.set_dark(style.is_dark());
                window.window.queue_draw();
                window.chart.queue_draw();
            }
        ));
        self.banner.set_use_markup(false);
        self.actions();
        // In the background there is one window all the time, and closing it hides it.
        self.window.connect_close_request(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |shown| {
                if window.hold.borrow().is_none() {
                    return glib::Propagation::Proceed;
                }
                shown.set_visible(false);
                glib::Propagation::Stop
            }
        ));
    }

    fn side(self: &Rc<Self>) -> gtk::Widget {
        let toolbar = gtk::CenterBox::builder().css_classes(["toolbar"]).build();
        // Empty where the desktop wants no buttons, as tiling ones do.
        let start = gtk::Box::builder().spacing(6).build();
        start.append(&gtk::WindowControls::new(gtk::PackType::Start));
        start.append(&gtk::WindowControls::new(gtk::PackType::End));
        start.append(&self.mode);
        let buttons = gtk::Box::builder().spacing(2).build();
        for (page, icon) in [
            ("rules", "rules"),
            ("lists", "lists"),
            ("dns", "dns"),
            ("profiles", "profiles"),
            ("settings", "settings"),
            ("log", "log"),
            ("map", "map"),
        ] {
            let button: gtk::ToggleButton = icons::button(icon, &tr!(&format!("page-{page}")));
            button.set_action_name(Some("win.page"));
            button.set_action_target_value(Some(&page.to_variant()));
            buttons.append(&button);
        }
        let info: gtk::ToggleButton = icons::button("info", &tr!("toggle-inspector"));
        info.set_action_name(Some("win.inspector"));
        buttons.append(&info);
        toolbar.set_start_widget(Some(&start));
        toolbar.set_end_widget(Some(&buttons));

        let search = gtk::Box::builder().spacing(4).css_classes(["search"]).build();
        search.append(&icons::symbol("search"));
        search.append(&self.search);
        self.clear.add_css_class("clear");
        self.clear.set_visible(false);
        search.append(&self.clear);
        for button in [
            self.incoming.upcast_ref::<gtk::Widget>(),
            self.denied.upcast_ref(),
            self.times.upcast_ref(),
        ] {
            search.append(&gtk::Separator::new(gtk::Orientation::Vertical));
            search.append(button);
        }
        self.times.set_menu_model(Some(&times_menu()));
        self.search_signals();

        let list = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .vexpand(true)
            .child(&self.tree().view)
            .build();
        self.tree().view.update_property(&[gtk::accessible::Property::Label(&tr!("connections"))]);
        let list = gtk::Overlay::builder().child(&list).build();
        list.add_overlay(&self.empty);
        list.add_overlay(&self.hints().list);

        let handle = gtk::WindowHandle::builder().child(&toolbar).build();
        handle.add_css_class("toolbar");
        toolbar.remove_css_class("toolbar");
        let side = vertical();
        side.add_css_class("side");
        side.set_width_request(292);
        // Otherwise it takes this from the search field, and half of the window with it.
        side.set_hexpand(false);
        side.append(&handle);
        side.append(&search);
        side.append(&self.tokens);
        side.append(&list);
        side.append(&self.below());
        side.upcast()
    }

    /// The traffic under the list.
    fn below(self: &Rc<Self>) -> gtk::Widget {
        let pill = |name: &str, text: &str, amount: &gtk::Label| {
            let row = gtk::Box::builder().spacing(4).build();
            amount.add_css_class("numeric");
            row.append(&icons::symbol(name));
            row.append(&gtk::Label::builder().label(text).css_classes(["what"]).build());
            row.append(amount);
            let pill = gtk::Button::builder()
                .child(&row)
                .css_classes(["pill", name])
                .tooltip_text(tr!("amount-or-rate"))
                .build();
            pill.connect_clicked(glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_| window.switch_amounts()
            ));
            pill
        };
        let pills = gtk::Box::builder().spacing(4).homogeneous(true).build();
        pills.append(&pill("up", &tr!("sent"), &self.sent));
        pills.append(&pill("down", &tr!("received"), &self.received));

        // Time runs to the right, so its buttons do as well.
        let controls = gtk::Box::builder().spacing(4).css_classes(["controls"]).build();
        controls.set_direction(gtk::TextDirection::Ltr);
        let group = || {
            let group = gtk::Box::default();
            group.set_direction(gtk::TextDirection::Ltr);
            group
        };
        let zoom = group();
        zoom.append(&self.zoom_out);
        zoom.append(&self.zoom_in);
        let paging = group();
        paging.set_hexpand(true);
        let earlier: gtk::Button = icons::button("earlier", &tr!("earlier"));
        paging.append(&earlier);
        paging.append(&self.period);
        paging.append(&self.later);
        let end = group();
        let order: gtk::MenuButton = icons::button("sort", &tr!("sort"));
        order.set_menu_model(Some(&order_menu()));
        end.append(&self.now);
        end.append(&order);
        controls.append(&zoom);
        controls.append(&paging);
        controls.append(&end);

        type Change = fn(&mut View);
        let changes: [(&gtk::Button, Change); 5] = [
            (&self.zoom_in, |view| view.zoom(true)),
            (&self.zoom_out, |view| view.zoom(false)),
            (&earlier, |view| view.page(false, now(), offset())),
            (&self.later, |view| view.page(true, now(), offset())),
            (&self.now, |view| view.now()),
        ];
        for (button, change) in changes {
            button.connect_clicked(glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_| {
                    let mut view = window.view.get();
                    change(&mut view);
                    window.view.set(view);
                    window.chart_chosen(None);
                    window.ask_traffic();
                }
            ));
        }
        self.chart.connect_chosen(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |bars| window.chart_chosen(bars)
        ));
        self.chart.set_times(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or_default]
            move |bar| window.bar_time(bar)
        ));
        // The wheel goes back and forth in time, and with Ctrl it zooms.
        let wheel = gtk::EventControllerScroll::new(
            gtk::EventControllerScrollFlags::VERTICAL | gtk::EventControllerScrollFlags::DISCRETE,
        );
        wheel.connect_scroll(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, _, y| {
                let button = if y < 0.0 { &window.zoom_in } else { &window.zoom_out };
                if button.is_sensitive() {
                    button.emit_clicked();
                }
                glib::Propagation::Stop
            }
        ));
        self.chart.add_controller(wheel);

        let all = vertical();
        all.set_spacing(4);
        all.add_css_class("below");
        all.append(&pills);
        all.append(&self.chart);
        all.append(&controls);
        all.upcast()
    }

    fn search_signals(self: &Rc<Self>) {
        self.search.connect_changed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |text| {
                window.filter.borrow_mut().typing = Token::new(Scope::Names, &text.text());
                window.show_hints();
                window.show_clear();
                window.refresh();
            }
        ));
        self.search.connect_has_focus_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |text| {
                if text.has_focus() {
                    window.show_hints();
                } else {
                    window.hints().hide();
                }
            }
        ));
        self.clear.connect_clicked(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| {
                let mut filter = window.filter.borrow_mut();
                filter.tokens.clear();
                filter.unconfirmed = false;
                drop(filter);
                window.search.set_text("");
                window.map.set_selected(&[]);
                window.place_chosen(&[]);
                window.show_tokens();
            }
        ));
        self.search.connect_activate(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |text| {
                let chosen = window.hints().chosen();
                if let Some(token) = chosen.or_else(|| Token::new(Scope::Names, &text.text())) {
                    window.take(token);
                }
            }
        ));
        let keys = gtk::EventControllerKey::new();
        keys.set_propagation_phase(gtk::PropagationPhase::Capture);
        keys.connect_key_pressed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, key, _, _| match key {
                gdk::Key::BackSpace if window.search.text().is_empty() => {
                    window.filter.borrow_mut().tokens.pop();
                    window.show_tokens();
                    window.refresh();
                    glib::Propagation::Stop
                }
                gdk::Key::Escape => {
                    if window.search.text().is_empty() {
                        window.tree().view.grab_focus();
                    }
                    window.search.set_text("");
                    glib::Propagation::Stop
                }
                gdk::Key::Down if window.hints().step(1) => glib::Propagation::Stop,
                gdk::Key::Up if window.hints().step(-1) => glib::Propagation::Stop,
                gdk::Key::Down => {
                    window.tree().view.grab_focus();
                    glib::Propagation::Stop
                }
                _ => glib::Propagation::Proceed,
            }
        ));
        self.search.add_controller(keys);
        self.incoming.connect_toggled(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |button| {
                window.filter.borrow_mut().incoming = button.is_active();
                window.refresh();
            }
        ));
        self.denied.connect_toggled(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |button| {
                window.filter.borrow_mut().denied = button.is_active();
                window.refresh();
            }
        ));
    }

    fn actions(self: &Rc<Self>) {
        let text = Some(glib::VariantTy::STRING);
        let choice = |name: &str, first: &str, act: fn(&Rc<Self>, &str)| {
            let action = gio::SimpleAction::new_stateful(name, text, &first.to_variant());
            action.connect_activate(glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |action, value| {
                    if let Some(value) = value {
                        action.set_state(value);
                        act(&window, value.str().unwrap_or_default());
                    }
                }
            ));
            self.window.add_action(&action);
        };
        choice("page", "map", |window, page| window.show_page(page));
        choice("order", Order::default().key(), |window, key| {
            let order = Order::ALL.into_iter().find(|order| order.key() == key);
            window.model.borrow_mut().order = order.unwrap_or_default();
            window.refresh();
        });
        choice("group", Group::default().key(), |window, key| {
            let group = Group::ALL.into_iter().find(|group| group.key() == key);
            window.model.borrow_mut().group = group.unwrap_or_default();
            // The same connections are in other rows now.
            window.tree().choose([]);
            window.refresh();
        });
        choice("since", "since-always", |window, key| window.show_since(key));
        choice("mode", "", |window, key| {
            if let Some(mode) = Mode::ALL.into_iter().find(|mode| mode.key() == key) {
                window.change(Request::SetMode(mode));
            }
        });
        choice("profile", "", |window, name| {
            let name = (!name.is_empty()).then(|| name.to_owned());
            window.change(Request::SetProfile(name));
        });

        let inspector = gio::SimpleAction::new_stateful("inspector", None, &true.to_variant());
        inspector.connect_activate(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |action, _| {
                let shown = !window.panel.reveals_child();
                window.panel.set_reveal_child(shown);
                action.set_state(&shown.to_variant());
            }
        ));
        self.window.add_action(&inspector);

        let pause = gio::SimpleAction::new("pause", Some(glib::VariantTy::UINT32));
        pause.connect_activate(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, minutes| {
                if let Some(minutes) = minutes.and_then(glib::Variant::get) {
                    window.change(Request::Pause(minutes));
                }
            }
        ));
        self.window.add_action(&pause);

        let simple = |name: &str, act: fn(&Rc<Self>)| {
            let action = gio::SimpleAction::new(name, None);
            action.connect_activate(glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_, _| act(&window)
            ));
            self.window.add_action(&action);
        };
        simple("search", |window| {
            window.search.grab_focus();
        });
        simple("log", |window| {
            let shown = window.pages.visible_child_name().is_some_and(|page| page == "log");
            window.go(if shown { "map" } else { "log" });
        });
        simple("since-now", |window| {
            let on = window.filter.borrow().since.is_some();
            let key = if on { "since-always" } else { "since-now" };
            let _ =
                WidgetExt::activate_action(&window.window, "win.since", Some(&key.to_variant()));
        });
        simple("copy", |window| {
            let names: Vec<String> = window.tree().chosen().iter().map(name_of).collect();
            window.window.clipboard().set_text(&names.join("\n"));
        });
        simple("rule", |window| window.edit_chosen());
        simple("show-rules", |window| {
            if let Some(key) = window.tree().chosen().first() {
                window.rules.show_app(key.app());
                window.go("rules");
            }
        });
        simple("forget", |window| window.forget_chosen());
        simple("resume", |window| window.change(Request::Resume));
        simple("close", |window| window.window.close());

        if let Some(app) = self.window.application() {
            for (action, keys) in [
                ("win.search", ["<Ctrl>f"]),
                ("win.inspector", ["<Ctrl>i"]),
                ("win.since-now", ["<Ctrl>k"]),
                ("win.log", ["<Ctrl>l"]),
                ("win.close", ["<Ctrl>w"]),
            ] {
                app.set_accels_for_action(action, &keys);
            }
        }
    }

    fn tree(&self) -> &Rc<Tree> {
        self.tree.get().expect("made in build")
    }

    fn inspector(&self) -> &Rc<Inspector> {
        self.inspector.get().expect("made in build")
    }

    fn log_page(&self) -> &Rc<LogPage> {
        self.log_page.get().expect("made in build")
    }

    fn go(&self, page: &str) {
        let _ = WidgetExt::activate_action(&self.window, "win.page", Some(&page.to_variant()));
    }

    fn show_page(&self, page: &str) {
        self.pages.set_visible_child_name(page);
        if let Some(glass) = self.glass.get() {
            glass.set_shines(page == "map");
        }
        self.show_log();
    }

    // ---- What comes from the service

    fn receive(self: &Rc<Self>, message: Message) {
        match message {
            Message::Offline(trouble) => self.show_offline(trouble),
            Message::Event(event) => self.event(event),
        }
    }

    fn show_offline(&self, trouble: Trouble) {
        let (title, text) = match trouble {
            Trouble::Missing => (tr!("offline-missing"), tr!("offline-missing-text")),
            Trouble::Forbidden => (tr!("offline-forbidden"), tr!("offline-forbidden-text")),
            Trouble::Version => (tr!("offline-version"), tr!("offline-version-text")),
        };
        self.offline.set_title(&title);
        self.offline.set_description(Some(&glib::markup_escape_text(&text)));
        self.outer.set_visible_child_name("offline");
        self.loaded.set(false);
    }

    fn event(self: &Rc<Self>, event: Event) {
        match event {
            Event::State(state) if state.locked => {
                self.show_state(*state);
                self.loaded.set(false);
                self.outer.set_visible_child_name("locked");
                if self.window.is_visible() && !self.asked_unlock.get() {
                    self.unlock();
                }
            }
            Event::State(state) => {
                let first = !self.loaded.get();
                self.show_state(*state);
                if first {
                    // Another service counts its lines from one again.
                    self.log.replace(Log::default());
                    self.load();
                }
            }
            Event::Tick { entries, limits, .. } => {
                if !self.loaded.get() {
                    return;
                }
                if let Some(state) = self.state.borrow_mut().as_mut() {
                    state.set_used(&limits);
                }
                self.model.borrow_mut().update(entries);
                // Nobody looks.
                if !self.window.is_visible() {
                    return;
                }
                if let Some(state) = self.state.borrow().as_ref() {
                    self.rules.set_used(&state.limits);
                }
                self.refresh();
                self.show_pause();
                let ticks = self.ticks.get().wrapping_add(1);
                self.ticks.set(ticks);
                let wait = (self.view.get().step() / 60).clamp(1, 30) as u32;
                if self.view.get().follows() && ticks.is_multiple_of(wait) {
                    self.ask_traffic();
                }
            }
            Event::Alert(alert) => self.alerts.add(*alert),
            Event::AlertOver(id) => self.alerts.remove(id),
            Event::Notice(notice) => {
                if let Some(notices) = self.notices.get() {
                    notices.take(*notice);
                }
            }
            Event::NewApp(_) => {}
            // Invented, so not for the desktop.
            Event::Limit(notice) if crate::is_demo() => {
                let text = format!("{}. {}", notice.title(), notice.text());
                let toast = adw::Toast::builder().title(text).use_markup(false).build();
                self.toasts.add_toast(toast);
            }
            Event::Limit(notice) => crate::limits::tell(&notice),
            Event::Log(lines) => {
                self.log.borrow_mut().merge(lines);
                if self.window.is_visible() {
                    self.show_log();
                }
            }
            Event::Forgotten(ids) => {
                self.log.borrow_mut().forget(&ids);
                self.model.borrow_mut().forget(&ids);
                self.refresh();
            }
        }
    }

    fn is_locked(&self) -> bool {
        self.state.borrow().as_ref().is_some_and(|state| state.locked)
    }

    /// Lets the service ask for the password, which it does once for as long as we run.
    fn unlock(self: &Rc<Self>) {
        self.asked_unlock.set(true);
        let this = Rc::downgrade(self);
        let done = move |reply: Result<Reply, String>| {
            let Some(window) = this.upgrade() else { return };
            if let Err(problem) = reply {
                return window.complain(&problem);
            }
            window.asked_unlock.set(false);
            let this = Rc::downgrade(&window);
            let all = move |reply| {
                if let (Some(window), Ok(Reply::State(state))) = (this.upgrade(), reply) {
                    window.event(Event::State(state));
                }
            };
            window.connection.send(Request::State, Box::new(all));
        };
        self.connection.send(Request::Unlock, Box::new(done));
    }

    fn show_state(&self, state: State) {
        self.model.borrow_mut().set_rules(&state.rules);
        self.rules.set_state(&state);
        self.lists.set_state(&state);
        self.profiles.set_state(&state);
        self.settings.set_state(&state);
        self.dns.set_state(&state);
        self.alerts.set_state(&state);
        icons::set_sites(state.settings.site_icons);
        self.map.set_home(state.home.0, state.home.1);

        let key = state.mode.key();
        let shown = if state.paused_until.is_some() { "paused" } else { key };
        self.mode.set_icon_name(&format!("snitch-{shown}-symbolic"));
        self.mode.set_css_classes(&["flat", shown]);
        let same_menu = self.state.borrow().as_ref().is_some_and(|before| {
            let names = |state: &State| -> Vec<String> {
                state.profiles.iter().map(|profile| profile.name.clone()).collect()
            };
            names(before) == names(&state)
                && before.paused_until.is_some() == state.paused_until.is_some()
        });
        if !same_menu {
            self.mode.set_menu_model(Some(&mode_menu(&state)));
        }
        // Without running what a click would run.
        let set = |name: &str, value: &str| {
            let action = self.window.lookup_action(name).and_downcast::<gio::SimpleAction>();
            if let Some(action) = action {
                action.set_state(&value.to_variant());
            }
        };
        set("mode", key);
        set("profile", state.profile.as_deref().unwrap_or_default());

        let problems: Vec<String> = state.problems.iter().map(|key| tr!(key)).collect();
        self.banner.set_title(&problems.join("\n"));
        self.banner.set_revealed(!problems.is_empty());
        self.state.replace(Some(state));
        self.show_pause();
        self.refresh();
    }

    /// How long it still takes, and the same for who points at the shield.
    fn show_pause(&self) {
        let state = self.state.borrow();
        let Some(state) = state.as_ref() else { return };
        let mode = tr!(state.mode.key());
        let mut text = match &state.profile {
            Some(profile) => tr!("mode-and-profile", mode = mode, profile = profile.as_str()),
            None => tr!("mode-is", mode = mode),
        };
        let left = state.paused_until.map(|until| until - now());
        if let Some(left) = left {
            text = tr!("pause-tooltip", left = pause::clock(left), mode = text);
        }
        self.paused.show(left);
        if self.mode.tooltip_text().as_deref() != Some(&text) {
            self.mode.set_tooltip_text(Some(&text));
            self.mode.update_property(&[gtk::accessible::Property::Label(&text)]);
        }
    }

    /// Everything from before. Changes arrive already.
    fn load(self: &Rc<Self>) {
        let this = Rc::downgrade(self);
        self.connection.send(
            Request::Entries,
            Box::new(move |reply| {
                let Some(window) = this.upgrade() else { return };
                match reply {
                    Ok(Reply::Entries(entries)) => {
                        window.model.borrow_mut().replace(entries);
                        window.loaded.set(true);
                        window.outer.set_visible_child_name("main");
                        window.show_wanted();
                        window.refresh();
                        window.map.show_start();
                        window.ask_traffic();
                        window.load_log();
                    }
                    Ok(_) => window.show_offline(Trouble::Version),
                    // The other thread notices as well, and tries again.
                    Err(problem) => window.complain(&problem),
                }
            }),
        );
    }

    fn load_log(self: &Rc<Self>) {
        let this = Rc::downgrade(self);
        self.connection.send(
            Request::Log,
            Box::new(move |reply| {
                let Some(window) = this.upgrade() else { return };
                window.log_page().set_too_old(reply.is_err());
                if let Ok(Reply::Log(lines)) = reply {
                    window.log.borrow_mut().merge(lines);
                }
                window.show_log();
            }),
        );
    }

    fn show_wanted(self: &Rc<Self>) {
        if let Some(text) = self.wanted_search.take() {
            self.search_for(&text);
        }
        let ids = self.wanted_ids.take();
        let mut ways: Vec<Vec<Key>> = ids.iter().map(|id| self.model.borrow().way_to(id)).collect();
        let fits = |way: &[Key], filter: &Filter| {
            way.last().is_some_and(|key| {
                !self.model.borrow().inside(std::slice::from_ref(key), filter).is_empty()
            })
        };
        // They may have been removed from the history.
        ways.retain(|way| fits(way, &Filter::default()));
        if !ways.is_empty() {
            let keys: Vec<Key> = ways.iter().filter_map(|way| way.last().cloned()).collect();
            let hidden = ways.iter().any(|way| !fits(way, &self.filter.borrow()));
            for mut way in ways {
                // Several are only shown, one is also opened.
                if keys.len() > 1 {
                    way.pop();
                }
                self.model.borrow_mut().open.extend(way);
            }
            if hidden {
                self.clear_filter();
            }
            self.refresh();
            self.tree().choose(keys);
        }
        let Some(name) = self.wanted_app.take() else { return };
        let found = {
            let model = self.model.borrow();
            let mut apps: Vec<_> = model
                .items
                .values()
                .map(|item| &item.entry.app)
                .filter(|app| app.name.to_lowercase().contains(&name) || app.id == name)
                .collect();
            // The shortest name has the least besides what was asked for.
            apps.sort_by_key(|app| (app.name.len(), app.id.clone()));
            apps.first().map_or_else(Vec::new, |app| model.way_to(&app.id))
        };
        if let Some(key) = found.last().cloned() {
            self.model.borrow_mut().open.extend(found);
            self.refresh();
            self.tree().choose([key]);
        }
    }

    fn change(self: &Rc<Self>, request: Request) {
        let this = Rc::downgrade(self);
        let done: Callback = Box::new(move |reply| {
            if let (Err(problem), Some(window)) = (reply, this.upgrade()) {
                window.complain(&problem);
            }
        });
        self.connection.send(request, done);
    }

    fn complain(&self, problem: &str) {
        let toast = adw::Toast::builder().title(problem).use_markup(false).build();
        self.toasts.add_toast(toast);
    }

    // ---- What is shown

    /// The list, the map and the panel, from what is known now.
    fn refresh(&self) {
        if !self.loaded.get() {
            return;
        }
        let model = self.model.borrow();
        let filter = self.filter.borrow();
        let rows = model.rows(&filter);
        self.empty.set_visible(rows.is_empty());
        if rows.is_empty() {
            let key = if model.items.is_empty() { "no-connections" } else { "nothing-fits" };
            self.empty.set_text(&tr!(key));
        }
        self.tree().show(rows);

        // The map keeps showing other places when one of them is the filter.
        let everywhere = Filter { chosen: None, ..filter.clone() };
        let visible = model.items.values().filter(|item| everywhere.fits(item));
        let spots = model::spots(visible, now());
        let points = spots.iter().map(|(id, spot)| Point {
            id: *id,
            latitude: spot.latitude,
            longitude: spot.longitude,
            label: spot.label.clone(),
            denied: spot.denied,
            active: spot.active,
        });
        self.map.set_points(points.collect());
        self.spots.replace(spots);
        drop((model, filter));
        self.show_details();
        if self.rates.get() {
            self.show_amounts();
        }
        icons::look_for_sites();
    }

    fn show_details(&self) {
        let model = self.model.borrow();
        let filter = self.filter.borrow();
        let keys = self.tree().chosen();
        let chosen = if keys.is_empty() { Vec::new() } else { model.inside(&keys, &filter) };
        let content = if chosen.is_empty() {
            let items: Vec<_> = model.items.values().filter(|item| filter.fits(item)).collect();
            inspector::summary(&model, &items, self.state.borrow().as_ref(), now())
        } else {
            let entries: Vec<_> = chosen.iter().map(|item| &item.entry).collect();
            let this = self.me.clone();
            let origin = self.origins.of(&entries, move || {
                if let Some(window) = this.upgrade() {
                    window.show_details();
                }
            });
            let state = self.state.borrow();
            inspector::details(&model, &keys, &chosen, state.as_ref(), origin.as_ref(), now())
        };
        self.inspector().show(content);
        self.inspector().ask_about(inspector::asked_about(&keys, &chosen));

        let ids: BTreeSet<u64> = chosen.iter().map(|item| item.entry.id).collect();
        let spots = self.spots.borrow();
        let places: Vec<u64> = match &filter.chosen {
            Some(chosen) => spots
                .iter()
                .filter(|(_, spot)| spot.ids.iter().all(|id| chosen.contains(id)))
                .map(|(id, _)| *id)
                .collect(),
            None => spots
                .iter()
                .filter(|(_, spot)| spot.ids.iter().any(|id| ids.contains(id)))
                .map(|(id, _)| *id)
                .collect(),
        };
        self.map.set_selected(&places);
        drop((model, filter, spots));
        self.show_log();
    }

    fn show_log(&self) {
        if !self.loaded.get() || self.pages.visible_child_name().is_none_or(|page| page != "log") {
            return;
        }
        let look = Look {
            filter: self.filter.borrow().clone(),
            inside: self.log_inside.borrow().clone(),
            time: self.log_time.borrow().clone(),
        };
        let log = self.log.borrow();
        let day = |time: i64| (time + offset()).div_euclid(86400);
        let title = |time: i64| match day(now()) - day(time) {
            0 => tr!("today"),
            1 => tr!("yesterday"),
            _ => written(time, "%A %-d %B"),
        };
        let rows = log::rows(&log, &self.model.borrow(), &look, day, title);
        self.log_page().show(rows, look, log.lines().len() == 0);
    }

    /// Chooses the server of a line in the list, and opens what it is in.
    fn reveal(&self, entry: u64) {
        let way = self.model.borrow().way_to_server(entry);
        let Some((_, above)) = way.split_last() else { return };
        self.revealing.set(true);
        self.model.borrow_mut().open.extend(above.iter().cloned());
        self.refresh();
        let rows = self.model.borrow().rows(&self.filter.borrow());
        // One that is alone in its domain has no row of its own.
        let place = way
            .into_iter()
            .rev()
            .find_map(|key| Some((rows.iter().position(|row| row.key == key)?, key)));
        if let Some((at, key)) = place {
            self.tree().choose([key]);
            self.tree().view.scroll_to(at as u32, gtk::ListScrollFlags::NONE, None);
        }
        self.revealing.set(false);
    }

    fn show_since(&self, key: &str) {
        let now = now();
        let since = match key {
            "since-now" => Some(now),
            "since-hour" => Some(now - 3600),
            "since-today" => Some(now - (now + offset()).rem_euclid(86400)),
            "since-week" => Some(now - 7 * 86400),
            _ => None,
        };
        if since.is_some() {
            self.times.add_css_class("on");
        } else {
            self.times.remove_css_class("on");
        }
        self.filter.borrow_mut().since = since;
        self.refresh();
    }

    fn hints(&self) -> &Hints {
        self.hints.get().expect("made with the window")
    }

    fn show_hints(&self) {
        let text = self.search.text();
        let mut hints = filter::hints(self.model.borrow().items.values(), &text);
        hints.retain(|hint| !self.filter.borrow().tokens.contains(&hint.token));
        self.hints().show(hints);
    }

    fn show_clear(&self) {
        let filter = self.filter.borrow();
        self.clear.set_visible(filter.typing.is_some() || self.tokens.is_visible());
    }

    /// Instead of what was typed.
    fn take(self: &Rc<Self>, token: Token) {
        self.add_token(token);
        self.search.set_text("");
    }

    /// Each part between commas becomes what it most likely means. The last is only typed.
    fn search_for(self: &Rc<Self>, text: &str) {
        let mut parts: Vec<_> = text.split(',').collect();
        let last = parts.pop().unwrap_or_default();
        for part in parts {
            let hints = filter::hints(self.model.borrow().items.values(), part);
            let best = hints.into_iter().next().map(|hint| hint.token);
            if let Some(token) = best.or_else(|| Token::new(Scope::Names, part)) {
                self.add_token(token);
            }
        }
        self.search.set_text(last.trim());
    }

    fn clear_filter(self: &Rc<Self>) {
        self.search.set_text("");
        self.incoming.set_active(false);
        self.denied.set_active(false);
        let always = "since-always".to_variant();
        let _ = WidgetExt::activate_action(&self.window, "win.since", Some(&always));
        self.chart_chosen(None);
        self.filter.replace(Filter::default());
        self.show_tokens();
    }

    fn add_token(self: &Rc<Self>, token: Token) {
        let mut filter = self.filter.borrow_mut();
        if !filter.tokens.contains(&token) {
            filter.tokens.push(token);
        }
        drop(filter);
        self.show_tokens();
        self.refresh();
    }

    fn show_tokens(self: &Rc<Self>) {
        self.tokens.remove_all();
        let filter = self.filter.borrow();
        for (at, token) in filter.tokens.iter().enumerate() {
            let menu = gio::Menu::new();
            let scopes = gio::SimpleAction::new_stateful(
                "scope",
                Some(glib::VariantTy::STRING),
                &token.scope.key().to_variant(),
            );
            scopes.connect_activate(glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_, key| {
                    let key = key.and_then(|key| key.str());
                    let scope = Scope::ALL.into_iter().find(|scope| Some(scope.key()) == key);
                    if let (Some(scope), Some(token)) =
                        (scope, window.filter.borrow_mut().tokens.get_mut(at))
                    {
                        token.set_scope(scope);
                    }
                    window.show_tokens();
                    window.refresh();
                }
            ));
            let actions = gio::SimpleActionGroup::new();
            actions.add_action(&scopes);
            for scope in Scope::ALL {
                let target = format!("token.scope::{}", scope.key());
                menu.append(Some(&tr!(scope.key())), Some(&target));
            }
            let about = format!("{}: {}", tr!("token-scope"), tr!(token.scope.key()));
            let button = gtk::MenuButton::builder()
                .child(&icons::symbol(token.scope.icon()))
                .always_show_arrow(true)
                .menu_model(&menu)
                .tooltip_text(&about)
                .focus_on_click(false)
                .css_classes(["flat", "scope"])
                .build();
            button.update_property(&[gtk::accessible::Property::Label(&about)]);
            let words = gtk::Label::builder()
                .label(&token.text)
                .ellipsize(pango::EllipsizeMode::Middle)
                .max_width_chars(20)
                .build();
            let remove: gtk::Button = icons::button("close", &tr!("token-remove"));
            remove.connect_clicked(glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_| {
                    window.filter.borrow_mut().tokens.remove(at);
                    window.show_tokens();
                    window.refresh();
                }
            ));
            let chip = gtk::Box::builder().css_classes(["token"]).halign(gtk::Align::Start).build();
            chip.insert_action_group("token", Some(&actions));
            chip.append(&button);
            chip.append(&words);
            chip.append(&remove);
            self.tokens.append(&chip);
        }
        if filter.unconfirmed {
            self.add_chip("only-unconfirmed", |window| {
                window.filter.borrow_mut().unconfirmed = false;
                window.show_tokens();
                window.refresh();
            });
        }
        if filter.chosen.is_some() {
            self.add_chip("only-places", |window| {
                window.map.set_selected(&[]);
                window.place_chosen(&[]);
            });
        }
        let any = !filter.tokens.is_empty() || filter.unconfirmed || filter.chosen.is_some();
        self.tokens.set_visible(any);
        drop(filter);
        self.show_clear();
    }

    /// For a part of the filter that was chosen elsewhere.
    fn add_chip(self: &Rc<Self>, text: &str, clear: fn(&Rc<Self>)) {
        let chip = gtk::Box::builder().css_classes(["token"]).halign(gtk::Align::Start).build();
        let label = gtk::Label::builder().label(tr!(text)).margin_start(8).build();
        let remove: gtk::Button = icons::button("close", &tr!("token-remove"));
        remove.connect_clicked(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| clear(&window)
        ));
        chip.append(&label);
        chip.append(&remove);
        self.tokens.append(&chip);
    }

    // ---- The chart

    fn ask_traffic(self: &Rc<Self>) {
        // One question at a time. The last one is always asked.
        if self.asking.get() {
            self.ask_again.set(true);
            return;
        }
        let mut period = self.view.get().period(now(), offset());
        period.entries = self.looked_at();
        self.asking.set(true);
        let this = Rc::downgrade(self);
        self.connection.send(
            Request::Traffic(period.clone()),
            Box::new(move |reply| {
                let Some(window) = this.upgrade() else { return };
                window.asking.set(false);
                if let Ok(Reply::Traffic(traffic)) = reply {
                    window.show_traffic(period, traffic);
                }
                if window.ask_again.take() {
                    window.ask_traffic();
                }
            }),
        );
    }

    /// What the chart and the amounts are about, unless it is everything.
    fn looked_at(&self) -> Option<Vec<u64>> {
        let keys = self.tree().chosen();
        let narrow = Filter { active: None, ..self.filter.borrow().clone() };
        let model = self.model.borrow();
        if !keys.is_empty() {
            return Some(model.inside(&keys, &narrow).iter().map(|item| item.entry.id).collect());
        }
        let items = model.items.values().filter(|item| narrow.fits(item));
        (narrow != Filter::default()).then(|| items.map(|item| item.entry.id).collect())
    }

    pub fn switch_amounts(&self) {
        self.rates.set(!self.rates.get());
        self.show_amounts();
    }

    fn show_amounts(&self) {
        let (up, down) = if self.rates.get() {
            let (up, down) = self.model.borrow().rates(self.looked_at().as_deref());
            (format::rate(up), format::rate(down))
        } else {
            let (up, down) = self.amounts.get();
            (format::bytes(up), format::bytes(down))
        };
        self.sent.set_text(&up);
        self.received.set_text(&down);
    }

    fn show_traffic(self: &Rc<Self>, period: Period, traffic: Traffic) {
        let view = self.view.get();
        let sum = traffic.bars.iter().fold((0, 0), |(a, b), (up, down)| (a + up, b + down));
        self.amounts.set(sum);
        self.show_amounts();
        let today = |time: i64| (time + offset()).div_euclid(86400);
        let day = |time: i64| match today(now()) - today(time) {
            0 => tr!("today"),
            1 => tr!("yesterday"),
            _ => written(time, "%a %-d"),
        };
        let mut marks = vec![chart::Mark {
            bar: 0,
            text: if period.step >= 4 * 3600 {
                written(period.from, "%-d %b")
            } else {
                day(period.from)
            },
            line: false,
        }];
        let days = period::days(&period, offset());
        // In a week there is no place for each name.
        let few = days.len() < 4;
        marks.extend(days.into_iter().map(|bar| chart::Mark {
            bar,
            text: if few { day(period.from + bar as i64 * period.step) } else { String::new() },
            line: few,
        }));
        marks.retain(|mark| mark.line || !mark.text.is_empty());
        self.chart.set_bars(traffic.bars, marks);
        let text = if view.follows() {
            let (key, count) = view.label();
            tr!(key, count = count)
        } else {
            let pattern = if period.step >= 4 * 3600 { "%-d %b" } else { "%-d %b %H:%M" };
            format!("{} – {}", written(period.from, pattern), written(period.to, pattern))
        };
        self.period.set_text(&text);
        self.period.set_tooltip_text(Some(&text));
        self.zoom_in.set_sensitive(view.can_zoom(true));
        self.zoom_out.set_sensitive(view.can_zoom(false));
        self.later.set_sensitive(!view.follows());
        self.now.set_sensitive(!view.follows());
        self.shown.replace(Some(period));
        self.picture();
    }

    fn bar_time(&self, bar: usize) -> String {
        let shown = self.shown.borrow();
        let Some(period) = &*shown else { return String::new() };
        let from = period.from + bar as i64 * period.step;
        let to = from + period.step;
        match period.step {
            ..60 => written(from, "%H:%M:%S"),
            60..86400 => format!("{}–{}", written(from, "%a %H:%M"), written(to, "%H:%M")),
            86400 => written(from, "%a %-d %b"),
            _ => format!("{} – {}", written(from, "%-d %b"), written(to - 1, "%-d %b")),
        }
    }

    /// The list then has only what was active in these bars, with the traffic of them.
    fn chart_chosen(self: &Rc<Self>, bars: Option<(usize, usize)>) {
        let period = self.shown.borrow().clone();
        let (Some((first, last)), Some(period)) = (bars, period) else {
            self.chart.choose(None);
            self.model.borrow_mut().totals = None;
            self.log_time.take();
            let was = self.filter.borrow_mut().active.take();
            if was.is_some() {
                self.refresh();
            }
            return;
        };
        let from = period.from + first as i64 * period.step;
        let to = period.from + (last as i64 + 1) * period.step;
        let part = Period { from, to, step: to - from, entries: None };
        let this = Rc::downgrade(self);
        self.connection.send(
            Request::Traffic(part),
            Box::new(move |reply| {
                let (Ok(Reply::Traffic(traffic)), Some(window)) = (reply, this.upgrade()) else {
                    return;
                };
                window.filter.borrow_mut().active = Some(traffic.totals.keys().copied().collect());
                window.model.borrow_mut().totals = Some(traffic.totals);
                window.log_time.replace(Some(from..to));
                window.refresh();
            }),
        );
    }

    fn place_chosen(self: &Rc<Self>, places: &[u64]) {
        let chosen = {
            let spots = self.spots.borrow();
            let ids = places.iter().filter_map(|id| spots.get(id)).flat_map(|spot| &spot.ids);
            (!places.is_empty()).then(|| ids.copied().collect())
        };
        self.filter.borrow_mut().chosen = chosen;
        self.show_tokens();
        self.refresh();
        self.ask_traffic();
    }

    // ---- What the user does

    fn tree_action(self: &Rc<Self>, action: tree::Action) {
        match action {
            tree::Action::Toggle(key) => {
                self.model.borrow_mut().toggle(&key);
                self.refresh();
            }
            tree::Action::Switch(key, allow) => self.switch(&key, allow),
            tree::Action::Chosen => {
                if !self.revealing.get() {
                    self.log_inside.replace(self.tree().chosen());
                    self.log_page().unselect();
                }
                self.show_details();
                self.ask_traffic();
            }
            tree::Action::Menu(key, place) => self.menu(key, &place),
        }
    }

    fn switch(self: &Rc<Self>, key: &Key, allow: bool) {
        let action = if allow { Action::Allow } else { Action::Deny };
        let rows = self.model.borrow().rows(&self.filter.borrow());
        let own = rows.iter().find(|row| row.key == *key).and_then(|row| row.verdict.rule);
        let before = own.and_then(|(id, _)| {
            let state = self.state.borrow();
            let rule = state.as_ref()?.rules.iter().find(|rule| rule.id == id)?.clone();
            (!matches!(rule.origin, Origin::System | Origin::Factory)).then_some(rule)
        });
        self.change(match before {
            Some(rule) if rule.action == action => Request::DeleteRule(rule.id),
            Some(rule) => Request::SaveRule(Box::new(Rule { action, ..rule })),
            None => {
                let Some(rule) = self.rule_for(key) else { return };
                Request::SaveRule(Box::new(Rule { action, ..rule }))
            }
        });
    }

    fn rule_for(&self, key: &Key) -> Option<Rule> {
        let model = self.model.borrow();
        let app = key.app();
        let name = model.items.values().find(|item| Some(item.entry.app.id.as_str()) == app);
        let name = name.filter(|_| app.is_some());
        Some(Rule {
            app: app.map(str::to_owned),
            app_name: name.map(|item| item.entry.app.name.clone()),
            remote: key.remote()?,
            lifetime: Lifetime::Forever,
            ..Rule::default()
        })
    }

    fn edit_chosen(&self) {
        if let Some(key) = self.tree().chosen().first() {
            let Some(mut rule) = self.rule_for(key) else { return };
            let model = self.model.borrow();
            let all = Filter::default();
            let inside = model.inside(std::slice::from_ref(key), &all);
            if inside.iter().all(|item| item.entry.direction == Direction::In) {
                rule.direction = Some(Direction::In);
            }
            drop(model);
            self.go("rules");
            self.rules.edit(&rule);
        }
    }

    fn forget_chosen(self: &Rc<Self>) {
        let keys = self.tree().chosen();
        let ids: Vec<u64> = {
            let model = self.model.borrow();
            let filter = self.filter.borrow();
            model.inside(&keys, &filter).iter().map(|item| item.entry.id).collect()
        };
        if ids.is_empty() {
            return;
        }
        let dialog = adw::AlertDialog::new(
            Some(&tr!("forget-title", count = ids.len())),
            Some(&tr!("forget-text")),
        );
        dialog.add_responses(&[("cancel", &tr!("cancel")), ("forget", &tr!("forget-do"))]);
        dialog.set_response_appearance("forget", adw::ResponseAppearance::Destructive);
        dialog.set_close_response("cancel");
        let this = Rc::downgrade(self);
        dialog.connect_response(Some("forget"), move |_, _| {
            if let Some(window) = this.upgrade() {
                window.change(Request::Forget(ids.clone()));
            }
        });
        dialog.present(Some(&self.window));
    }

    fn menu(self: &Rc<Self>, key: Key, place: &gdk::Rectangle) {
        let key_has_rules = key.app().is_some();
        if !self.tree().chosen().contains(&key) {
            self.tree().choose([key]);
        }
        let menu = gio::Menu::new();
        let first = gio::Menu::new();
        if self.tree().chosen().first().is_some_and(|key| key.remote().is_some()) {
            first.append(Some(&tr!("menu-rule")), Some("win.rule"));
        }
        if key_has_rules {
            first.append(Some(&tr!("menu-show-rules")), Some("win.show-rules"));
        }
        menu.append_section(None, &first);
        let second = gio::Menu::new();
        second.append(Some(&tr!("menu-copy")), Some("win.copy"));
        second.append(Some(&tr!("menu-forget")), Some("win.forget"));
        menu.append_section(None, &second);
        let popover = gtk::PopoverMenu::from_model(Some(&menu));
        popover.set_parent(&self.tree().view);
        popover.set_pointing_to(Some(place));
        popover.set_has_arrow(false);
        popover.set_halign(gtk::Align::Start);
        popover.connect_closed(|popover| {
            // Its action runs after this.
            let popover = popover.clone();
            glib::idle_add_local_once(move || popover.unparent());
        });
        popover.popup();
    }

    fn inspector_action(self: &Rc<Self>, action: inspector::Action) {
        use inspector::Action as Do;
        match action {
            Do::Incoming => self.incoming.set_active(!self.incoming.is_active()),
            Do::Denied => self.denied.set_active(!self.denied.is_active()),
            Do::Unconfirmed => {
                let mut filter = self.filter.borrow_mut();
                filter.unconfirmed = !filter.unconfirmed;
                drop(filter);
                self.show_tokens();
                self.refresh();
            }
            Do::Search(scope, text) => {
                if let Some(token) = Token::whole(scope, &text) {
                    self.add_token(token);
                }
            }
            Do::Rule(id) => {
                let rule = self
                    .state
                    .borrow()
                    .as_ref()
                    .and_then(|state| state.rules.iter().find(|rule| rule.id == id).cloned());
                if let Some(rule) = rule {
                    self.go("rules");
                    self.rules.edit(&rule);
                }
            }
            Do::Rules(app) => {
                self.rules.show_app(Some(&app));
                self.go("rules");
            }
            Do::Limit(limit) => {
                self.rules.show_app(None);
                self.go("rules");
                self.rules.edit_limit(&limit);
            }
            Do::Back => self.tree().choose([]),
        }
    }

    // ---- A picture

    /// Takes it a moment after everything has arrived, and ends the program.
    fn picture(self: &Rc<Self>) {
        let Some(path) = self.screenshot.take() else { return };
        let paintable = gtk::WidgetPaintable::new(Some(&self.window));
        self.window.queue_draw();
        // The map flies to its place, and dialogs open.
        glib::timeout_add_local_once(
            Duration::from_millis(2500),
            glib::clone!(
                #[strong(rename_to = window)]
                self,
                move || {
                    if let Err(problem) = shot::save(window.window.upcast_ref(), &paintable, &path)
                    {
                        eprintln!("linux-snitch: {problem:#}");
                    }
                    if let Some(app) = window.window.application() {
                        app.quit();
                    }
                }
            ),
        );
    }
}

fn name_of(key: &Key) -> String {
    match key.level() {
        Level::Country => model::country_title(key.name()),
        _ => key.name().to_owned(),
    }
}

fn choices(action: &str, keys: &[&str]) -> gio::Menu {
    let menu = gio::Menu::new();
    for key in keys {
        let item = gio::MenuItem::new(Some(&tr!(key)), None);
        item.set_action_and_target_value(Some(action), Some(&key.to_variant()));
        menu.append_item(&item);
    }
    menu
}

fn times_menu() -> gio::Menu {
    choices("win.since", &["since-always", "since-now", "since-hour", "since-today", "since-week"])
}

fn order_menu() -> gio::Menu {
    let menu = gio::Menu::new();
    menu.append_section(Some(&tr!("sort")), &choices("win.order", &Order::ALL.map(Order::key)));
    menu.append_section(Some(&tr!("group")), &choices("win.group", &Group::ALL.map(Group::key)));
    menu
}

fn mode_menu(state: &State) -> gio::Menu {
    let menu = gio::Menu::new();
    menu.append_section(Some(&tr!("mode")), &choices("win.mode", &Mode::ALL.map(Mode::key)));
    let pauses = gio::Menu::new();
    for minutes in pause::CHOICES {
        let item = gio::MenuItem::new(Some(&tr!("pause-for", count = minutes)), None);
        item.set_action_and_target_value(Some("win.pause"), Some(&minutes.to_variant()));
        pauses.append_item(&item);
    }
    if state.paused_until.is_some() {
        pauses.append(Some(&tr!("pause-resume")), Some("win.resume"));
    }
    menu.append_section(Some(&tr!("pause")), &pauses);
    if !state.profiles.is_empty() {
        let profiles = choices("win.profile", &[]);
        let names = state.profiles.iter().map(|profile| profile.name.as_str());
        for name in std::iter::once("").chain(names) {
            let text = if name.is_empty() { tr!("no-profile") } else { name.to_owned() };
            let item = gio::MenuItem::new(Some(&text), None);
            item.set_action_and_target_value(Some("win.profile"), Some(&name.to_variant()));
            profiles.append_item(&item);
        }
        menu.append_section(Some(&tr!("profile")), &profiles);
    }
    menu
}
