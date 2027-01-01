//! The window that asks. It is above all others, but never takes the keyboard by itself:
//! what someone is typing must not become an answer.

use crate::ask::AskCard;
use crate::logic::{self, Choice, isolated, ltr};
use crate::{Backend, ui};
use adw::prelude::*;
use gtk::{gdk, glib};
use gtk4_layer_shell::{KeyboardMode, Layer, LayerShell};
use snitch_core::net::Direction;
use snitch_core::protocol::{Alert, Answer, Duration, Entry, Request, State};
use snitch_core::rules::Action;
use snitch_core::{i18n, tr};
use snitch_map::{city_name, country_name};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Instant;

/// Clicks and keys right after the question appeared were meant for something else.
const GUARD: std::time::Duration = std::time::Duration::from_millis(500);

const DURATIONS: [(Duration, &str); 5] = [
    (Duration::Once, "duration-once"),
    (Duration::UntilQuit, "duration-quit"),
    (Duration::OneHour, "duration-hour"),
    (Duration::UntilRestart, "duration-restart"),
    (Duration::Forever, "duration-forever"),
];

/// Of an answer about the connection. It stays the same, so that Allow and Deny do, too.
const ANSWER_HEIGHT: i32 = 196;

/// Shows alerts, one after the other. `add` and `remove` are for what the service says.
#[derive(Clone)]
pub struct Alerts {
    inner: Rc<Inner>,
}

impl Alerts {
    pub fn new(app: &adw::Application, backend: &Backend) -> Self {
        ui::style();
        Self { inner: Inner::new(app, backend) }
    }

    pub fn add(&self, alert: Alert) {
        self.inner.add(alert);
    }

    /// It was answered elsewhere, or nobody did in time.
    pub fn remove(&self, id: u64) {
        self.inner.remove(id);
    }

    pub fn set_state(&self, state: &State) {
        self.inner.state.replace(state.clone());
        self.inner.update_profile();
        self.inner.update_time();
    }

    /// For pictures of it in the example.
    #[doc(hidden)]
    pub fn window(&self) -> gtk::Window {
        self.inner.window.clone()
    }

    #[doc(hidden)]
    pub fn ask_card(&self) -> AskCard {
        self.inner.ask.clone()
    }
}

struct Inner {
    backend: Backend,
    window: gtk::Window,
    stack: gtk::Stack,
    pill: gtk::Button,
    icon: adw::Bin,
    question: gtk::Label,
    about: gtk::Label,
    /// What the program and the server are for.
    purpose: gtk::Label,
    ask: AskCard,
    pager: gtk::Box,
    position: gtk::Label,
    choices: gtk::Box,
    this_port: gtk::CheckButton,
    duration: gtk::DropDown,
    profile: gtk::DropDown,
    details: gtk::Grid,
    time: gtk::Label,
    remotes: RefCell<Vec<(Choice, gtk::CheckButton)>>,
    alerts: RefCell<Vec<Alert>>,
    /// Which of them is shown.
    at: Cell<usize>,
    shown: RefCell<Option<u64>>,
    since: Cell<Instant>,
    state: RefCell<State>,
    clock: RefCell<Option<glib::SourceId>>,
}

fn label(classes: &[&str]) -> gtk::Label {
    gtk::Label::builder()
        .wrap(true)
        .wrap_mode(gtk::pango::WrapMode::WordChar)
        .xalign(0.0)
        .css_classes(classes.to_vec())
        .build()
}

fn field(key: &str, control: &gtk::DropDown) -> gtk::Box {
    let title = label(&["caption", "dim-label"]);
    title.set_text(&i18n::text(key));
    let field = gtk::Box::new(gtk::Orientation::Vertical, 4);
    field.set_hexpand(true);
    field.append(&title);
    field.append(control);
    field
}

impl Inner {
    fn new(app: &adw::Application, backend: &Backend) -> Rc<Self> {
        let icon = adw::Bin::builder().valign(gtk::Align::Start).build();
        let question = label(&["snitch-question"]);
        // Has the focus at first, so that Enter and Space do nothing.
        question.set_focusable(true);
        let about = label(&["dim-label"]);
        let position = gtk::Label::builder().css_classes(["caption", "numeric"]).build();
        let before = ui::icon_button("go-previous-symbolic", &tr!("alert-before"));
        let next = ui::icon_button("go-next-symbolic", &tr!("alert-next"));
        let pager = gtk::Box::builder().valign(gtk::Align::Start).build();
        pager.append(&before);
        pager.append(&position);
        pager.append(&next);
        let later = ui::icon_button("window-minimize-symbolic", &tr!("alert-minimize"));
        later.set_valign(gtk::Align::Start);
        let texts = gtk::Box::new(gtk::Orientation::Vertical, 4);
        texts.set_hexpand(true);
        texts.append(&question);
        texts.append(&about);
        let head = gtk::Box::new(gtk::Orientation::Horizontal, 14);
        head.append(&icon);
        head.append(&texts);
        head.append(&pager);
        head.append(&later);

        let purpose = label(&[]);
        purpose.set_max_width_chars(56);
        let ask = AskCard::new(Some(ANSWER_HEIGHT));

        let choices = gtk::Box::new(gtk::Orientation::Vertical, 2);
        let this_port = gtk::CheckButton::new();
        let scope = gtk::Box::new(gtk::Orientation::Vertical, 6);
        scope.add_css_class("snitch-box");
        scope.append(&choices);
        scope.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
        scope.append(&this_port);

        let durations = ui::texts(&DURATIONS);
        let durations: Vec<&str> = durations.iter().map(String::as_str).collect();
        let duration = gtk::DropDown::from_strings(&durations);
        let profile = gtk::DropDown::from_strings(&[]);
        let fields = gtk::Box::builder().spacing(12).homogeneous(true).build();
        fields.append(&field("alert-duration", &duration));
        fields.append(&field("editor-profile", &profile));

        let details = gtk::Grid::builder().row_spacing(5).column_spacing(14).margin_top(8).build();
        let expander = gtk::Expander::builder().label(tr!("alert-details")).child(&details).build();

        let time = label(&["caption", "dim-label", "numeric"]);
        time.set_hexpand(true);
        let button = |key: &str, class: &str| {
            gtk::Button::builder()
                .label(i18n::text(key))
                .css_classes(["snitch-answer", class])
                .valign(gtk::Align::Center)
                .build()
        };
        let (deny, allow) = (button("manage-deny", "deny"), button("manage-allow", "allow"));
        let answers = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        answers.append(&time);
        answers.append(&deny);
        answers.append(&allow);

        let inside = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(16)
            .width_request(470)
            .css_classes(["snitch-inside"])
            .build();
        inside.append(&head);
        inside.append(&purpose);
        inside.append(ask.widget());
        inside.append(&scope);
        inside.append(&fields);
        inside.append(&expander);
        inside.append(&answers);
        let pill = gtk::Button::builder().css_classes(["flat", "snitch-pill"]).build();
        let stack = gtk::Stack::builder().hhomogeneous(false).vhomogeneous(false).build();
        stack.add_named(&inside, Some("question"));
        stack.add_named(&pill, Some("pill"));
        let card = gtk::Box::builder().css_classes(["snitch-card"]).build();
        card.append(&stack);

        let window = gtk::Window::builder()
            .application(app)
            .title(tr!("alert-title"))
            .decorated(false)
            .resizable(false)
            .css_classes(["snitch-alert"])
            .child(&ui::toasts(&card))
            .build();
        if gtk4_layer_shell::is_supported() {
            window.init_layer_shell();
            window.set_namespace(Some("linux-snitch-alert"));
            window.set_layer(Layer::Overlay);
            window.set_keyboard_mode(KeyboardMode::None);
        }
        let style = adw::StyleManager::default();
        let darken = glib::clone!(
            #[weak]
            card,
            move |style: &adw::StyleManager| {
                if style.is_dark() {
                    card.add_css_class("dark");
                } else {
                    card.remove_css_class("dark");
                }
            }
        );
        darken(&style);
        style.connect_dark_notify(darken);

        let inner = Rc::new(Self {
            backend: backend.clone(),
            window,
            stack,
            pill,
            icon,
            question,
            about,
            purpose,
            ask,
            pager,
            position,
            choices,
            this_port,
            duration,
            profile,
            details,
            time,
            remotes: RefCell::default(),
            alerts: RefCell::default(),
            at: Cell::new(0),
            shown: RefCell::default(),
            since: Cell::new(Instant::now()),
            state: RefCell::default(),
            clock: RefCell::default(),
        });
        inner.connect([(deny, false), (allow, true)], [(before, -1), (next, 1)], &later);
        inner
    }

    fn connect(
        self: &Rc<Self>,
        answers: [(gtk::Button, bool); 2],
        pages: [(gtk::Button, isize); 2],
        later: &gtk::Button,
    ) {
        for (button, allow) in answers {
            let weak = Rc::downgrade(self);
            button.connect_clicked(move |_| {
                if let Some(inner) = weak.upgrade() {
                    inner.answer(allow);
                }
            });
        }
        for (button, step) in pages {
            let weak = Rc::downgrade(self);
            button.connect_clicked(move |_| {
                let Some(inner) = weak.upgrade() else { return };
                let count = inner.alerts.borrow().len().max(1) as isize;
                let at = (inner.at.get() as isize + step).rem_euclid(count);
                inner.at.set(at as usize);
                inner.show();
            });
        }
        let weak = Rc::downgrade(self);
        later.connect_clicked(glib::clone!(
            #[strong]
            weak,
            move |_| {
                if let Some(inner) = weak.upgrade() {
                    inner.minimize();
                }
            }
        ));
        self.pill.connect_clicked(glib::clone!(
            #[strong]
            weak,
            move |_| {
                let Some(inner) = weak.upgrade() else { return };
                inner.stack.set_visible_child_name("question");
                inner.place(false);
                inner.restart_guard();
            }
        ));
        let keys = gtk::EventControllerKey::new();
        keys.connect_key_pressed(glib::clone!(
            #[strong]
            weak,
            move |_, key, _, _| {
                let Some(inner) = weak.upgrade().filter(|_| key == gdk::Key::Escape) else {
                    return glib::Propagation::Proceed;
                };
                inner.minimize();
                glib::Propagation::Stop
            }
        ));
        self.window.add_controller(keys);
        // Some compositors give the keyboard to a new surface that can have it. So it can
        // only once the pointer is here.
        let pointer = gtk::EventControllerMotion::new();
        pointer.connect_enter(glib::clone!(
            #[strong]
            weak,
            move |_, _, _| {
                let Some(inner) = weak.upgrade() else { return };
                if inner.window.is_layer_window() {
                    inner.window.set_keyboard_mode(KeyboardMode::OnDemand);
                }
            }
        ));
        self.window.add_controller(pointer);
        // The question stays until someone answers it.
        self.window.connect_close_request(move |_| {
            if let Some(inner) = weak.upgrade() {
                inner.minimize();
            }
            glib::Propagation::Stop
        });
    }

    fn add(self: &Rc<Self>, alert: Alert) {
        let mut alerts = self.alerts.borrow_mut();
        match alerts.iter_mut().find(|known| known.id == alert.id) {
            Some(known) => *known = alert,
            None => alerts.push(alert),
        }
        drop(alerts);
        self.show();
    }

    fn remove(self: &Rc<Self>, id: u64) {
        let mut alerts = self.alerts.borrow_mut();
        let Some(at) = alerts.iter().position(|alert| alert.id == id) else { return };
        alerts.remove(at);
        // The one that is shown stays, wherever it is now.
        if at < self.at.get() || self.at.get() >= alerts.len() {
            self.at.set(self.at.get().saturating_sub(1));
        }
        drop(alerts);
        self.show();
    }

    fn current(&self) -> Option<Alert> {
        self.alerts.borrow().get(self.at.get()).cloned()
    }

    fn show(self: &Rc<Self>) {
        let count = self.alerts.borrow().len();
        let Some(alert) = self.current() else {
            self.shown.take();
            self.ask.set_entry(None);
            self.window.set_visible(false);
            if let Some(clock) = self.clock.take() {
                clock.remove();
            }
            self.stack.set_visible_child_name("question");
            if self.window.is_layer_window() {
                self.window.set_keyboard_mode(KeyboardMode::None);
            }
            return;
        };
        self.pager.set_visible(count > 1);
        self.position.set_text(&tr!("alert-position", number = self.at.get() + 1, count = count));
        self.pill.set_label(&tr!("alert-waiting", count = count));
        if self.shown.replace(Some(alert.id)) != Some(alert.id) {
            self.fill(&alert.entry);
            self.ask.set_entry(Some((alert.id.to_string(), alert.entry.clone())));
            self.restart_guard();
        }
        self.update_time();
        if self.clock.borrow().is_none() {
            let weak = Rc::downgrade(self);
            let clock = glib::timeout_add_seconds_local(1, move || {
                let Some(inner) = weak.upgrade() else { return glib::ControlFlow::Break };
                inner.update_time();
                glib::ControlFlow::Continue
            });
            self.clock.replace(Some(clock));
        }
        if !self.window.is_visible() {
            self.place(false);
            // Not `present`, which asks for the focus.
            self.window.set_visible(true);
            self.focus_question();
        }
    }

    fn restart_guard(&self) {
        self.since.set(Instant::now());
        self.focus_question();
    }

    /// Enter and Space do nothing there. By way of the root, as a label without links
    /// refuses the focus when asked to grab it.
    fn focus_question(&self) {
        gtk::prelude::RootExt::set_focus(&self.window, Some(&self.question));
    }

    fn fill(&self, entry: &Entry) {
        let app = ui::app_icon(Some(&entry.app.id), entry.app.icon.as_deref());
        app.set_pixel_size(52);
        self.icon.set_child(Some(&app));
        let (name, server) = (isolated(&entry.app.name), ltr(&entry.server()));
        self.question.set_text(&match entry.direction {
            Direction::Out => tr!("alert-question", app = name, server = server),
            Direction::In => tr!("alert-question-incoming", app = name, server = server),
        });
        let place = entry.place.as_ref().map(|place| {
            let parts = [city_name(&place.city), country_name(&place.country)];
            let parts = parts.into_iter().filter(|part| !part.is_empty());
            parts.map(isolated).collect::<Vec<_>>().join(&logic::comma())
        });
        let place = place.filter(|place| !place.is_empty());
        let service = match entry.port {
            0 => logic::protocol_text(entry.protocol),
            port => ltr(&format!("{} {port}", logic::protocol_text(entry.protocol))),
        };
        let via = entry.via.as_ref().map(|via| tr!("alert-via", app = isolated(via)));
        let about = [Some(service.clone()), place.clone(), via.clone()];
        self.about.set_text(&logic::line(about.into_iter().flatten()));
        let purpose = logic::purpose(entry);
        self.purpose.set_visible(!purpose.is_empty());
        self.purpose.set_markup(&purpose);

        while let Some(child) = self.choices.first_child() {
            self.choices.remove(&child);
        }
        let (choices, default) = logic::choices(entry);
        let mut buttons: Vec<(Choice, gtk::CheckButton)> = Vec::new();
        for choice in choices {
            let button = gtk::CheckButton::new();
            let text = label(&[]);
            text.set_text(&choice.text);
            button.set_child(Some(&text));
            button.set_group(buttons.first().map(|(_, first)| first));
            self.choices.append(&button);
            buttons.push((choice, button));
        }
        buttons[default].1.set_active(true);
        self.remotes.replace(buttons);
        self.this_port.set_visible(entry.port != 0);
        self.this_port.set_label(Some(&tr!("alert-this-port", port = service.clone())));
        self.this_port.set_active(false);
        self.duration.set_selected(DURATIONS.len() as u32 - 1);
        self.update_profile();

        while let Some(child) = self.details.first_child() {
            self.details.remove(&child);
        }
        let user = logic::Users::read().name(entry.user);
        let rows = [
            ("alert-address", Some(ltr(&entry.address.to_string()))),
            ("editor-protocol", Some(service)),
            ("alert-place", place),
            ("alert-program", (!entry.path.is_empty()).then(|| ltr(&entry.path))),
            ("alert-process-id", (entry.pid != 0).then(|| entry.pid.to_string())),
            ("editor-user", Some(ltr(&user))),
            ("alert-started-in", entry.via.as_deref().map(isolated)),
        ];
        let rows = rows.into_iter().filter_map(|(key, value)| Some((key, value?)));
        for (at, (key, value)) in rows.enumerate() {
            let title = label(&["caption", "dim-label"]);
            title.set_text(&i18n::text(key));
            title.set_valign(gtk::Align::Start);
            title.set_wrap(false);
            let text = label(&["caption"]);
            text.set_text(&value);
            text.set_selectable(true);
            text.set_hexpand(true);
            text.set_width_chars(36);
            text.set_max_width_chars(36);
            self.details.attach(&title, 0, at as i32, 1, 1);
            self.details.attach(&text, 1, at as i32, 1, 1);
        }
    }

    fn update_profile(&self) {
        let state = self.state.borrow();
        let field = self.profile.parent().expect("is in a box");
        field.set_visible(state.profile.is_some());
        let all = tr!("editor-all-profiles");
        let own = state.profile.as_deref().map(|name| tr!("alert-profile", name = isolated(name)));
        let texts: Vec<&str> = [all.as_str()].into_iter().chain(own.as_deref()).collect();
        let chosen = self.profile.selected();
        self.profile.set_model(Some(&gtk::StringList::new(&texts)));
        self.profile.set_selected(if (chosen as usize) < texts.len() { chosen } else { 0 });
    }

    fn update_time(&self) {
        let Some(alert) = self.current() else { return };
        let left = (alert.expires - ui::now()).max(0);
        self.time.set_text(&match self.state.borrow().settings.alert_default {
            Action::Deny => tr!("alert-denied-in", count = left),
            _ => tr!("alert-allowed-in", count = left),
        });
    }

    fn minimize(&self) {
        self.stack.set_visible_child_name("pill");
        self.place(true);
    }

    /// In the middle of the screen, or at its upper edge.
    fn place(&self, small: bool) {
        if self.window.is_layer_window() {
            self.window.set_anchor(gtk4_layer_shell::Edge::Top, small);
        }
    }

    fn answer(self: &Rc<Self>, allow: bool) {
        if self.since.get().elapsed() < GUARD {
            return;
        }
        let Some(alert) = self.current() else { return };
        let remote = {
            let remotes = self.remotes.borrow();
            let chosen = remotes.iter().find(|(_, button)| button.is_active());
            let Some((choice, _)) = chosen else { return };
            choice.remote.clone()
        };
        let only_profile = self.profile.selected() == 1;
        let answer = Answer {
            alert: alert.id,
            allow,
            remote,
            this_port: self.this_port.is_visible() && self.this_port.is_active(),
            duration: DURATIONS[self.duration.selected() as usize].0,
            profile: self.state.borrow().profile.clone().filter(|_| only_profile),
        };
        // The next one comes at once. A failed answer leaves the connection waiting, so
        // the question comes back.
        self.remove(alert.id);
        let inner = self.clone();
        self.backend.send(Request::Answer(answer), move |reply| {
            if let Err(problem) = reply {
                if alert.expires > ui::now() {
                    inner.add(alert);
                }
                ui::complain(inner.stack.upcast_ref(), &problem);
            }
        });
    }
}
