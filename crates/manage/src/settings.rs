//! Settings of the service.

use crate::ask;
use crate::backup::Backups;
use crate::look;
use crate::ui::{self, Later};
use crate::{Backend, logic};
use adw::prelude::*;
use gtk::glib;
use snitch_core::protocol::{Confirm, Mode, Request, Settings, State};
use snitch_core::rules::Action;
use snitch_core::{i18n, tr};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

ui::view!(
    /// How the service decides where no rule does, and what it keeps.
    SettingsView,
    "SnitchSettingsView"
);

impl SettingsView {
    /// Asks whether to restore the backup in this file.
    pub fn restore(&self, file: &std::path::Path) {
        let (backups, file) = (self.inner().backups.clone(), file.to_owned());
        glib::spawn_future_local(async move { backups.open(&file).await });
    }
}

const DEFAULTS: [(Action, &str); 2] =
    [(Action::Allow, "manage-allow"), (Action::Deny, "manage-deny")];

const CONFIRM: [(Confirm, &str); 3] = [
    (Confirm::Never, "settings-confirm-never"),
    (Confirm::Changes, "settings-confirm-changes"),
    (Confirm::Always, "settings-confirm-always"),
];

pub struct Inner {
    backend: Backend,
    content: gtk::Box,
    modes: Vec<(Mode, gtk::CheckButton)>,
    /// That the active profile has another mode.
    note: gtk::Label,
    seconds: adw::SpinRow,
    default: adw::ComboRow,
    incoming: adw::SwitchRow,
    new_apps: adw::SwitchRow,
    confirm: adw::ComboRow,
    private: adw::SwitchRow,
    minutes: adw::SpinRow,
    icons: adw::SwitchRow,
    days: adw::SpinRow,
    by_hand: adw::SwitchRow,
    latitude: adw::EntryRow,
    longitude: adw::EntryRow,
    backups: Backups,
    /// Keeps its own settings, and not in the service.
    _ask: Rc<ask::Page>,
    state: RefCell<State>,
    later: Later,
    updating: Cell<bool>,
}

impl Inner {
    fn new(backend: &Backend) -> (gtk::Widget, Rc<Self>) {
        let content = gtk::Box::new(gtk::Orientation::Vertical, 26);
        let mode_group = ui::group(&tr!("settings-mode"), Some(&tr!("settings-mode-about")));
        let mut modes: Vec<(Mode, gtk::CheckButton)> = Vec::new();
        for mode in Mode::ALL {
            let button = gtk::CheckButton::builder().valign(gtk::Align::Center).build();
            button.set_group(modes.first().map(|(_, first)| first));
            let row = adw::ActionRow::builder()
                .title(i18n::text(mode.key()))
                .subtitle(i18n::text(&format!("settings-{}", mode.key())))
                .use_markup(false)
                .activatable_widget(&button)
                .build();
            row.add_prefix(&button);
            mode_group.add(&row);
            modes.push((mode, button));
        }
        let note = gtk::Label::builder()
            .wrap(true)
            .xalign(0.0)
            .visible(false)
            .margin_top(10)
            .css_classes(["dim-label"])
            .build();
        mode_group.add(&note);

        let alerts = ui::group(&tr!("settings-alerts"), None);
        let seconds = adw::SpinRow::with_range(10.0, 110.0, 5.0);
        seconds.set_title(&tr!("settings-seconds"));
        seconds.set_subtitle(&tr!("settings-seconds-about"));
        let default = ui::choice(&tr!("settings-default"), ui::texts(&DEFAULTS));
        let incoming = adw::SwitchRow::builder()
            .title(tr!("settings-incoming"))
            .subtitle(tr!("settings-incoming-about"))
            .build();
        alerts.add(&seconds);
        alerts.add(&default);
        alerts.add(&incoming);
        let new_apps = adw::SwitchRow::builder()
            .title(tr!("settings-new-apps"))
            .subtitle(tr!("settings-new-apps-about"))
            .build();
        alerts.add(&new_apps);
        let confirm = ui::choice(&tr!("settings-confirm"), ui::texts(&CONFIRM));
        confirm.set_subtitle(&tr!("settings-confirm-about"));
        alerts.add(&confirm);

        let history = ui::group(&tr!("settings-history"), None);
        let days = adw::SpinRow::with_range(1.0, 3650.0, 1.0);
        days.set_title(&tr!("settings-days"));
        days.set_subtitle(&tr!("settings-days-about"));
        history.add(&days);
        let icons = adw::SwitchRow::builder()
            .title(tr!("settings-icons"))
            .subtitle(tr!("settings-icons-about"))
            .build();
        let private = adw::SwitchRow::builder()
            .title(tr!("settings-private"))
            .subtitle(tr!("settings-private-about"))
            .build();
        history.add(&private);
        let minutes = adw::SpinRow::with_range(0.0, 480.0, 5.0);
        minutes.set_title(&tr!("settings-private-minutes"));
        minutes.set_subtitle(&tr!("settings-private-minutes-about"));
        private.bind_property("active", &minutes, "sensitive").sync_create().build();
        history.add(&minutes);
        history.add(&icons);

        let home = ui::group(&tr!("settings-home"), Some(&tr!("settings-home-about")));
        let by_hand = adw::SwitchRow::builder().title(tr!("settings-home-by-hand")).build();
        let degrees = |key: &str| {
            let row =
                adw::EntryRow::builder().title(i18n::text(key)).show_apply_button(true).build();
            row.set_input_purpose(gtk::InputPurpose::Number);
            row
        };
        let (latitude, longitude) = (degrees("settings-latitude"), degrees("settings-longitude"));
        home.add(&by_hand);
        home.add(&latitude);
        home.add(&longitude);
        let look_group = ui::group(&tr!("settings-look"), None);
        let transparent = adw::SwitchRow::builder()
            .title(tr!("settings-transparent"))
            .subtitle(tr!("settings-transparent-about"))
            .active(look::is_transparent())
            .build();
        transparent.connect_active_notify(|row| {
            if let Err(problem) = look::set_transparent(row.is_active()) {
                ui::complain(row.upcast_ref(), &problem);
            }
        });
        look_group.add(&transparent);
        let backups = Backups::new(backend);
        let ask = ask::Page::new();
        for group in
            [&mode_group, &alerts, &ask.group, &history, &look_group, &home, &backups.group]
        {
            content.append(group);
        }

        let inner = Rc::new(Self {
            backend: backend.clone(),
            content,
            modes,
            note,
            seconds,
            default,
            incoming,
            new_apps,
            confirm,
            private,
            minutes,
            icons,
            days,
            by_hand,
            latitude,
            longitude,
            backups,
            _ask: ask,
            state: RefCell::default(),
            later: Later::default(),
            updating: Cell::new(false),
        });
        inner.connect();
        (ui::page(&inner.content).upcast(), inner)
    }

    fn connect(self: &Rc<Self>) {
        let weak = Rc::downgrade(self);
        // Unless the service changed it.
        let changed = move || weak.upgrade().filter(|inner| !inner.updating.get());
        for (mode, button) in &self.modes {
            let (changed, mode) = (changed.clone(), *mode);
            button.connect_toggled(move |button| {
                let Some(inner) = changed().filter(|_| button.is_active()) else { return };
                let Settings { mode: before, .. } = inner.state.borrow().settings;
                if before != mode {
                    inner.save(Settings { mode, ..inner.form() });
                }
            });
        }
        for row in [&self.seconds, &self.days, &self.minutes] {
            let changed = changed.clone();
            row.connect_value_notify(move |_| {
                let Some(inner) = changed() else { return };
                let weak = Rc::downgrade(&inner);
                inner.later.run(move || {
                    if let Some(inner) = weak.upgrade() {
                        inner.save(inner.form());
                    }
                });
            });
        }
        for row in [&self.default, &self.confirm] {
            let changed = changed.clone();
            row.connect_selected_notify(move |_| {
                if let Some(inner) = changed() {
                    inner.save(inner.form());
                }
            });
        }
        self.incoming.connect_active_notify(glib::clone!(
            #[strong]
            changed,
            move |_| {
                if let Some(inner) = changed() {
                    inner.save(inner.form());
                }
            }
        ));
        self.new_apps.connect_active_notify(glib::clone!(
            #[strong]
            changed,
            move |_| {
                if let Some(inner) = changed() {
                    inner.save(inner.form());
                }
            }
        ));
        self.icons.connect_active_notify(glib::clone!(
            #[strong]
            changed,
            move |_| {
                if let Some(inner) = changed() {
                    inner.save(inner.form());
                }
            }
        ));
        self.private.connect_active_notify(glib::clone!(
            #[strong]
            changed,
            move |_| {
                if let Some(inner) = changed() {
                    inner.save(inner.form());
                }
            }
        ));
        self.by_hand.connect_active_notify(glib::clone!(
            #[strong]
            changed,
            move |switch| {
                let Some(inner) = changed() else { return };
                // To start from: where it is now.
                let home = switch.is_active().then_some(inner.state.borrow().home);
                inner.save(Settings { home, ..inner.form() });
            }
        ));
        for row in [&self.latitude, &self.longitude] {
            row.connect_changed(|row| row.remove_css_class("error"));
            let changed = changed.clone();
            row.connect_apply(move |_| {
                let Some(inner) = changed() else { return };
                if let Some(home) = inner.home() {
                    inner.save(Settings { home: Some(home), ..inner.form() });
                }
            });
        }
    }

    /// The position as it is written, if it is one.
    fn home(&self) -> Option<(f64, f64)> {
        let read = |row: &adw::EntryRow, limit| {
            logic::parse_degrees(&row.text(), limit)
                .inspect_err(|problem| {
                    row.add_css_class("error");
                    ui::toast(row, problem);
                })
                .ok()
        };
        Some((read(&self.latitude, 90.0)?, read(&self.longitude, 180.0)?))
    }

    /// The settings as they are shown, except for the position.
    fn form(&self) -> Settings {
        Settings {
            alert_seconds: self.seconds.value() as u32,
            alert_default: DEFAULTS[self.default.selected() as usize].0,
            ask_incoming: self.incoming.is_active(),
            new_apps: self.new_apps.is_active(),
            confirm: CONFIRM[self.confirm.selected() as usize].0,
            site_icons: self.icons.is_active(),
            private: self.private.is_active(),
            private_minutes: self.minutes.value() as u32,
            keep_days: self.days.value() as u32,
            ..self.state.borrow().settings.clone()
        }
    }

    fn save(self: &Rc<Self>, settings: Settings) {
        let inner = self.clone();
        self.backend.send(Request::SetSettings(settings), move |reply| {
            if let Err(problem) = reply {
                ui::complain(inner.content.upcast_ref(), &problem);
                let state = inner.state.borrow().clone();
                inner.set_state(&state);
            }
        });
    }

    fn set_state(&self, state: &State) {
        self.updating.set(true);
        let settings = &state.settings;
        for (mode, button) in &self.modes {
            button.set_active(*mode == settings.mode);
        }
        let other = state.mode != settings.mode;
        self.note.set_visible(other);
        if other {
            let profile = logic::isolated(state.profile.as_deref().unwrap_or_default());
            let mode = i18n::text(state.mode.key());
            self.note.set_text(&tr!("settings-mode-of-profile", profile = profile, mode = mode));
        }
        // Not under the hands of the user.
        if !self.later.waits() {
            self.seconds.set_value(settings.alert_seconds.into());
            self.days.set_value(settings.keep_days.into());
            self.minutes.set_value(settings.private_minutes.into());
        }
        let default = DEFAULTS.iter().position(|(action, _)| *action == settings.alert_default);
        self.default.set_selected(default.unwrap_or(0) as u32);
        self.incoming.set_active(settings.ask_incoming);
        self.new_apps.set_active(settings.new_apps);
        let confirm = CONFIRM.iter().position(|(confirm, _)| *confirm == settings.confirm);
        self.confirm.set_selected(confirm.unwrap_or(1) as u32);
        self.icons.set_active(settings.site_icons);
        self.private.set_active(settings.private);
        self.by_hand.set_active(settings.home.is_some());
        let before = self.state.borrow().settings.home;
        for (row, value, old) in [
            (&self.latitude, settings.home.map(|home| home.0), before.map(|home| home.0)),
            (&self.longitude, settings.home.map(|home| home.1), before.map(|home| home.1)),
        ] {
            row.set_visible(value.is_some());
            if let Some(value) = value.filter(|_| value != old || row.text().is_empty()) {
                row.set_text(&value.to_string());
            }
        }
        self.state.replace(state.clone());
        self.updating.set(false);
    }
}
