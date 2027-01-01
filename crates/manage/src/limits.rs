//! Data limits, above the rules, and the form for one of them.

use crate::logic::isolated;
use crate::{Backend, editor, ui};
use adw::prelude::*;
use gtk::{gio, glib};
use snitch_core::limits::{EARLY, Every, FULL, Limit, Reached, Usage};
use snitch_core::protocol::{Entry, Reply, Request, State};
use snitch_core::rules::Rule;
use snitch_core::tr;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

const UNITS: [(u64, &str); 3] = [
    (1_000_000, "limits-megabytes"),
    (1_000_000_000, "limits-gigabytes"),
    (1_000_000_000_000, "limits-terabytes"),
];
const PERIODS: [(Every, &str); 3] =
    [(Every::Day, "limits-day"), (Every::Week, "limits-week"), (Every::Month, "limits-month")];
const WEEK: [(u8, &str); 7] = [
    (1, "limits-monday"),
    (2, "limits-tuesday"),
    (3, "limits-wednesday"),
    (4, "limits-thursday"),
    (5, "limits-friday"),
    (6, "limits-saturday"),
    (7, "limits-sunday"),
];
const ACTIONS: [(Reached, &str); 2] =
    [(Reached::Warn, "limits-warn"), (Reached::Block, "limits-block")];

struct Row {
    row: adw::PreferencesRow,
    icon: RefCell<Option<String>>,
    picture: adw::Bin,
    title: gtk::Label,
    bar: gtk::ProgressBar,
    about: gtk::Label,
    enabled: gtk::Switch,
    more: gtk::MenuButton,
    lifted: Cell<Option<bool>>,
    usage: RefCell<Usage>,
    updating: Cell<bool>,
}

pub struct Limits {
    backend: Backend,
    pub widget: adw::PreferencesGroup,
    /// Opens the form for a new one.
    pub add: gtk::Button,
    rows: RefCell<HashMap<u64, Rc<Row>>>,
    state: RefCell<State>,
    app: RefCell<Option<String>>,
}

impl Limits {
    pub fn new(backend: &Backend) -> Rc<Self> {
        let limits = Rc::new(Self {
            backend: backend.clone(),
            widget: ui::group(&tr!("limits-title"), Some(&tr!("limit-about"))),
            add: ui::icon_button("snitch-limit-symbolic", &tr!("limits-add")),
            rows: RefCell::default(),
            state: RefCell::default(),
            app: RefCell::default(),
        });
        limits.widget.set_visible(false);
        let weak = Rc::downgrade(&limits);
        limits.add.connect_clicked(move |_| {
            let Some(limits) = weak.upgrade() else { return };
            let app = limits.app.borrow().clone();
            limits.edit(&Limit { app, bytes: 5 * UNITS[1].0, ..Limit::default() });
        });
        limits
    }

    pub fn set_state(self: &Rc<Self>, state: &State) {
        self.state.replace(state.clone());
        let mut gone = self.rows.borrow().clone();
        for usage in &state.limits {
            let id = usage.limit.id;
            gone.remove(&id);
            let known = self.rows.borrow().get(&id).cloned();
            let row = known.unwrap_or_else(|| {
                let row = self.row(id);
                self.widget.add(&row.row);
                self.rows.borrow_mut().insert(id, row.clone());
                row
            });
            row.update(usage);
        }
        for (id, row) in gone {
            self.widget.remove(&row.row);
            self.rows.borrow_mut().remove(&id);
        }
    }

    pub fn set_used(&self, limits: &[Usage]) {
        for usage in limits {
            if let Some(row) = self.rows.borrow().get(&usage.limit.id) {
                row.update(usage);
            }
        }
    }

    /// Only those of this app, or that were searched for.
    pub fn filter(&self, app: Option<&str>, search: &str) {
        self.app.replace(app.map(Into::into));
        let search = search.trim().to_lowercase();
        let mut any = false;
        for row in self.rows.borrow().values() {
            let usage = row.usage.borrow();
            let shown = app.is_none_or(|app| usage.limit.app.as_deref() == Some(app))
                && usage.limit.app_text().to_lowercase().contains(&search);
            row.row.set_visible(shown);
            any |= shown;
        }
        self.widget.set_visible(any);
    }

    fn row(self: &Rc<Self>, id: u64) -> Rc<Row> {
        let label =
            |class: &str| gtk::Label::builder().xalign(0.0).wrap(true).css_classes([class]).build();
        let (title, about) = (label("title"), label("subtitle"));
        let bar = gtk::ProgressBar::builder().css_classes(["snitch-limit"]).build();
        let texts = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(6)
            .hexpand(true)
            .valign(gtk::Align::Center)
            .build();
        texts.append(&title);
        texts.append(&bar);
        texts.append(&about);
        let enabled = gtk::Switch::builder()
            .valign(gtk::Align::Center)
            .tooltip_text(tr!("limits-enabled"))
            .build();
        enabled.update_property(&[gtk::accessible::Property::Label(&tr!("limits-enabled"))]);
        let more = gtk::MenuButton::builder()
            .icon_name("view-more-symbolic")
            .valign(gtk::Align::Center)
            .tooltip_text(tr!("limits-more"))
            .css_classes(["flat"])
            .build();
        let picture = adw::Bin::new();
        let content = gtk::Box::builder()
            .spacing(12)
            .margin_top(10)
            .margin_bottom(10)
            .margin_start(12)
            .margin_end(8)
            .css_classes(["snitch-limit-row"])
            .build();
        content.append(&picture);
        content.append(&texts);
        content.append(&enabled);
        content.append(&more);
        let row = Rc::new(Row {
            row: adw::PreferencesRow::builder().child(&content).activatable(false).build(),
            icon: RefCell::default(),
            picture,
            title,
            bar,
            about,
            enabled,
            more,
            lifted: Cell::new(None),
            usage: RefCell::default(),
            updating: Cell::new(false),
        });
        let actions = gio::SimpleActionGroup::new();
        let action = |name: &str, run: fn(&Rc<Self>, Limit, &Row)| {
            let action = gio::SimpleAction::new(name, None);
            let (weak, own) = (Rc::downgrade(self), Rc::downgrade(&row));
            action.connect_activate(move |_, _| {
                if let Some((limits, row)) = weak.upgrade().zip(own.upgrade()) {
                    let limit = row.usage.borrow().limit.clone();
                    run(&limits, limit, &row);
                }
            });
            actions.add_action(&action);
        };
        action("edit", |limits, limit, _| limits.edit(&limit));
        action("delete", |limits, limit, _| limits.delete(limit));
        action("lift", |limits, limit, row| {
            let lifted = !row.usage.borrow().lifted;
            limits.backend.change(Request::LiftLimit { id: limit.id, lifted }, &row.row);
        });
        row.row.insert_action_group("limit", Some(&actions));
        let (weak, own) = (Rc::downgrade(self), Rc::downgrade(&row));
        row.enabled.connect_active_notify(move |switch| {
            let Some((limits, row)) = weak.upgrade().zip(own.upgrade()) else { return };
            if row.updating.get() {
                return;
            }
            let limit = Limit { enabled: switch.is_active(), ..row.usage.borrow().limit.clone() };
            limits.backend.send(Request::SaveLimit(limit), move |reply| {
                if let Err(problem) = reply {
                    ui::complain(row.row.upcast_ref(), &problem);
                    let usage = row.usage.borrow().clone();
                    row.update(&usage);
                }
            });
        });
        row.row.set_widget_name(&id.to_string());
        row
    }

    fn delete(self: &Rc<Self>, limit: Limit) {
        let limits = self.clone();
        self.backend.send(Request::DeleteLimit(limit.id), move |reply| {
            if let Err(problem) = reply {
                return ui::complain(limits.add.upcast_ref(), &problem);
            }
            let text = tr!("limits-deleted", app = isolated(&limit.app_text()));
            let Some(toast) = ui::toast(&limits.add, &text) else { return };
            toast.set_button_label(Some(&tr!("manage-undo")));
            let limits = Rc::downgrade(&limits);
            toast.connect_button_clicked(move |_| {
                if let Some(limits) = limits.upgrade() {
                    let limit = Limit { id: 0, ..limit.clone() };
                    limits.backend.change(Request::SaveLimit(limit), &limits.add);
                }
            });
        });
    }

    pub fn edit(self: &Rc<Self>, limit: &Limit) {
        let form = Rc::new(Form::new(limit));
        let about = format!("{}\n\n{}", tr!("limit-about"), tr!("limits-action-about"));
        let group = ui::group("", Some(&about));
        for row in [&form.app, &form.period, &form.week, &form.month, &form.action] {
            group.add(row);
            if row == &form.app {
                group.add(&form.amount);
                group.add(&form.unit);
            }
        }
        let title = if limit.id == 0 { tr!("limits-new") } else { tr!("limits-edit") };
        let (dialog, save, problem) = ui::form(&title, &tr!("manage-save"), &group);
        dialog.set_content_height(620);
        form.period.connect_selected_notify(glib::clone!(
            #[weak]
            form,
            move |_| form.show_start()
        ));
        form.set_apps(&self.state.borrow(), &[]);
        // The apps that were seen come a moment later.
        let state = self.state.borrow().clone();
        self.backend.send(
            Request::Entries,
            glib::clone!(
                #[weak]
                form,
                move |reply| {
                    if let Ok(Reply::Entries(entries)) = reply {
                        form.set_apps(&state, &entries);
                    }
                }
            ),
        );
        let backend = self.backend.clone();
        save.connect_clicked(glib::clone!(
            #[weak]
            dialog,
            move |save| {
                save.set_sensitive(false);
                let (save, problem) = (save.clone(), problem.clone());
                backend.send(Request::SaveLimit(form.limit()), move |reply| {
                    save.set_sensitive(true);
                    match reply {
                        Ok(_) => drop(dialog.close()),
                        Err(text) => ui::show_problem(
                            &problem,
                            &tr!("manage-failed", problem = isolated(&text)),
                        ),
                    }
                });
            }
        ));
        dialog.present(Some(&self.add));
    }
}

impl Row {
    fn update(&self, usage: &Usage) {
        self.updating.set(true);
        let limit = &usage.limit;
        if self.icon.borrow().is_none() || self.usage.borrow().limit.app != limit.app {
            self.icon.replace(Some(limit.app.clone().unwrap_or_default()));
            self.picture.set_child(Some(&ui::app_icon(limit.app.as_deref(), None)));
        }
        self.title.set_text(&limit.app_text());
        self.bar.set_fraction((usage.percent() as f64 / 100.0).min(1.0));
        let level = match usage.level() {
            FULL => "full",
            EARLY => "early",
            _ => "",
        };
        self.bar.set_css_classes(&["snitch-limit", level]);
        let used = usage.text();
        self.bar.update_property(&[
            gtk::accessible::Property::Label(&limit.app_text()),
            gtk::accessible::Property::ValueText(&used),
        ]);
        let mut lines = vec![used, usage.state_text()];
        if limit.enabled {
            lines.push(usage.again_text(ui::now()));
        }
        self.about.set_text(&crate::logic::line(lines));
        self.enabled.set_active(limit.enabled);
        if limit.enabled {
            self.row.remove_css_class("snitch-rule-off");
        } else {
            self.row.add_css_class("snitch-rule-off");
        }
        // Only when it has to be, as that closes an open one.
        let lifted = (usage.reached() && limit.action == Reached::Block).then_some(usage.lifted);
        if self.more.menu_model().is_none() || self.lifted.get() != lifted {
            self.lifted.set(lifted);
            self.more.set_menu_model(Some(&menu(lifted)));
        }
        self.usage.replace(usage.clone());
        self.updating.set(false);
    }
}

/// `lifted`: if it is reached and blocks, whether more is allowed.
fn menu(lifted: Option<bool>) -> gio::Menu {
    let menu = gio::Menu::new();
    if let Some(lifted) = lifted {
        let text = if lifted { tr!("limits-unlift") } else { tr!("limits-lift") };
        menu.append(Some(&text), Some("limit.lift"));
    }
    menu.append(Some(&tr!("limits-change")), Some("limit.edit"));
    menu.append(Some(&tr!("manage-delete")), Some("limit.delete"));
    menu
}

struct Form {
    limit: Limit,
    app: adw::ComboRow,
    apps: RefCell<Vec<(Option<String>, Option<String>)>>,
    amount: adw::SpinRow,
    unit: adw::ComboRow,
    period: adw::ComboRow,
    week: adw::ComboRow,
    month: adw::ComboRow,
    action: adw::ComboRow,
}

fn place<T: PartialEq>(all: &[(T, &str)], chosen: T) -> u32 {
    all.iter().position(|(one, _)| *one == chosen).unwrap_or(0) as u32
}

/// The largest unit that is not larger than it, and how many of them.
fn in_units(bytes: u64) -> (usize, f64) {
    let at = UNITS.iter().rposition(|(unit, _)| *unit <= bytes).unwrap_or(0);
    (at, (bytes as f64 / UNITS[at].0 as f64 * 100.0).round() / 100.0)
}

impl Form {
    fn new(limit: &Limit) -> Self {
        let app = ui::choice(&tr!("limits-app"), []);
        app.set_enable_search(true);
        app.set_expression(Some(gtk::PropertyExpression::new(
            gtk::StringObject::static_type(),
            gtk::Expression::NONE,
            "string",
        )));
        let (unit_at, number) = in_units(limit.bytes);
        let amount = adw::SpinRow::with_range(0.01, 999_999.0, 1.0);
        amount.set_title(&tr!("limits-amount"));
        amount.set_digits(2);
        amount.set_value(number);
        let unit = ui::choice(&tr!("limits-unit"), ui::texts(&UNITS));
        unit.set_selected(unit_at as u32);
        let period = ui::choice(&tr!("limits-period"), ui::texts(&PERIODS));
        period.set_selected(place(&PERIODS, limit.period));
        let week = ui::choice(&tr!("limits-start-week"), ui::texts(&WEEK));
        let month = ui::choice(&tr!("limits-start-month"), (1..=31).map(|day| day.to_string()));
        month.set_subtitle(&tr!("limits-start-month-about"));
        let start = u32::from(limit.start.max(1)) - 1;
        match limit.period {
            Every::Day => {}
            Every::Week => week.set_selected(start),
            Every::Month => month.set_selected(start),
        }
        let action = ui::choice(&tr!("limits-action"), ui::texts(&ACTIONS));
        action.set_selected(place(&ACTIONS, limit.action));
        let form = Self {
            limit: limit.clone(),
            app,
            apps: RefCell::default(),
            amount,
            unit,
            period,
            week,
            month,
            action,
        };
        form.show_start();
        form
    }

    fn every(&self) -> Every {
        PERIODS[self.period.selected() as usize].0
    }

    fn show_start(&self) {
        self.week.set_visible(self.every() == Every::Week);
        self.month.set_visible(self.every() == Every::Month);
    }

    fn set_apps(&self, state: &State, entries: &[Entry]) {
        let chosen = if self.apps.borrow().is_empty() {
            self.limit.app.clone()
        } else {
            self.app_chosen().0
        };
        // As in the form for rules, where the first is none in particular.
        let (app, app_name) = (self.limit.app.clone(), self.limit.app_name.clone());
        let own = Rule { app, app_name, ..Rule::default() };
        let mut names = Vec::new();
        let mut apps = Vec::new();
        for known in editor::known(&own, state, entries) {
            let name = known.id.is_some().then_some(known.name);
            names.push(name.clone().unwrap_or_else(|| tr!("limit-all")));
            apps.push((known.id, name));
        }
        let at = apps.iter().position(|(id, _)| *id == chosen).unwrap_or(0);
        self.apps.replace(apps);
        ui::set_choices(&self.app, names);
        self.app.set_selected(at as u32);
    }

    fn app_chosen(&self) -> (Option<String>, Option<String>) {
        self.apps.borrow().get(self.app.selected() as usize).cloned().unwrap_or_default()
    }

    fn limit(&self) -> Limit {
        let (app, app_name) = self.app_chosen();
        let (unit, number) = (self.unit.selected() as usize, self.amount.value());
        // What the form had to round stays as it was, unless it was changed.
        let same = in_units(self.limit.bytes) == (unit, number) && self.limit.bytes > 0;
        let bytes = (number * UNITS[unit].0 as f64).round() as u64;
        let period = self.every();
        Limit {
            app,
            app_name,
            bytes: if same { self.limit.bytes } else { bytes },
            period,
            start: match period {
                Every::Day => 1,
                Every::Week => self.week.selected() as u8 + 1,
                Every::Month => self.month.selected() as u8 + 1,
            },
            action: ACTIONS[self.action.selected() as usize].0,
            ..self.limit.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units() {
        assert_eq!(in_units(5_000_000_000), (1, 5.0));
        assert_eq!(in_units(1_234_567_890), (1, 1.23));
        assert_eq!(in_units(500_000_000), (0, 500.0));
        assert_eq!(in_units(2_000_000_000_000), (2, 2.0));
        assert_eq!(in_units(1).0, 0);
    }
}
