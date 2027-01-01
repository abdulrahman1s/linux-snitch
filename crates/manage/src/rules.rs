//! The list of rules.

use crate::groups::Groups;
use crate::limits::Limits;
use crate::logic::{self, Sort, Users, isolated};
use crate::tidy::Tidy;
use crate::{Backend, editor, ui};
use adw::prelude::*;
use gtk::{gio, glib};
use snitch_core::limits::{Limit, Usage};
use snitch_core::protocol::{Request, State};
use snitch_core::rules::{Origin, Rule};
use snitch_core::{i18n, tr};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

ui::view!(
    /// All rules, by app, with a search, and an editor for one of them.
    RulesView,
    "SnitchRulesView"
);

impl RulesView {
    /// Only the rules of this app, by its `id`, until the user wants to see all again.
    pub fn show_app(&self, app: Option<&str>) {
        let inner = self.inner();
        inner.app.replace(app.map(Into::into));
        inner.update_filter();
    }

    /// Opens the editor. A rule without an `id` is a new one.
    pub fn edit(&self, rule: &Rule) {
        self.inner().edit(rule);
    }

    /// Opens the form for a data limit. One without an `id` is a new one.
    pub fn edit_limit(&self, limit: &Limit) {
        self.inner().limits.edit(limit);
    }

    /// What was used of the data limits by now.
    pub fn set_used(&self, limits: &[Usage]) {
        self.inner().limits.set_used(limits);
    }
}

struct Row {
    row: adw::ActionRow,
    icon: gtk::Label,
    badge: gtk::Label,
    enabled: gtk::Switch,
    own: [gio::SimpleAction; 2],
    rule: RefCell<Rule>,
    /// The switch moves because the service said so, not the user.
    updating: Cell<bool>,
}

pub struct Inner {
    backend: Backend,
    users: Users,
    groups: Rc<Groups>,
    limits: Rc<Limits>,
    list: gtk::ListBox,
    search: gtk::SearchEntry,
    only: gtk::Button,
    tidy: Rc<Tidy>,
    empty: adw::StatusPage,
    stack: gtk::Stack,
    rows: RefCell<HashMap<u64, Rc<Row>>>,
    state: RefCell<State>,
    app: RefCell<Option<String>>,
    sort: Cell<Sort>,
}

impl Inner {
    fn new(backend: &Backend) -> (gtk::Widget, Rc<Self>) {
        let search =
            gtk::SearchEntry::builder().placeholder_text(tr!("rules-search")).hexpand(true).build();
        let sort = gtk::DropDown::from_strings(
            &ui::texts(&Sort::ALL).iter().map(String::as_str).collect::<Vec<_>>(),
        );
        sort.set_tooltip_text(Some(&tr!("rules-sort")));
        let add = ui::icon_button("list-add-symbolic", &tr!("rules-add"));
        let bar = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        bar.append(&search);
        bar.append(&sort);
        bar.append(&add);
        let groups = Groups::new(backend, &search);
        bar.append(&groups.add);
        let limits = Limits::new(backend);
        bar.append(&limits.add);
        let only = gtk::Button::builder()
            .halign(gtk::Align::Start)
            .visible(false)
            .css_classes(["pill"])
            .build();

        let list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(["boxed-list-separate"])
            .build();
        let empty = adw::StatusPage::builder().icon_name("edit-find-symbolic").build();
        let stack = gtk::Stack::new();
        stack.add_named(&list, Some("list"));
        stack.add_named(&empty, Some("empty"));
        stack.set_vhomogeneous(false);
        let content = gtk::Box::new(gtk::Orientation::Vertical, 14);
        content.append(&bar);
        let tidy = Tidy::new(backend);
        content.append(&tidy.bar);
        content.append(&only);
        content.append(&limits.widget);
        content.append(&groups.widget);
        content.append(&stack);

        let inner = Rc::new(Self {
            backend: backend.clone(),
            users: Users::read(),
            groups,
            limits,
            list,
            search,
            only,
            tidy,
            empty,
            stack,
            rows: RefCell::default(),
            state: RefCell::default(),
            app: RefCell::default(),
            sort: Cell::default(),
        });
        inner.connect(&sort, &add);
        (ui::page(&content).upcast(), inner)
    }

    fn connect(self: &Rc<Self>, sort: &gtk::DropDown, add: &gtk::Button) {
        let weak = Rc::downgrade(self);
        self.search.connect_search_changed(glib::clone!(
            #[strong]
            weak,
            move |_| {
                if let Some(inner) = weak.upgrade() {
                    inner.update_filter();
                }
            }
        ));
        sort.connect_selected_notify(glib::clone!(
            #[strong]
            weak,
            move |sort| {
                let Some(inner) = weak.upgrade() else { return };
                inner.sort.set(Sort::ALL[sort.selected() as usize].0);
                inner.list.invalidate_sort();
            }
        ));
        add.connect_clicked(glib::clone!(
            #[strong]
            weak,
            move |_| {
                let Some(inner) = weak.upgrade() else { return };
                let app = inner.app.borrow().clone();
                inner.edit(&Rule { app, ..Rule::default() });
            }
        ));
        self.only.connect_clicked(glib::clone!(
            #[strong]
            weak,
            move |_| {
                let Some(inner) = weak.upgrade() else { return };
                inner.app.take();
                inner.update_filter();
            }
        ));
        // The rule of a row, by the number that is the name of the row.
        let rule = move |row: &gtk::ListBoxRow| -> Option<Rc<Row>> {
            let id = row.widget_name().parse().ok()?;
            weak.upgrade()?.rows.borrow().get(&id).cloned()
        };
        let weak = Rc::downgrade(self);
        self.list.set_sort_func(glib::clone!(
            #[strong]
            rule,
            #[strong]
            weak,
            move |a, b| {
                let sort = weak.upgrade().map_or(Sort::Name, |inner| inner.sort.get());
                match (rule(a), rule(b)) {
                    (Some(a), Some(b)) => {
                        logic::order(&a.rule.borrow(), &b.rule.borrow(), sort).into()
                    }
                    _ => gtk::Ordering::Equal,
                }
            }
        ));
        self.list.set_filter_func(glib::clone!(
            #[strong]
            rule,
            move |row| {
                let Some((inner, row)) = weak.upgrade().zip(rule(row)) else { return true };
                inner.shows(&row.rule.borrow())
            }
        ));
        self.list.set_header_func(move |row, before| {
            let app = |row: &gtk::ListBoxRow| rule(row).map(|row| row.rule.borrow().clone());
            let Some(own) = app(row) else { return };
            if before.and_then(app).is_some_and(|before| before.app == own.app) {
                row.set_header(gtk::Widget::NONE);
                return;
            }
            let name = gtk::Label::builder()
                .label(logic::app_text(&own))
                .ellipsize(gtk::pango::EllipsizeMode::End)
                .css_classes(["heading"])
                .build();
            let header = gtk::Box::builder()
                .spacing(8)
                .margin_top(if before.is_some() { 18 } else { 2 })
                .margin_bottom(8)
                .margin_start(4)
                .build();
            header.append(&ui::app_icon(own.app.as_deref(), None));
            header.append(&name);
            row.set_header(Some(&header));
        });
    }

    fn shows(&self, rule: &Rule) -> bool {
        let app = self.app.borrow();
        app.as_ref().is_none_or(|app| rule.app.as_ref() == Some(app))
            && logic::found(rule, &self.search.text())
    }

    fn update_filter(&self) {
        self.limits.filter(self.app.borrow().as_deref(), &self.search.text());
        self.list.invalidate_filter();
        self.list.invalidate_headers();
        let app = self.app.borrow();
        self.only.set_visible(app.is_some());
        if let Some(app) = app.as_ref() {
            let rules = &self.state.borrow().rules;
            let known = rules.iter().find(|rule| rule.app.as_ref() == Some(app)).cloned();
            let any = Rule { app: Some(app.clone()), ..Rule::default() };
            let name = logic::app_text(&known.unwrap_or(any));
            self.only.set_label(&tr!("rules-only", app = isolated(&name)));
        }
        let rows = self.rows.borrow();
        let nothing = !rows.values().any(|row| self.shows(&row.rule.borrow()));
        self.stack.set_visible_child_name(if nothing { "empty" } else { "list" });
        let search = !self.search.text().is_empty();
        self.empty.set_title(&i18n::text(if search { "rules-not-found" } else { "rules-none" }));
        self.empty.set_description(
            (!search).then(|| glib::markup_escape_text(&tr!("rules-none-about"))).as_deref(),
        );
    }

    fn set_state(self: &Rc<Self>, state: &State) {
        self.state.replace(state.clone());
        self.tidy.set_state(state);
        self.groups.set_state(state);
        self.limits.set_state(state);
        let mut gone = self.rows.borrow().clone();
        for rule in &state.rules {
            gone.remove(&rule.id);
            let known = self.rows.borrow().get(&rule.id).cloned();
            match known {
                // Also if nothing changed: the time that is left did.
                Some(row) => self.update(&row, rule),
                None => {
                    let row = self.row(rule);
                    self.rows.borrow_mut().insert(rule.id, row.clone());
                    self.list.append(&row.row);
                }
            }
        }
        for (id, row) in gone {
            self.rows.borrow_mut().remove(&id);
            self.list.remove(&row.row);
        }
        self.list.invalidate_sort();
        self.update_filter();
    }

    fn row(self: &Rc<Self>, rule: &Rule) -> Rc<Row> {
        let icon = ui::action_icon(rule.action);
        let badge =
            gtk::Label::builder().valign(gtk::Align::Center).css_classes(["snitch-badge"]).build();
        let enabled = gtk::Switch::builder()
            .valign(gtk::Align::Center)
            .tooltip_text(tr!("rules-enabled"))
            .build();
        enabled.update_property(&[gtk::accessible::Property::Label(&tr!("rules-enabled"))]);
        let menu = gio::Menu::new();
        menu.append(Some(&tr!("rules-edit")), Some("rule.edit"));
        menu.append(Some(&tr!("rules-copy")), Some("rule.copy"));
        menu.append(Some(&tr!("rules-delete")), Some("rule.delete"));
        let more = gtk::MenuButton::builder()
            .icon_name("view-more-symbolic")
            .menu_model(&menu)
            .valign(gtk::Align::Center)
            .tooltip_text(tr!("rules-more"))
            .css_classes(["flat"])
            .build();
        let row = adw::ActionRow::builder()
            .use_markup(false)
            .title_lines(2)
            .subtitle_lines(3)
            .name(rule.id.to_string())
            .build();
        row.add_prefix(&icon);
        row.add_suffix(&badge);
        row.add_suffix(&enabled);
        row.add_suffix(&more);

        let actions = gio::SimpleActionGroup::new();
        let action = |name: &str, run: fn(&Rc<Self>, &Row)| {
            let action = gio::SimpleAction::new(name, None);
            let (weak, id) = (Rc::downgrade(self), rule.id);
            action.connect_activate(move |_, _| {
                let Some(inner) = weak.upgrade() else { return };
                let row = inner.rows.borrow().get(&id).cloned();
                if let Some(row) = row {
                    run(&inner, &row);
                }
            });
            actions.add_action(&action);
            action
        };
        let edit = action("edit", |inner, row| inner.edit(&row.rule.borrow()));
        action("copy", |inner, row| {
            let rule = row.rule.borrow().clone();
            inner.edit(&Rule { id: 0, origin: Origin::User, uses: 0, last_used: 0, ..rule });
        });
        let delete = action("delete", |inner, row| inner.delete(row.rule.borrow().clone()));
        row.insert_action_group("rule", Some(&actions));
        row.set_activatable(true);
        row.connect_activated(|row| {
            let _ = row.activate_action("rule.edit", None);
        });

        let row = Rc::new(Row {
            row,
            icon,
            badge,
            enabled,
            own: [edit, delete],
            rule: RefCell::new(rule.clone()),
            updating: Cell::new(false),
        });
        let (weak, own) = (Rc::downgrade(self), Rc::downgrade(&row));
        row.enabled.connect_active_notify(move |switch| {
            let Some((inner, row)) = weak.upgrade().zip(own.upgrade()) else { return };
            if row.updating.get() {
                return;
            }
            let rule = Rule { enabled: switch.is_active(), ..row.rule.borrow().clone() };
            let request = Request::SaveRule(Box::new(rule));
            inner.backend.clone().send(request, move |reply| {
                if let Err(problem) = reply {
                    ui::complain(row.row.upcast_ref(), &problem);
                    let rule = row.rule.borrow().clone();
                    inner.update(&row, &rule);
                }
            });
        });
        self.update(&row, rule);
        row
    }

    fn update(&self, row: &Row, rule: &Rule) {
        row.updating.set(true);
        ui::set_action(&row.icon, rule.action);
        row.row.set_title(&logic::remote_text(&rule.remote));
        row.row.set_subtitle(&logic::details(rule, ui::now(), |id| self.users.name(id)));
        let badge = match rule.origin {
            Origin::Factory => Some("rules-badge-factory"),
            Origin::System => Some("rules-badge-system"),
            _ if rule.priority => Some("rules-badge-priority"),
            _ => None,
        };
        row.badge.set_visible(badge.is_some());
        if let Some(badge) = badge {
            row.badge.set_label(&i18n::text(badge));
            row.badge.set_tooltip_text(Some(&i18n::text(&format!("{badge}-about"))));
        }
        row.enabled.set_active(rule.enabled);
        if rule.enabled {
            row.row.remove_css_class("snitch-rule-off");
        } else {
            row.row.add_css_class("snitch-rule-off");
        }
        for action in &row.own {
            action.set_enabled(rule.editable());
        }
        row.row.set_activatable(rule.editable());
        row.rule.replace(rule.clone());
        row.updating.set(false);
    }

    fn edit(self: &Rc<Self>, rule: &Rule) {
        let state = self.state.borrow().clone();
        editor::open(&self.list, &self.backend, rule, &state, &self.users);
    }

    fn delete(self: &Rc<Self>, rule: Rule) {
        let inner = self.clone();
        self.backend.send(Request::DeleteRule(rule.id), move |reply| {
            if let Err(problem) = reply {
                return ui::complain(inner.list.upcast_ref(), &problem);
            }
            let text = tr!("rules-deleted", app = isolated(&logic::app_text(&rule)));
            let Some(toast) = ui::toast(&inner.list, &text) else { return };
            toast.set_button_label(Some(&tr!("manage-undo")));
            let inner = Rc::downgrade(&inner);
            toast.connect_button_clicked(move |_| {
                if let Some(inner) = inner.upgrade() {
                    let rule = Box::new(Rule { id: 0, ..rule.clone() });
                    inner.backend.change(Request::SaveRule(rule), &inner.list);
                }
            });
        });
    }
}
