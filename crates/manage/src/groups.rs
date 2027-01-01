//! Groups of rules that others keep, above the user's own in the page of rules.

use crate::lists::interval_of;
use crate::logic::{self, INTERVALS, isolated, ltr};
use crate::{Backend, ui};
use adw::prelude::*;
use gtk::glib;
use snitch_core::protocol::{ListInfo, ListKind, Reply, Request, State};
use snitch_core::rules::{Action, Rule};
use snitch_core::tr;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

/// More rows would make the window slow. The search finds the others.
const SHOWN: usize = 100;

struct Row {
    row: adw::ExpanderRow,
    problem: gtk::Image,
    enabled: gtk::Switch,
    url: adw::ActionRow,
    may_allow: adw::SwitchRow,
    hours: adw::ComboRow,
    info: RefCell<ListInfo>,
    updating: Cell<bool>,
    rules: RefCell<Vec<Rule>>,
    /// Of which update they are. They are only loaded to be seen.
    loaded: Cell<Option<i64>>,
    shown: RefCell<Vec<adw::ActionRow>>,
}

pub struct Groups {
    backend: Backend,
    pub widget: adw::PreferencesGroup,
    /// Opens the form for a new one.
    pub add: gtk::Button,
    search: gtk::SearchEntry,
    rows: RefCell<HashMap<u64, Rc<Row>>>,
    lists: RefCell<Vec<ListInfo>>,
}

impl Groups {
    pub fn new(backend: &Backend, search: &gtk::SearchEntry) -> Rc<Self> {
        let groups = Rc::new(Self {
            backend: backend.clone(),
            widget: ui::group(&tr!("groups-title"), Some(&tr!("groups-about"))),
            add: ui::icon_button("folder-download-symbolic", &tr!("groups-add")),
            search: search.clone(),
            rows: RefCell::default(),
            lists: RefCell::default(),
        });
        groups.widget.set_visible(false);
        let weak = Rc::downgrade(&groups);
        groups.add.connect_clicked(move |_| {
            if let Some(groups) = weak.upgrade() {
                groups.add();
            }
        });
        let weak = Rc::downgrade(&groups);
        search.connect_search_changed(move |_| {
            let Some(groups) = weak.upgrade() else { return };
            for row in groups.rows.borrow().values() {
                groups.show_rules(row);
            }
        });
        groups
    }

    pub fn set_state(self: &Rc<Self>, state: &State) {
        self.lists.replace(state.lists.clone());
        let mut gone = self.rows.borrow().clone();
        for info in state.lists.iter().filter(|info| info.kind == ListKind::Rules) {
            gone.remove(&info.id);
            let known = self.rows.borrow().get(&info.id).cloned();
            let row = known.unwrap_or_else(|| {
                let row = self.row(info);
                self.widget.add(&row.row);
                self.rows.borrow_mut().insert(info.id, row.clone());
                row
            });
            let may_allow = row.info.borrow().may_allow;
            row.update(info);
            if may_allow != info.may_allow {
                self.show_rules(&row);
            }
            self.load(&row);
        }
        for (id, row) in gone {
            self.widget.remove(&row.row);
            self.rows.borrow_mut().remove(&id);
        }
        self.widget.set_visible(!self.rows.borrow().is_empty());
    }

    fn row(self: &Rc<Self>, info: &ListInfo) -> Rc<Row> {
        let row = adw::ExpanderRow::builder().use_markup(false).subtitle_lines(6).build();
        let problem = gtk::Image::builder()
            .icon_name("dialog-warning-symbolic")
            .css_classes(["warning"])
            .build();
        let enabled = gtk::Switch::builder()
            .valign(gtk::Align::Center)
            .tooltip_text(tr!("groups-enabled"))
            .build();
        enabled.update_property(&[gtk::accessible::Property::Label(&tr!("groups-enabled"))]);
        row.add_suffix(&problem);
        row.add_suffix(&enabled);
        let url = adw::ActionRow::builder()
            .use_markup(false)
            .title(tr!("lists-url"))
            .subtitle_selectable(true)
            .css_classes(["property"])
            .build();
        let update = ui::icon_button("view-refresh-symbolic", &tr!("lists-update"));
        let delete = ui::icon_button("user-trash-symbolic", &tr!("groups-delete"));
        url.add_suffix(&update);
        url.add_suffix(&delete);
        let may_allow = may_allow_row();
        let hours = ui::choice(&tr!("lists-interval"), ui::texts(&INTERVALS));
        row.add_row(&url);
        row.add_row(&may_allow);
        row.add_row(&hours);

        let row = Rc::new(Row {
            row,
            problem,
            enabled,
            url,
            may_allow,
            hours,
            info: RefCell::new(info.clone()),
            updating: Cell::new(false),
            rules: RefCell::default(),
            loaded: Cell::new(None),
            shown: RefCell::default(),
        });
        let (weak, own) = (Rc::downgrade(self), Rc::downgrade(&row));
        let changed = move || {
            let Some((groups, row)) = weak.upgrade().zip(own.upgrade()) else { return };
            if !row.updating.get() {
                groups.save(&row);
            }
        };
        row.enabled.connect_active_notify(glib::clone!(
            #[strong]
            changed,
            move |_| changed()
        ));
        row.may_allow.connect_active_notify(glib::clone!(
            #[strong]
            changed,
            move |_| changed()
        ));
        row.hours.connect_selected_notify(move |_| changed());
        let (weak, own) = (Rc::downgrade(self), Rc::downgrade(&row));
        row.row.connect_expanded_notify(move |_| {
            if let Some((groups, row)) = weak.upgrade().zip(own.upgrade()) {
                groups.load(&row);
            }
        });
        let (weak, id) = (Rc::downgrade(self), info.id);
        update.connect_clicked(glib::clone!(
            #[strong]
            weak,
            move |button| {
                if let Some(groups) = weak.upgrade() {
                    groups.backend.change(Request::UpdateList(id), button);
                }
            }
        ));
        delete.connect_clicked(move |_| {
            if let Some(groups) = weak.upgrade() {
                groups.delete(id);
            }
        });
        row
    }

    fn save(&self, row: &Rc<Row>) {
        let info = row.info.borrow().clone();
        let interval = row.hours.selected();
        let info = ListInfo {
            enabled: row.enabled.is_active(),
            may_allow: row.may_allow.is_active(),
            hours: if interval == interval_of(info.hours) {
                info.hours
            } else {
                INTERVALS[interval as usize].0
            },
            ..info
        };
        let row = row.clone();
        self.backend.send(Request::SaveList(info), move |reply| {
            if let Err(problem) = reply {
                ui::complain(row.row.upcast_ref(), &problem);
                let info = row.info.borrow().clone();
                row.update(&info);
            }
        });
    }

    fn delete(self: &Rc<Self>, id: u64) {
        let Some(info) = self.rows.borrow().get(&id).map(|row| row.info.borrow().clone()) else {
            return;
        };
        let groups = self.clone();
        self.backend.send(Request::DeleteList(id), move |reply| {
            if let Err(problem) = reply {
                return ui::complain(groups.add.upcast_ref(), &problem);
            }
            let text = tr!("lists-deleted", name = isolated(&logic::list_title(&info)));
            let Some(toast) = ui::toast(&groups.add, &text) else { return };
            toast.set_button_label(Some(&tr!("manage-undo")));
            let groups = Rc::downgrade(&groups);
            toast.connect_button_clicked(move |_| {
                if let Some(groups) = groups.upgrade() {
                    let info = ListInfo { id: 0, problem: None, ..info.clone() };
                    groups.backend.change(Request::SaveList(info), &groups.add);
                }
            });
        });
    }

    /// Gets the rules, if they can be seen and are not there yet.
    fn load(self: &Rc<Self>, row: &Rc<Row>) {
        let (id, updated) = (row.info.borrow().id, row.info.borrow().updated);
        if !row.row.is_expanded() || row.loaded.replace(Some(updated)) == Some(updated) {
            return;
        }
        let (groups, row) = (self.clone(), row.clone());
        self.backend.send(Request::GroupRules(id), move |reply| match reply {
            Ok(Reply::Rules(rules)) => {
                row.rules.replace(rules);
                groups.show_rules(&row);
            }
            Ok(_) => {}
            Err(problem) => {
                row.loaded.set(None);
                ui::complain(row.row.upcast_ref(), &problem);
            }
        });
    }

    fn show_rules(&self, row: &Row) {
        for old in row.shown.take() {
            row.row.remove(&old);
        }
        let (rules, search) = (row.rules.borrow(), self.search.text());
        let found: Vec<&Rule> = rules.iter().filter(|rule| logic::found(rule, &search)).collect();
        let may_allow = row.info.borrow().may_allow;
        let mut shown: Vec<adw::ActionRow> =
            found.iter().take(SHOWN).map(|rule| rule_row(rule, may_allow)).collect();
        if found.len() > SHOWN {
            let text = tr!("groups-more", count = found.len() - SHOWN);
            shown.push(adw::ActionRow::builder().title(text).sensitive(false).build());
        }
        shown.iter().for_each(|one| row.row.add_row(one));
        row.shown.replace(shown);
    }

    fn add(self: &Rc<Self>) {
        let url = adw::EntryRow::builder().title(tr!("lists-url")).build();
        url.set_input_purpose(gtk::InputPurpose::Url);
        let name = adw::EntryRow::builder().title(tr!("lists-name")).build();
        let hours = ui::choice(&tr!("lists-interval"), ui::texts(&INTERVALS));
        hours.set_selected(1);
        let may_allow = may_allow_row();
        let group = ui::group("", Some(&tr!("groups-add-about")));
        group.add(&url);
        group.add(&name);
        group.add(&hours);
        group.add(&may_allow);
        let (dialog, save, problem) = ui::form(&tr!("groups-add"), &tr!("manage-add"), &group);
        dialog.set_content_height(470);
        url.connect_changed(|url| url.remove_css_class("error"));
        let groups = self.clone();
        save.connect_clicked(glib::clone!(
            #[weak]
            dialog,
            move |save| {
                let address = match logic::check_list_url(&url.text(), &groups.lists.borrow()) {
                    Ok(address) => address,
                    Err(text) => {
                        url.add_css_class("error");
                        url.grab_focus();
                        return ui::show_problem(&problem, &text);
                    }
                };
                let info = ListInfo {
                    // Without one, the service takes that in the file.
                    name: name.text().trim().to_owned(),
                    url: address,
                    hours: INTERVALS[hours.selected() as usize].0,
                    enabled: true,
                    kind: ListKind::Rules,
                    may_allow: may_allow.is_active(),
                    ..ListInfo::default()
                };
                save.set_sensitive(false);
                let (save, problem) = (save.clone(), problem.clone());
                groups.backend.send(Request::SaveList(info), move |reply| {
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

fn may_allow_row() -> adw::SwitchRow {
    adw::SwitchRow::builder()
        .use_markup(false)
        .title(tr!("groups-may-allow"))
        .subtitle(tr!("groups-may-allow-about"))
        .build()
}

/// To read only.
fn rule_row(rule: &Rule, may_allow: bool) -> adw::ActionRow {
    let app = (rule.app.is_some()).then(|| isolated(&logic::app_text(rule)));
    let details = logic::details(rule, ui::now(), |id| id.to_string());
    let about = app.into_iter().chain((!details.is_empty()).then_some(details));
    let row = adw::ActionRow::builder()
        .use_markup(false)
        .title(logic::remote_text(&rule.remote))
        .subtitle(logic::line(about))
        .title_lines(2)
        .subtitle_lines(3)
        .build();
    row.add_prefix(&ui::action_icon(rule.action));
    let ignored = rule.action != Action::Deny && !may_allow;
    if ignored {
        let badge = gtk::Label::builder()
            .label(tr!("groups-ignored"))
            .valign(gtk::Align::Center)
            .css_classes(["snitch-badge"])
            .build();
        row.add_suffix(&badge);
    }
    if ignored || !rule.enabled {
        row.add_css_class("snitch-rule-off");
    }
    row
}

impl Row {
    fn update(&self, info: &ListInfo) {
        self.updating.set(true);
        self.row.set_title(&logic::list_title(info));
        let mut lines = vec![logic::line([
            tr!("group-size", count = info.size),
            logic::updated_text(info, ui::now()),
        ])];
        if info.allowing > 0 && !info.may_allow {
            lines.push(tr!("group-ignored", count = info.allowing));
        }
        lines.extend(logic::skipped_text(&info.skipped));
        if let Some(problem) = &info.problem {
            lines.push(tr!("list-problem", problem = isolated(problem)));
        }
        self.row.set_subtitle(&lines.join("\n"));
        self.problem.set_visible(info.problem.is_some());
        self.enabled.set_active(info.enabled);
        self.may_allow.set_active(info.may_allow);
        self.hours.set_selected(interval_of(info.hours));
        self.url.set_subtitle(&ltr(&info.url));
        self.info.replace(info.clone());
        self.updating.set(false);
    }
}

#[cfg(test)]
mod tests {
    use snitch_core::group::Skip;

    #[test]
    fn says_why() {
        let skipped = [(Skip::Program, 2), (Skip::Kind, 1)].into();
        let text = crate::logic::skipped_text(&skipped).unwrap();
        assert!(text.starts_with("3 ") && text.contains("2 ") && text.contains("1 "), "{text}");
        assert_eq!(crate::logic::skipped_text(&[].into()), None);
    }

    #[test]
    fn every_reason_has_a_text() {
        use Skip::*;
        for why in [Program, Kind, Priority, Elsewhere, Loopback, Unknown] {
            assert_ne!(snitch_core::i18n::text(why.key()), why.key());
        }
    }
}
