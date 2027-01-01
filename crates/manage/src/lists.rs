//! Block lists.

use crate::logic::{self, INTERVALS, SUGGESTIONS, Topic, isolated, ltr};
use crate::{Backend, ui};
use adw::prelude::*;
use gtk::glib;
use snitch_core::blocklist::Names;
use snitch_core::protocol::{ListInfo, ListKind, Request, State};
use snitch_core::{i18n, tr};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

ui::view!(
    /// The lists of addresses and names that are blocked for all apps.
    ListsView,
    "SnitchListsView"
);

const NAMES: [(Names, &str); 2] =
    [(Names::Domains, "list-names-domains"), (Names::Hosts, "list-names-hosts")];

struct Row {
    row: adw::ExpanderRow,
    problem: gtk::Image,
    enabled: gtk::Switch,
    hours: adw::ComboRow,
    names: adw::ComboRow,
    url: adw::ActionRow,
    info: RefCell<ListInfo>,
    updating: Cell<bool>,
}

pub struct Inner {
    backend: Backend,
    own: adw::PreferencesGroup,
    empty: adw::ActionRow,
    rows: RefCell<HashMap<u64, Rc<Row>>>,
    /// One group for each of [`Topic::ALL`].
    suggested: Vec<adw::PreferencesGroup>,
    suggestions: Vec<adw::ActionRow>,
    state: RefCell<State>,
}

impl Inner {
    fn new(backend: &Backend) -> (gtk::Widget, Rc<Self>) {
        let own = ui::group(&tr!("lists-title"), Some(&tr!("lists-about")));
        let add = gtk::Button::builder()
            .label(tr!("lists-add"))
            .valign(gtk::Align::Center)
            .css_classes(["flat"])
            .build();
        own.set_header_suffix(Some(&add));
        let empty = adw::ActionRow::builder().title(tr!("lists-none")).sensitive(false).build();
        own.add(&empty);
        let suggested: Vec<_> = Topic::ALL
            .iter()
            .enumerate()
            .map(|(at, (_, title))| {
                let about = (at == 0).then(|| tr!("lists-suggested-about"));
                ui::group(&i18n::text(title), about.as_deref())
            })
            .collect();
        let suggestions: Vec<_> = SUGGESTIONS
            .iter()
            .map(|list| {
                let about = format!("{} · {}", i18n::text(list.about), ltr(list.license));
                let row = adw::ActionRow::builder()
                    .use_markup(false)
                    .title(list.name)
                    .subtitle(about)
                    .tooltip_text(ltr(list.url))
                    .build();
                let topic = Topic::ALL.iter().position(|(topic, _)| *topic == list.topic);
                suggested[topic.unwrap_or_default()].add(&row);
                row
            })
            .collect();
        let content = gtk::Box::new(gtk::Orientation::Vertical, 26);
        content.append(&own);
        for group in &suggested {
            content.append(group);
        }

        let inner = Rc::new(Self {
            backend: backend.clone(),
            own,
            empty,
            rows: RefCell::default(),
            suggested,
            suggestions,
            state: RefCell::default(),
        });
        for (row, list) in inner.suggestions.iter().zip(SUGGESTIONS) {
            let button = ui::icon_button(
                "list-add-symbolic",
                &tr!("lists-add-this", name = isolated(list.name)),
            );
            let weak = Rc::downgrade(&inner);
            button.connect_clicked(move |button| {
                let Some(inner) = weak.upgrade() else { return };
                button.set_sensitive(false);
                let info = ListInfo {
                    name: list.name.into(),
                    url: list.url.into(),
                    names: list.names,
                    enabled: true,
                    hours: list.hours,
                    ..ListInfo::default()
                };
                let button = button.clone();
                inner.backend.send(Request::SaveList(info), move |reply| {
                    button.set_sensitive(true);
                    if let Err(problem) = reply {
                        ui::complain(button.upcast_ref(), &problem);
                    }
                });
            });
            row.add_suffix(&button);
            row.set_activatable_widget(Some(&button));
        }
        let weak = Rc::downgrade(&inner);
        add.connect_clicked(move |_| {
            if let Some(inner) = weak.upgrade() {
                inner.add();
            }
        });
        (ui::page(&content).upcast(), inner)
    }

    fn set_state(self: &Rc<Self>, state: &State) {
        self.state.replace(state.clone());
        let mut gone = self.rows.borrow().clone();
        for info in state.lists.iter().filter(|info| info.kind == ListKind::Blocklist) {
            gone.remove(&info.id);
            let known = self.rows.borrow().get(&info.id).cloned();
            let row = known.unwrap_or_else(|| {
                let row = self.row(info);
                self.own.add(&row.row);
                self.rows.borrow_mut().insert(info.id, row.clone());
                row
            });
            row.update(info);
        }
        for (id, row) in gone {
            self.own.remove(&row.row);
            self.rows.borrow_mut().remove(&id);
        }
        self.empty.set_visible(self.rows.borrow().is_empty());
        for (row, list) in self.suggestions.iter().zip(SUGGESTIONS) {
            row.set_visible(state.lists.iter().all(|info| info.url != list.url));
        }
        for (group, (topic, _)) in self.suggested.iter().zip(Topic::ALL) {
            let mut rows = self.suggestions.iter().zip(SUGGESTIONS);
            group.set_visible(rows.any(|(row, list)| list.topic == topic && row.get_visible()));
        }
    }

    fn row(self: &Rc<Self>, info: &ListInfo) -> Rc<Row> {
        let row = adw::ExpanderRow::builder().use_markup(false).subtitle_lines(3).build();
        let problem = gtk::Image::builder()
            .icon_name("dialog-warning-symbolic")
            .css_classes(["warning"])
            .build();
        let enabled = gtk::Switch::builder()
            .valign(gtk::Align::Center)
            .tooltip_text(tr!("lists-enabled"))
            .build();
        enabled.update_property(&[gtk::accessible::Property::Label(&tr!("lists-enabled"))]);
        row.add_suffix(&problem);
        row.add_suffix(&enabled);
        let hours = ui::choice(&tr!("lists-interval"), ui::texts(&INTERVALS));
        let names = ui::choice(&tr!("lists-names"), ui::texts(&NAMES));
        let url = adw::ActionRow::builder()
            .use_markup(false)
            .title(tr!("lists-url"))
            .subtitle_selectable(true)
            .css_classes(["property"])
            .build();
        let update = ui::icon_button("view-refresh-symbolic", &tr!("lists-update"));
        url.add_suffix(&update);
        let delete = gtk::Button::builder()
            .label(tr!("lists-delete"))
            .halign(gtk::Align::End)
            .margin_top(8)
            .margin_bottom(8)
            .margin_start(12)
            .margin_end(12)
            .css_classes(["destructive-action"])
            .build();
        row.add_row(&url);
        row.add_row(&hours);
        row.add_row(&names);
        row.add_row(&gtk::ListBoxRow::builder().activatable(false).child(&delete).build());

        let row = Rc::new(Row {
            row,
            problem,
            enabled,
            hours,
            names,
            url,
            info: RefCell::new(info.clone()),
            updating: Cell::new(false),
        });
        let weak = Rc::downgrade(self);
        let own = Rc::downgrade(&row);
        let changed = move || {
            let Some((inner, row)) = weak.upgrade().zip(own.upgrade()) else { return };
            if !row.updating.get() {
                inner.save(&row);
            }
        };
        row.enabled.connect_active_notify(glib::clone!(
            #[strong]
            changed,
            move |_| changed()
        ));
        row.hours.connect_selected_notify(glib::clone!(
            #[strong]
            changed,
            move |_| changed()
        ));
        row.names.connect_selected_notify(move |_| changed());
        let (weak, id) = (Rc::downgrade(self), info.id);
        update.connect_clicked(glib::clone!(
            #[strong]
            weak,
            move |button| {
                let Some(inner) = weak.upgrade() else { return };
                button.set_sensitive(false);
                let button = button.clone();
                inner.backend.send(Request::UpdateList(id), move |reply| {
                    button.set_sensitive(true);
                    if let Err(problem) = reply {
                        ui::complain(button.upcast_ref(), &problem);
                    }
                });
            }
        ));
        delete.connect_clicked(move |_| {
            if let Some(inner) = weak.upgrade() {
                inner.delete(id);
            }
        });
        row
    }

    fn save(&self, row: &Rc<Row>) {
        let info = row.info.borrow().clone();
        let interval = row.hours.selected();
        let info = ListInfo {
            enabled: row.enabled.is_active(),
            hours: if interval == interval_of(info.hours) {
                info.hours
            } else {
                INTERVALS[interval as usize].0
            },
            names: NAMES[row.names.selected() as usize].0,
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
        let inner = self.clone();
        self.backend.send(Request::DeleteList(id), move |reply| {
            if let Err(problem) = reply {
                return ui::complain(inner.own.upcast_ref(), &problem);
            }
            let text = tr!("lists-deleted", name = isolated(&info.name));
            let Some(toast) = ui::toast(&inner.own, &text) else { return };
            toast.set_button_label(Some(&tr!("manage-undo")));
            let inner = Rc::downgrade(&inner);
            toast.connect_button_clicked(move |_| {
                if let Some(inner) = inner.upgrade() {
                    let info =
                        ListInfo { id: 0, size: 0, updated: 0, problem: None, ..info.clone() };
                    inner.backend.change(Request::SaveList(info), &inner.own);
                }
            });
        });
    }

    fn add(self: &Rc<Self>) {
        let url = adw::EntryRow::builder().title(tr!("lists-url")).build();
        url.set_input_purpose(gtk::InputPurpose::Url);
        let name = adw::EntryRow::builder().title(tr!("lists-name")).build();
        let names = ui::choice(&tr!("lists-names"), ui::texts(&NAMES));
        names.set_subtitle(&tr!("lists-names-about"));
        let hours = ui::choice(&tr!("lists-interval"), ui::texts(&INTERVALS));
        hours.set_selected(1);
        let group = ui::group("", Some(&tr!("lists-add-about")));
        group.add(&url);
        group.add(&name);
        group.add(&names);
        group.add(&hours);
        let (dialog, save, problem) = ui::form(&tr!("lists-add"), &tr!("manage-add"), &group);
        dialog.set_content_height(460);
        url.connect_changed(|url| url.remove_css_class("error"));
        let inner = self.clone();
        save.connect_clicked(glib::clone!(
            #[weak]
            dialog,
            move |save| {
                let address = match logic::check_list_url(&url.text(), &inner.state.borrow().lists)
                {
                    Ok(address) => address,
                    Err(text) => {
                        url.add_css_class("error");
                        url.grab_focus();
                        return ui::show_problem(&problem, &text);
                    }
                };
                let given = name.text().trim().to_owned();
                let info = ListInfo {
                    name: if given.is_empty() { logic::list_name(&address) } else { given },
                    url: address,
                    names: NAMES[names.selected() as usize].0,
                    hours: INTERVALS[hours.selected() as usize].0,
                    enabled: true,
                    ..ListInfo::default()
                };
                save.set_sensitive(false);
                let (save, problem) = (save.clone(), problem.clone());
                inner.backend.send(Request::SaveList(info), move |reply| {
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
        dialog.present(Some(&self.own));
    }
}

/// Its place in [`INTERVALS`]. For one that was written by hand: the next longer.
pub(crate) fn interval_of(hours: u32) -> u32 {
    if hours == 0 {
        return 3;
    }
    INTERVALS[..3].iter().position(|(known, _)| hours <= *known).unwrap_or(2) as u32
}

impl Row {
    fn update(&self, info: &ListInfo) {
        self.updating.set(true);
        self.row.set_title(&info.name);
        let updated = logic::updated_text(info, ui::now());
        let mut text = format!("{} · {updated}", tr!("list-size", count = info.size));
        if let Some(problem) = &info.problem {
            text = format!("{text}\n{}", tr!("list-problem", problem = isolated(problem)));
        }
        self.row.set_subtitle(&text);
        self.problem.set_visible(info.problem.is_some());
        self.enabled.set_active(info.enabled);
        self.hours.set_selected(interval_of(info.hours));
        let names = NAMES.iter().position(|(names, _)| *names == info.names);
        self.names.set_selected(names.unwrap_or(0) as u32);
        self.url.set_subtitle(&ltr(&info.url));
        self.info.replace(info.clone());
        self.updating.set(false);
    }
}
