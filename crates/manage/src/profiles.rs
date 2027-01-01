//! Profiles: rules for some places or times.

use crate::logic::{self, isolated, ltr};
use crate::{Backend, ui};
use adw::prelude::*;
use gtk::glib;
use snitch_core::protocol::{Mode, Network, Profile, Request, State};
use snitch_core::{i18n, tr};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

ui::view!(
    /// The profiles, which one is active, and for which networks they are.
    ProfilesView,
    "SnitchProfilesView"
);

struct Row {
    row: adw::ExpanderRow,
    active: gtk::CheckButton,
    name: adw::EntryRow,
    mode: adw::ComboRow,
    networks: RefCell<Vec<(Network, adw::SwitchRow)>>,
    /// The row after the networks.
    delete: gtk::ListBoxRow,
    profile: RefCell<Profile>,
    updating: Cell<bool>,
}

pub struct Inner {
    backend: Backend,
    group: adw::PreferencesGroup,
    none: gtk::CheckButton,
    rows: RefCell<Vec<Rc<Row>>>,
    state: RefCell<State>,
    updating: Cell<bool>,
}

fn mode_texts() -> Vec<String> {
    let modes = Mode::ALL.iter().map(|mode| i18n::text(mode.key()));
    [tr!("profiles-usual-mode")].into_iter().chain(modes).collect()
}

impl Inner {
    fn new(backend: &Backend) -> (gtk::Widget, Rc<Self>) {
        let group = ui::group(&tr!("profiles-title"), Some(&tr!("profiles-about")));
        let add = gtk::Button::builder()
            .label(tr!("profiles-add"))
            .valign(gtk::Align::Center)
            .css_classes(["flat"])
            .build();
        group.set_header_suffix(Some(&add));
        let none = gtk::CheckButton::builder().valign(gtk::Align::Center).build();
        let none_row = adw::ActionRow::builder()
            .title(tr!("profiles-no-profile"))
            .subtitle(tr!("profiles-no-profile-about"))
            .activatable_widget(&none)
            .build();
        none_row.add_prefix(&none);
        group.add(&none_row);

        let inner = Rc::new(Self {
            backend: backend.clone(),
            group,
            none,
            rows: RefCell::default(),
            state: RefCell::default(),
            updating: Cell::new(false),
        });
        let weak = Rc::downgrade(&inner);
        inner.none.connect_toggled(glib::clone!(
            #[strong]
            weak,
            move |button| {
                if let Some(inner) = weak.upgrade().filter(|_| button.is_active()) {
                    inner.activate(None);
                }
            }
        ));
        add.connect_clicked(move |_| {
            if let Some(inner) = weak.upgrade() {
                inner.add();
            }
        });
        (ui::page(&inner.group).upcast(), inner)
    }

    fn activate(self: &Rc<Self>, profile: Option<String>) {
        if self.updating.get() || self.state.borrow().profile == profile {
            return;
        }
        let inner = self.clone();
        self.backend.send(Request::SetProfile(profile), move |reply| {
            if let Err(problem) = reply {
                ui::complain(inner.group.upcast_ref(), &problem);
                let state = inner.state.borrow().clone();
                inner.set_state(&state);
            }
        });
    }

    fn set_state(self: &Rc<Self>, state: &State) {
        self.state.replace(state.clone());
        self.updating.set(true);
        // A profile has no number, so a new name is a new row: fine, as it is rare.
        let names: Vec<&String> = state.profiles.iter().map(|profile| &profile.name).collect();
        self.rows.borrow_mut().retain(|row| {
            let stays = names.contains(&&row.profile.borrow().name);
            if !stays {
                self.group.remove(&row.row);
            }
            stays
        });
        let networks = logic::networks(state.network.as_ref(), &state.profiles);
        for profile in &state.profiles {
            let known = self
                .rows
                .borrow()
                .iter()
                .find(|r| r.profile.borrow().name == profile.name)
                .cloned();
            let row = known.unwrap_or_else(|| {
                let row = self.row(profile);
                self.group.add(&row.row);
                self.rows.borrow_mut().push(row.clone());
                row
            });
            self.update(&row, profile, state, &networks);
        }
        self.none.set_active(state.profile.is_none());
        self.updating.set(false);
    }

    fn row(self: &Rc<Self>, profile: &Profile) -> Rc<Row> {
        let row = adw::ExpanderRow::builder().use_markup(false).build();
        let active = gtk::CheckButton::builder()
            .group(&self.none)
            .valign(gtk::Align::Center)
            .tooltip_text(tr!("profiles-activate"))
            .build();
        active.update_property(&[gtk::accessible::Property::Label(&tr!("profiles-activate"))]);
        row.add_prefix(&active);
        let name = adw::EntryRow::builder()
            .title(tr!("profiles-name"))
            .text(&profile.name)
            .show_apply_button(true)
            .build();
        let mode = ui::choice(&tr!("profiles-mode"), mode_texts());
        let button = gtk::Button::builder()
            .label(tr!("profiles-delete"))
            .halign(gtk::Align::End)
            .margin_top(8)
            .margin_bottom(8)
            .margin_start(12)
            .margin_end(12)
            .css_classes(["destructive-action"])
            .build();
        let delete = gtk::ListBoxRow::builder().activatable(false).child(&button).build();
        row.add_row(&name);
        row.add_row(&mode);
        row.add_row(&delete);
        let row = Rc::new(Row {
            row,
            active,
            name,
            mode,
            networks: RefCell::default(),
            delete,
            profile: RefCell::new(profile.clone()),
            updating: Cell::new(false),
        });

        let (weak, own) = (Rc::downgrade(self), Rc::downgrade(&row));
        let both = move || weak.upgrade().zip(own.upgrade());
        row.active.connect_toggled(glib::clone!(
            #[strong]
            both,
            move |button| {
                if let Some((inner, row)) = both().filter(|_| button.is_active()) {
                    inner.activate(Some(row.profile.borrow().name.clone()));
                }
            }
        ));
        row.name.connect_apply(glib::clone!(
            #[strong]
            both,
            move |entry| {
                let Some((inner, row)) = both() else { return };
                let old = row.profile.borrow().name.clone();
                let others = inner.state.borrow().profiles.clone();
                match logic::check_profile(&entry.text(), Some(&old), &others) {
                    Ok(name) if name == old => entry.set_text(&old),
                    Ok(name) => inner.save(&row, Profile { name, ..row.profile.borrow().clone() }),
                    Err(problem) => {
                        entry.add_css_class("error");
                        ui::toast(entry, &problem);
                    }
                }
            }
        ));
        row.name.connect_changed(|entry| entry.remove_css_class("error"));
        row.mode.connect_selected_notify(glib::clone!(
            #[strong]
            both,
            move |choice| {
                let Some((inner, row)) = both().filter(|(_, row)| !row.updating.get()) else {
                    return;
                };
                let mode = (choice.selected() as usize).checked_sub(1).map(|at| Mode::ALL[at]);
                inner.save(&row, Profile { mode, ..row.profile.borrow().clone() });
            }
        ));
        button.connect_clicked(move |_| {
            if let Some((inner, row)) = both() {
                inner.ask_delete(&row.profile.borrow().name);
            }
        });
        row
    }

    fn update(self: &Rc<Self>, row: &Rc<Row>, profile: &Profile, state: &State, all: &[Network]) {
        row.updating.set(true);
        let active = state.profile.as_ref() == Some(&profile.name);
        row.row.set_title(&profile.name);
        let rules =
            state.rules.iter().filter(|r| r.profile.as_ref() == Some(&profile.name)).count();
        let mut parts = vec![tr!("profiles-rules", count = rules)];
        parts.extend(profile.mode.map(|mode| i18n::text(mode.key())));
        parts.extend(profile.networks.iter().map(|network| isolated(&network.name)));
        row.row.set_subtitle(&logic::line(parts));
        row.active.set_active(active);
        if row.profile.borrow().name != profile.name || row.name.text().is_empty() {
            row.name.set_text(&profile.name);
        }
        let mode = profile.mode.and_then(|mode| Mode::ALL.iter().position(|known| *known == mode));
        row.mode.set_selected(mode.map_or(0, |at| at as u32 + 1));

        let same = {
            let shown = row.networks.borrow();
            shown.len() == all.len() && shown.iter().zip(all).all(|((a, _), b)| a == b)
        };
        if !same {
            for (_, switch) in row.networks.take() {
                row.row.remove(&switch);
            }
            // The last row stays the last.
            row.row.remove(&row.delete);
            let switches = all.iter().map(|network| {
                let switch = self.network_row(row, network);
                row.row.add_row(&switch);
                (network.clone(), switch)
            });
            row.networks.replace(switches.collect());
            row.row.add_row(&row.delete);
        }
        for (network, switch) in row.networks.borrow().iter() {
            let here = state.network.as_ref().is_some_and(|now| now.id == network.id);
            switch.set_subtitle(&if here { tr!("profiles-network-now") } else { ltr(&network.id) });
            switch.set_active(profile.networks.iter().any(|known| known.id == network.id));
        }
        row.profile.replace(profile.clone());
        row.updating.set(false);
    }

    fn network_row(self: &Rc<Self>, row: &Rc<Row>, network: &Network) -> adw::SwitchRow {
        let switch = adw::SwitchRow::builder()
            .use_markup(false)
            .title(tr!("profiles-network", name = isolated(&network.name)))
            .build();
        let (weak, own, network) = (Rc::downgrade(self), Rc::downgrade(row), network.clone());
        switch.connect_active_notify(move |switch| {
            let Some((inner, row)) = weak.upgrade().zip(own.upgrade()) else { return };
            if row.updating.get() {
                return;
            }
            let mut profile = row.profile.borrow().clone();
            profile.networks.retain(|known| known.id != network.id);
            if switch.is_active() {
                profile.networks.push(network.clone());
                // A network can switch to one profile only.
                let others = inner.state.borrow().profiles.clone();
                for mut other in others {
                    let before = other.networks.len();
                    other.networks.retain(|known| known.id != network.id);
                    if other.name != profile.name && other.networks.len() != before {
                        let old = Some(other.name.clone());
                        let request = Request::SaveProfile { old, profile: other };
                        inner.backend.change(request, &inner.group);
                    }
                }
            }
            inner.save(&row, profile);
        });
        switch
    }

    fn save(self: &Rc<Self>, row: &Rc<Row>, profile: Profile) {
        let old = Some(row.profile.borrow().name.clone());
        let inner = self.clone();
        self.backend.send(Request::SaveProfile { old, profile }, move |reply| {
            if let Err(problem) = reply {
                ui::complain(inner.group.upcast_ref(), &problem);
                let state = inner.state.borrow().clone();
                inner.set_state(&state);
            }
        });
    }

    fn add(self: &Rc<Self>) {
        let name =
            adw::EntryRow::builder().title(tr!("profiles-name")).activates_default(true).build();
        let mode = ui::choice(&tr!("profiles-mode"), mode_texts());
        let group = ui::group("", None);
        group.add(&name);
        group.add(&mode);
        let (dialog, save, problem) = ui::form(&tr!("profiles-add"), &tr!("manage-add"), &group);
        dialog.set_content_height(280);
        dialog.set_default_widget(Some(&save));
        dialog.set_focus(Some(&name));
        name.connect_changed(|name| name.remove_css_class("error"));
        let inner = self.clone();
        save.connect_clicked(glib::clone!(
            #[weak]
            dialog,
            move |_| {
                let profiles = inner.state.borrow().profiles.clone();
                let profile = match logic::check_profile(&name.text(), None, &profiles) {
                    Ok(name) => Profile {
                        name,
                        mode: (mode.selected() as usize).checked_sub(1).map(|at| Mode::ALL[at]),
                        networks: Vec::new(),
                    },
                    Err(text) => {
                        name.add_css_class("error");
                        return ui::show_problem(&problem, &text);
                    }
                };
                let problem = problem.clone();
                let request = Request::SaveProfile { old: None, profile };
                inner.backend.send(request, move |reply| match reply {
                    Ok(_) => drop(dialog.close()),
                    Err(text) => {
                        let text = tr!("manage-failed", problem = isolated(&text));
                        ui::show_problem(&problem, &text);
                    }
                });
            }
        ));
        dialog.present(Some(&self.group));
    }

    fn ask_delete(self: &Rc<Self>, name: &str) {
        let rules = {
            let state = self.state.borrow();
            let own = state.rules.iter().filter(|rule| rule.profile.as_deref() == Some(name));
            own.filter(|rule| rule.editable()).count()
        };
        let about = tr!("profiles-delete-about", count = rules);
        let dialog = adw::AlertDialog::new(
            Some(&tr!("profiles-delete-question", name = isolated(name))),
            Some(&about),
        );
        dialog.add_response("cancel", &tr!("manage-cancel"));
        dialog.add_response("delete", &tr!("manage-delete"));
        dialog.set_response_appearance("delete", adw::ResponseAppearance::Destructive);
        dialog.set_default_response(Some("cancel"));
        dialog.set_close_response("cancel");
        let (inner, name) = (self.clone(), name.to_owned());
        dialog.connect_response(Some("delete"), move |_, _| {
            // The service deletes its rules, too.
            inner.backend.change(Request::DeleteProfile(name.clone()), &inner.group);
        });
        dialog.present(Some(&self.group));
    }
}
