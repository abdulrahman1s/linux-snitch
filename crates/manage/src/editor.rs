//! The form for one rule.

use crate::logic::{self, ServerKind, Users, isolated};
use crate::{Backend, ui};
use adw::prelude::*;
use gtk::glib;
use snitch_core::net::{Direction, Protocol};
use snitch_core::protocol::{Entry, Reply, Request, State};
use snitch_core::rules::{Action, Lifetime, Rule};
use snitch_core::{i18n, tr};
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;

const ACTIONS: [(Action, &str); 3] =
    [(Action::Allow, "manage-allow"), (Action::Deny, "manage-deny"), (Action::Ask, "manage-ask")];
const DIRECTIONS: [(Option<Direction>, &str); 3] = [
    (None, "editor-both-directions"),
    (Some(Direction::Out), "manage-outgoing"),
    (Some(Direction::In), "manage-incoming"),
];
const PROTOCOLS: [(Option<Protocol>, &str); 5] = [
    (None, "editor-any-protocol"),
    (Some(Protocol::Tcp), "TCP"),
    (Some(Protocol::Udp), "UDP"),
    (Some(Protocol::Icmp), "ICMP"),
    (Some(Protocol::Other), "manage-protocol-other"),
];

#[derive(Clone)]
enum Time {
    /// What the rule has.
    Keep,
    Forever,
    Seconds(i64),
    Restart,
}

/// An app that a rule can be about, with its program files.
#[derive(Clone, Default)]
pub struct Known {
    pub id: Option<String>,
    pub name: String,
    processes: BTreeSet<String>,
}

struct Form {
    rule: Rule,
    action: adw::ComboRow,
    app: adw::ComboRow,
    process: adw::ComboRow,
    direction: adw::ComboRow,
    server: adw::ComboRow,
    servers: adw::EntryRow,
    protocol: adw::ComboRow,
    ports: adw::EntryRow,
    user: adw::EntryRow,
    profile: adw::ComboRow,
    time: adw::ComboRow,
    priority: adw::SwitchRow,
    enabled: adw::SwitchRow,
    notes: adw::EntryRow,
    apps: RefCell<Vec<Known>>,
    processes: RefCell<Vec<Option<String>>>,
    profiles: Vec<Option<String>>,
    times: Vec<Time>,
    users: Users,
}

pub fn open(
    near: &impl IsA<gtk::Widget>,
    backend: &Backend,
    rule: &Rule,
    state: &State,
    users: &Users,
) {
    let form = Rc::new(Form::new(rule, state, users));
    let content = form.content();
    let title = i18n::text(if rule.id == 0 { "editor-new" } else { "editor-edit" });
    let (dialog, save, problem) = ui::form(&title, &tr!("manage-save"), &content);
    dialog.set_content_height(720);
    form.fill(rule);
    form.set_apps(known(rule, state, &[]));

    form.server.connect_selected_notify(glib::clone!(
        #[weak]
        form,
        move |_| form.update_servers()
    ));
    form.app.connect_selected_notify(glib::clone!(
        #[weak]
        form,
        move |_| form.update_processes()
    ));
    for entry in [&form.servers, &form.ports, &form.user] {
        entry.connect_changed(|entry| entry.remove_css_class("error"));
    }
    // The apps that were seen come a moment later.
    backend.send(
        Request::Entries,
        glib::clone!(
            #[weak]
            form,
            #[strong]
            rule,
            #[strong]
            state,
            move |reply| {
                if let Ok(Reply::Entries(entries)) = reply {
                    form.set_apps(known(&rule, &state, &entries));
                }
            }
        ),
    );

    let (backend, rules) = (backend.clone(), state.rules.clone());
    let opened = rule.clone();
    save.connect_clicked(glib::clone!(
        #[weak]
        dialog,
        move |save| {
            let rule = match form.rule(ui::now()) {
                Ok(rule) => rule,
                Err((entry, text)) => {
                    entry.add_css_class("error");
                    entry.grab_focus();
                    return ui::show_problem(&problem, &text);
                }
            };
            if rule == opened && rule.id != 0 {
                dialog.close();
                return;
            }
            if let Some(other) = logic::duplicate(&rule, &rules) {
                let action = logic::action_text(other.action);
                return ui::show_problem(&problem, &tr!("editor-error-twice", action = action));
            }
            save.set_sensitive(false);
            backend.send(
                Request::SaveRule(Box::new(rule)),
                glib::clone!(
                    #[weak]
                    save,
                    #[weak]
                    dialog,
                    #[weak]
                    problem,
                    move |reply| {
                        save.set_sensitive(true);
                        match reply {
                            Ok(_) => drop(dialog.close()),
                            Err(text) => ui::show_problem(
                                &problem,
                                &tr!("manage-failed", problem = isolated(&text)),
                            ),
                        }
                    }
                ),
            );
        }
    ));
    dialog.present(Some(near));
}

/// The apps of the history and of the rules, by name. The first is none in particular.
pub fn known(rule: &Rule, state: &State, entries: &[Entry]) -> Vec<Known> {
    let mut apps: Vec<Known> = Vec::new();
    let mut add = |id: &str, name: String, process: Option<&String>| {
        let at = apps.iter().position(|app| app.id.as_deref() == Some(id)).unwrap_or_else(|| {
            apps.push(Known { id: Some(id.to_owned()), name, processes: BTreeSet::new() });
            apps.len() - 1
        });
        apps[at].processes.extend(process.filter(|process| !process.is_empty()).cloned());
    };
    for entry in entries {
        add(&entry.app.id, entry.app.name.clone(), Some(&entry.process));
    }
    for rule in state.rules.iter().chain([rule]) {
        if let Some(id) = &rule.app {
            add(id, logic::app_text(rule), rule.process.as_ref());
        }
    }
    apps.sort_by_key(|app| (app.name.to_lowercase(), app.id.clone()));
    let any = Known {
        name: tr!("manage-any-app"),
        processes: rule.process.iter().cloned().collect(),
        id: None,
    };
    apps.insert(0, any);
    apps
}

impl Form {
    fn new(rule: &Rule, state: &State, users: &Users) -> Self {
        let entry =
            |key: &str| adw::EntryRow::builder().title(i18n::text(key)).use_markup(false).build();
        let switch = |key: &str, about: &str| {
            adw::SwitchRow::builder()
                .title(i18n::text(key))
                .subtitle(i18n::text(about))
                .use_markup(false)
                .build()
        };
        let mut profiles = vec![None];
        profiles.extend(state.profiles.iter().map(|profile| Some(profile.name.clone())));
        if rule.profile.is_some() && !profiles.contains(&rule.profile) {
            profiles.push(rule.profile.clone());
        }
        let mut times = vec![
            (Time::Forever, tr!("duration-forever")),
            (Time::Seconds(3600), tr!("duration-hour")),
            (Time::Seconds(86400), tr!("duration-day")),
            (Time::Seconds(7 * 86400), tr!("duration-week")),
            (Time::Restart, tr!("duration-restart")),
        ];
        if let Some(text) = logic::lifetime_text(&rule.lifetime, ui::now()) {
            times.insert(0, (Time::Keep, text));
        }
        let (times, time_texts): (Vec<_>, Vec<_>) = times.into_iter().unzip();
        let app = ui::choice(&tr!("editor-app"), []);
        app.set_enable_search(true);
        app.set_expression(Some(gtk::PropertyExpression::new(
            gtk::StringObject::static_type(),
            gtk::Expression::NONE,
            "string",
        )));
        Self {
            rule: rule.clone(),
            action: ui::choice(&tr!("editor-action"), ui::texts(&ACTIONS)),
            app,
            process: ui::choice(&tr!("editor-process"), []),
            direction: ui::choice(&tr!("editor-direction"), ui::texts(&DIRECTIONS)),
            server: ui::choice(&tr!("editor-server"), ui::texts(&ServerKind::ALL)),
            servers: entry("editor-domains"),
            protocol: ui::choice(&tr!("editor-protocol"), ui::texts(&PROTOCOLS)),
            ports: entry("editor-ports"),
            user: entry("editor-user"),
            profile: ui::choice(
                &tr!("editor-profile"),
                profiles.iter().map(|p| p.clone().unwrap_or_else(|| tr!("editor-all-profiles"))),
            ),
            time: ui::choice(&tr!("editor-time"), time_texts),
            priority: switch("editor-priority", "editor-priority-about"),
            enabled: switch("rules-enabled", "editor-enabled-about"),
            notes: entry("editor-notes"),
            apps: RefCell::default(),
            processes: RefCell::default(),
            profiles,
            times,
            users: users.clone(),
        }
    }

    fn content(&self) -> gtk::Box {
        let content = gtk::Box::new(gtk::Orientation::Vertical, 22);
        let groups: [(&str, Vec<&gtk::Widget>); 3] = [
            ("", vec![self.action.upcast_ref(), self.app.upcast_ref(), self.process.upcast_ref()]),
            (
                "editor-connections",
                vec![
                    self.direction.upcast_ref(),
                    self.server.upcast_ref(),
                    self.servers.upcast_ref(),
                    self.protocol.upcast_ref(),
                    self.ports.upcast_ref(),
                    self.user.upcast_ref(),
                ],
            ),
            (
                "editor-validity",
                vec![
                    self.time.upcast_ref(),
                    self.profile.upcast_ref(),
                    self.priority.upcast_ref(),
                    self.enabled.upcast_ref(),
                    self.notes.upcast_ref(),
                ],
            ),
        ];
        for (title, rows) in groups {
            let title = if title.is_empty() { String::new() } else { i18n::text(title) };
            let group = ui::group(&title, None);
            rows.into_iter().for_each(|row| group.add(row));
            content.append(&group);
        }
        content
    }

    fn fill(&self, rule: &Rule) {
        fn select<T: PartialEq>(row: &adw::ComboRow, all: &[(T, &str)], value: &T) {
            row.set_selected(all.iter().position(|(known, _)| known == value).unwrap_or(0) as u32);
        }
        select(&self.action, &ACTIONS, &rule.action);
        select(&self.direction, &DIRECTIONS, &rule.direction);
        select(&self.server, &ServerKind::ALL, &ServerKind::of(&rule.remote));
        select(&self.protocol, &PROTOCOLS, &rule.protocol);
        self.servers.set_text(&logic::servers_input(&rule.remote));
        self.ports.set_text(&logic::ports_text(rule.ports).unwrap_or_default());
        self.user.set_text(&rule.user.map(|id| self.users.name(id)).unwrap_or_default());
        let profile = self.profiles.iter().position(|profile| *profile == rule.profile);
        self.profile.set_selected(profile.unwrap_or(0) as u32);
        self.priority.set_active(rule.priority);
        self.enabled.set_active(rule.enabled);
        self.notes.set_text(&rule.notes);
        self.update_servers();
    }

    /// The choice stays what it is, or what the rule says at first.
    fn set_apps(&self, apps: Vec<Known>) {
        let first = self.apps.borrow().is_empty();
        let chosen = if first { self.rule.app.clone() } else { self.app_chosen() };
        let process = if first { self.rule.process.clone() } else { self.process_chosen() };
        let names = apps.iter().map(|app| app.name.clone()).collect::<Vec<_>>();
        let at = apps.iter().position(|app| app.id == chosen).unwrap_or(0);
        self.apps.replace(apps);
        ui::set_choices(&self.app, names);
        self.app.set_selected(at as u32);
        self.update_processes();
        self.choose_process(process);
    }

    fn app_chosen(&self) -> Option<String> {
        self.apps.borrow().get(self.app.selected() as usize)?.id.clone()
    }

    fn process_chosen(&self) -> Option<String> {
        self.processes.borrow().get(self.process.selected() as usize)?.clone()
    }

    fn choose_process(&self, process: Option<String>) {
        let at = self.processes.borrow().iter().position(|known| *known == process);
        self.process.set_selected(at.unwrap_or(0) as u32);
    }

    fn update_processes(&self) {
        let Some(app) = self.apps.borrow().get(self.app.selected() as usize).cloned() else {
            return;
        };
        let processes: Vec<_> =
            [None].into_iter().chain(app.processes.into_iter().map(Some)).collect();
        self.process.set_visible(processes.len() > 1);
        let texts = processes.iter().map(|process| {
            process.as_deref().map_or_else(|| tr!("editor-any-process"), logic::ltr)
        });
        ui::set_choices(&self.process, texts.collect::<Vec<_>>());
        self.processes.replace(processes);
    }

    fn server_kind(&self) -> ServerKind {
        ServerKind::ALL[self.server.selected() as usize].0
    }

    fn update_servers(&self) {
        let kind = self.server_kind();
        self.servers.set_visible(kind.has_list());
        self.servers.set_title(&i18n::text(match kind {
            ServerKind::Addresses => "editor-addresses",
            ServerKind::Hosts => "editor-hosts",
            _ => "editor-domains",
        }));
        self.servers.remove_css_class("error");
    }

    /// The rule as the form has it, or the first entry that is wrong.
    fn rule(&self, now: i64) -> Result<Rule, (adw::EntryRow, String)> {
        let at = |entry: &adw::EntryRow| {
            let entry = entry.clone();
            move |text| (entry, text)
        };
        let protocol = PROTOCOLS[self.protocol.selected() as usize].0;
        let apps = self.apps.borrow();
        let app = apps.get(self.app.selected() as usize).cloned().unwrap_or_default();
        Ok(Rule {
            action: ACTIONS[self.action.selected() as usize].0,
            direction: DIRECTIONS[self.direction.selected() as usize].0,
            app_name: app.id.is_some().then_some(app.name),
            app: app.id,
            process: self.process_chosen(),
            remote: logic::parse_servers(self.server_kind(), &self.servers.text())
                .map_err(at(&self.servers))?,
            protocol,
            ports: logic::parse_ports(&self.ports.text(), protocol).map_err(at(&self.ports))?,
            user: self.users.find(&self.user.text()).map_err(at(&self.user))?,
            profile: self.profiles[self.profile.selected() as usize].clone(),
            lifetime: match self.times[self.time.selected() as usize] {
                Time::Keep => self.rule.lifetime.clone(),
                Time::Forever => Lifetime::Forever,
                Time::Seconds(seconds) => Lifetime::Until(now + seconds),
                Time::Restart => Lifetime::Boot(boot()),
            },
            priority: self.priority.is_active(),
            enabled: self.enabled.is_active(),
            notes: self.notes.text().trim().to_owned(),
            ..self.rule.clone()
        })
    }
}

/// The name that the kernel gave this start of the computer.
fn boot() -> String {
    let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id");
    id.unwrap_or_default().trim().to_owned()
}
