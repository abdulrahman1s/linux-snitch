//! Encrypted DNS: who is asked, how that goes, and how fast.

mod log;
mod slot;
mod speed;

use crate::logic::{self, ltr};
use crate::{Backend, ui};
use adw::prelude::*;
use gtk::glib;
use slot::{Slot, fact};
use snitch_core::dns::{
    Choice, DnsReply, DnsRequest, DnsSettings, DnsStatus, MOST_SERVERS, milliseconds,
};
use snitch_core::net::host_name;
use snitch_core::protocol::{Reply, Request, State};
use snitch_core::{i18n, tr};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

/// As long as a login page needs.
const PAUSE: u32 = 5;

ui::view!(
    /// The servers for encrypted DNS and how they do.
    DnsView,
    "SnitchDnsView"
);

impl DnsView {
    /// Compares all providers.
    pub fn open_speed(&self) {
        speed::open(self.inner());
    }
    pub fn open_log(&self) {
        log::open(self.inner());
    }
}

pub struct Inner {
    backend: Backend,
    content: gtk::Box,
    on: adw::SwitchRow,
    average: gtk::Label,
    memory: adw::ActionRow,
    share: gtk::Label,
    slots: Vec<Slot>,
    apply: gtk::Button,
    revert: gtk::Button,
    local: adw::EntryRow,
    network: adw::ActionRow,
    pause: adw::ActionRow,
    pause_button: gtk::Button,
    log: adw::SwitchRow,
    /// What is shown, and not applied yet.
    draft: RefCell<DnsSettings>,
    state: RefCell<State>,
    status: RefCell<DnsStatus>,
    asking: Cell<bool>,
    updating: Cell<bool>,
}

/// What comes back from the resolver, or why not.
fn answer(reply: Result<Reply, String>) -> Result<DnsReply, String> {
    match reply? {
        Reply::Dns(reply) => match *reply {
            DnsReply::Error(problem) => Err(problem),
            reply => Ok(reply),
        },
        // Of what the service keeps itself.
        _ => Ok(DnsReply::Done),
    }
}

fn button(text: &str) -> gtk::Button {
    gtk::Button::builder().label(text).valign(gtk::Align::Center).build()
}

fn percent(part: u64, whole: u64) -> String {
    if whole == 0 {
        return tr!("dns-none-yet");
    }
    ltr(&format!("{:.0} %", 100.0 * part as f64 / whole as f64))
}

impl Inner {
    fn new(backend: &Backend) -> (gtk::Widget, Rc<Self>) {
        let content = gtk::Box::new(gtk::Orientation::Vertical, 26);

        let main = ui::group(&tr!("dns-title"), Some(&tr!("dns-about")));
        let on = adw::SwitchRow::builder().title(tr!("dns-on")).build();
        let (average_row, average) = fact(&tr!("dns-average"));
        average_row.set_subtitle(&tr!("dns-average-about"));
        let (memory, share) = fact(&tr!("dns-from-memory"));
        let test = adw::ActionRow::builder()
            .title(tr!("dns-speed-test"))
            .subtitle(tr!("dns-speed-test-about"))
            .build();
        let start = button(&tr!("dns-speed-start"));
        start.update_property(&[gtk::accessible::Property::Label(&tr!("dns-speed-test"))]);
        test.add_suffix(&start);
        main.add(&on);
        main.add(&average_row);
        main.add(&memory);
        main.add(&test);

        let servers = ui::group(&tr!("dns-servers"), Some(&tr!("dns-servers-about")));
        let (apply, revert) = (button(&tr!("dns-apply")), button(&tr!("dns-revert")));
        apply.add_css_class("suggested-action");
        let buttons = gtk::Box::builder().spacing(6).valign(gtk::Align::Center).build();
        buttons.append(&revert);
        buttons.append(&apply);
        servers.set_header_suffix(Some(&buttons));
        let slots: Vec<Slot> = (0..MOST_SERVERS).map(Slot::new).collect();
        slots.iter().for_each(|slot| servers.add(&slot.row));

        let network_group = ui::group(&tr!("dns-network"), Some(&tr!("dns-network-about")));
        let local = adw::EntryRow::builder().title(tr!("dns-local")).build();
        let network = adw::ActionRow::builder()
            .title(tr!("dns-network-servers"))
            .css_classes(["property"])
            .subtitle_selectable(true)
            .build();
        let pause = adw::ActionRow::builder()
            .title(tr!("dns-pause"))
            .subtitle(tr!("dns-pause-about"))
            .build();
        let pause_button = button("");
        pause.add_suffix(&pause_button);
        network_group.add(&local);
        network_group.add(&network);
        network_group.add(&pause);

        let log_group = ui::group(&tr!("dns-log"), None);
        let log =
            adw::SwitchRow::builder().title(tr!("dns-log")).subtitle(tr!("dns-log-about")).build();
        let show = adw::ActionRow::builder().title(tr!("dns-log-show")).activatable(true).build();
        let flush = adw::ActionRow::builder().title(tr!("dns-flush")).activatable(true).build();
        log_group.add(&log);
        log_group.add(&show);
        log_group.add(&flush);

        for group in [&main, &servers, &network_group, &log_group] {
            content.append(group);
        }
        let inner = Rc::new(Self {
            backend: backend.clone(),
            content,
            on,
            average,
            memory,
            share,
            slots,
            apply,
            revert,
            local,
            network,
            pause,
            pause_button,
            log,
            draft: RefCell::default(),
            state: RefCell::default(),
            status: RefCell::default(),
            asking: Cell::new(false),
            updating: Cell::new(false),
        });
        inner.signals();
        let click = |row: &adw::ActionRow, action: fn(&Rc<Self>)| {
            let weak = Rc::downgrade(&inner);
            row.connect_activated(move |_| {
                if let Some(inner) = weak.upgrade() {
                    action(&inner);
                }
            });
        };
        click(&show, log::open);
        click(&flush, |inner| {
            let done = inner.clone();
            inner.ask(DnsRequest::Flush, move |_| {
                ui::toast(&done.content, &tr!("dns-flushed"));
            });
        });
        let weak = Rc::downgrade(&inner);
        start.connect_clicked(move |_| {
            if let Some(inner) = weak.upgrade() {
                speed::open(&inner);
            }
        });
        (ui::page(&inner.content).upcast(), inner)
    }

    /// For as long as somebody looks at it, each second.
    fn follow(self: &Rc<Self>) {
        let weak = Rc::downgrade(self);
        self.content.connect_map(move |content| {
            let Some(inner) = weak.upgrade() else { return };
            inner.look();
            let (weak, content) = (weak.clone(), content.downgrade());
            glib::timeout_add_local(Duration::from_secs(1), move || {
                let shown = content.upgrade().filter(|content| content.is_mapped());
                let Some((inner, _)) = weak.upgrade().zip(shown) else {
                    return glib::ControlFlow::Break;
                };
                inner.look();
                glib::ControlFlow::Continue
            });
        });
    }

    fn look(self: &Rc<Self>) {
        if self.asking.replace(true) {
            return;
        }
        let inner = self.clone();
        self.backend.send(Request::Dns(DnsRequest::Status), move |reply| {
            inner.asking.set(false);
            if let Ok(DnsReply::Status(status)) = answer(reply) {
                inner.status.replace(*status);
                inner.show_status();
            }
        });
    }

    /// A failure is shown, and then what counts now.
    fn ask(self: &Rc<Self>, request: DnsRequest, done: impl FnOnce(DnsReply) + 'static) {
        let inner = self.clone();
        self.backend.send(Request::Dns(request), move |reply| match answer(reply) {
            Ok(reply) => {
                inner.look();
                done(reply);
            }
            Err(problem) => {
                ui::complain(inner.content.upcast_ref(), &problem);
                inner.show_status();
            }
        });
    }

    /// `false`: what was chosen does not make sense, which was said.
    fn save(self: &Rc<Self>, mut settings: DnsSettings) -> bool {
        if let Err(problem) = settings.check() {
            ui::complain(self.content.upcast_ref(), &format!("{problem:#}"));
            return false;
        }
        let inner = self.clone();
        self.draft.replace(settings.clone());
        self.backend.send(Request::Dns(DnsRequest::Set(settings)), move |reply| {
            // Not applied, such as without the password: what counts is the old choice.
            if let Err(problem) = answer(reply) {
                ui::complain(inner.content.upcast_ref(), &problem);
                inner.reset();
            }
            inner.look();
        });
        true
    }

    /// Takes this one, as the first server.
    fn use_first(self: &Rc<Self>, choice: Choice) {
        let mut settings = self.state.borrow().dns.clone();
        settings.servers.retain(|one| *one != choice);
        if settings.servers.len() == MOST_SERVERS {
            settings.servers.remove(0);
        }
        settings.servers.insert(0, choice);
        self.save(settings);
    }

    fn reset(self: &Rc<Self>) {
        let settings = self.state.borrow().dns.clone();
        self.show_settings(settings);
    }

    fn signals(self: &Rc<Self>) {
        self.follow();
        let weak = Rc::downgrade(self);
        let changed = move || weak.upgrade().filter(|inner| !inner.updating.get());
        self.on.connect_active_notify(glib::clone!(
            #[strong]
            changed,
            move |switch| {
                let Some(inner) = changed() else { return };
                if switch.is_active() {
                    inner.ask_turn_on();
                } else {
                    let off = DnsSettings { on: false, ..inner.state.borrow().dns.clone() };
                    inner.save(off);
                }
            }
        ));
        for (at, slot) in self.slots.iter().enumerate() {
            slot.connect_changed(glib::clone!(
                #[strong]
                changed,
                move || {
                    if let Some(inner) = changed() {
                        inner.choose(at);
                    }
                }
            ));
            slot.test.connect_clicked(glib::clone!(
                #[strong]
                changed,
                move |_| {
                    if let Some(inner) = changed() {
                        inner.test(at);
                    }
                }
            ));
        }
        self.local.connect_changed(glib::clone!(
            #[strong]
            changed,
            move |entry| {
                let Some(inner) = changed() else { return };
                entry.remove_css_class("error");
                inner.draft.borrow_mut().local = domains(&entry.text());
                inner.show_buttons();
            }
        ));
        self.local.connect_entry_activated(glib::clone!(
            #[strong]
            changed,
            move |_| {
                if let Some(inner) = changed() {
                    inner.apply();
                }
            }
        ));
        self.apply.connect_clicked(glib::clone!(
            #[strong]
            changed,
            move |_| {
                if let Some(inner) = changed() {
                    inner.apply();
                }
            }
        ));
        self.revert.connect_clicked(glib::clone!(
            #[strong]
            changed,
            move |_| {
                if let Some(inner) = changed() {
                    inner.reset();
                }
            }
        ));
        self.pause_button.connect_clicked(glib::clone!(
            #[strong]
            changed,
            move |_| {
                let Some(inner) = changed() else { return };
                let paused = inner.status.borrow().paused.is_some();
                inner.ask(DnsRequest::Pause(if paused { 0 } else { PAUSE }), |_| ());
            }
        ));
        self.log.connect_active_notify(move |switch| {
            if let Some(inner) = changed() {
                inner.ask(DnsRequest::SetLog(switch.is_active()), |_| ());
            }
        });
    }

    fn apply(self: &Rc<Self>) {
        for name in &self.draft.borrow().local {
            if host_name(name).is_none() {
                self.local.add_css_class("error");
            }
        }
        let settings = self.draft.borrow().clone();
        if self.save(settings) {
            self.show_buttons();
        }
    }

    /// Something in this slot is another one now.
    fn choose(self: &Rc<Self>, at: usize) {
        let mut draft = self.draft.borrow().clone();
        let choice = self.slots[at].choice(draft.servers.get(at));
        match choice {
            Some(choice) if at < draft.servers.len() => draft.servers[at] = choice,
            Some(choice) => draft.servers.push(choice),
            None => draft.servers.truncate(at),
        }
        self.show_settings(draft);
    }

    fn test(self: &Rc<Self>, at: usize) {
        let Some(choice) = self.draft.borrow().servers.get(at).cloned() else { return };
        let inner = self.clone();
        self.slots[at].set_testing(true);
        self.backend.send(Request::Dns(DnsRequest::Test(choice)), move |reply| {
            let slot = &inner.slots[at];
            slot.set_testing(false);
            let problem = match answer(reply) {
                Ok(DnsReply::Test(test)) => match test.problem {
                    Some(problem) => problem,
                    None => {
                        let (cold, warm) = (milliseconds(test.cold), milliseconds(test.warm));
                        return slot.set_result(&tr!("dns-test-good", cold = cold, warm = warm));
                    }
                },
                Ok(_) => return,
                Err(problem) => i18n::text(&problem),
            };
            slot.set_result(&tr!("dns-test-bad", problem = logic::isolated(&problem)));
        });
    }

    /// Says first what changes in this computer.
    fn ask_turn_on(self: &Rc<Self>) {
        let mut settings = self.draft.borrow().clone();
        settings.on = true;
        let mut about =
            tr!("dns-on-about", change = i18n::text(self.status.borrow().manager.key()));
        if !settings.encrypted() {
            about = format!("{}\n\n{about}", tr!("dns-on-plain"));
        }
        let dialog = adw::AlertDialog::new(Some(&tr!("dns-on-question")), Some(&about));
        dialog.add_response("cancel", &tr!("manage-cancel"));
        dialog.add_response("on", &tr!("dns-turn-on"));
        dialog.set_response_appearance("on", adw::ResponseAppearance::Suggested);
        dialog.set_default_response(Some("on"));
        dialog.set_close_response("cancel");
        let inner = self.clone();
        dialog.connect_response(None, move |_, answer| {
            if answer != "on" || !inner.save(settings.clone()) {
                inner.updating.set(true);
                inner.on.set_active(false);
                inner.updating.set(false);
            }
        });
        dialog.present(Some(&self.content));
    }

    fn set_state(self: &Rc<Self>, state: &State) {
        let before = self.state.replace(state.clone());
        // Not under the hands of the user.
        let untouched = *self.draft.borrow() == suggested(&before.dns);
        if untouched || before.dns != state.dns {
            self.show_settings(state.dns.clone());
        }
    }

    fn show_settings(self: &Rc<Self>, settings: DnsSettings) {
        self.updating.set(true);
        let settings = suggested(&settings);
        self.on.set_active(self.state.borrow().dns.on);
        for (at, slot) in self.slots.iter().enumerate() {
            slot.show(settings.servers.get(at));
        }
        if domains(&self.local.text()) != settings.local {
            self.local.set_text(&settings.local.join(", "));
        }
        self.draft.replace(settings);
        self.updating.set(false);
        self.show_buttons();
        self.show_status();
    }

    fn show_buttons(&self) {
        let draft = self.draft.borrow();
        let now = suggested(&self.state.borrow().dns);
        let other = draft.servers != now.servers || draft.local != now.local;
        self.apply.set_visible(other);
        self.revert.set_visible(other);
    }

    fn show_status(&self) {
        self.updating.set(true);
        let (status, state) = (self.status.borrow(), self.state.borrow());
        let works = state.dns.on && status.running;
        self.on.set_subtitle(&match (state.dns.on, status.paused) {
            (false, _) => i18n::text(status.manager.key()),
            (true, Some(until)) => tr!("dns-pause-until", time = clock(until)),
            (true, None) if !status.running => tr!("problem-dns-stopped"),
            (true, None) => String::new(),
        });
        let none = || tr!("dns-none-yet");
        let asked = works && status.questions > 0;
        self.average.set_text(&if asked { milliseconds(status.average) } else { none() });
        let share = percent(status.cached, status.questions);
        self.share.set_text(&if asked { share } else { none() });
        let (cached, count) = (status.cached, status.questions);
        let about = tr!("dns-from-memory-about", cached = cached, count = count);
        self.memory.set_subtitle(&if asked { about } else { String::new() });
        let draft = self.draft.borrow();
        for (at, slot) in self.slots.iter().enumerate() {
            // It says nothing about one that is not applied yet.
            let same = draft.servers.get(at) == state.dns.servers.get(at);
            slot.show_status(status.servers.get(at).filter(|_| works && same));
        }
        self.network.set_subtitle(&ltr(&status.network.join(", ")));
        self.network.set_visible(works && !status.network.is_empty());
        self.pause.set_sensitive(works);
        let paused = status.paused.is_some();
        let text = if paused { tr!("dns-pause-end") } else { tr!("dns-pause-start") };
        self.pause_button.set_label(&text);
        self.log.set_sensitive(works);
        self.log.set_active(works && status.log.is_some());
        self.updating.set(false);
    }
}

/// With servers to start from, if nobody chose any.
fn suggested(settings: &DnsSettings) -> DnsSettings {
    let mut settings = settings.clone();
    if settings.servers.is_empty() {
        settings.servers = DnsSettings::suggested().servers;
    }
    settings
}

fn domains(text: &str) -> Vec<String> {
    let words = text.split([',', ' ', '،']).filter(|word| !word.is_empty());
    words.map(str::to_owned).collect()
}

fn clock(time: i64) -> String {
    let time = glib::DateTime::from_unix_local(time);
    time.and_then(|time| time.format("%H:%M")).map(Into::into).unwrap_or_default()
}
