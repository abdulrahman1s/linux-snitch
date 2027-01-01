//! What the page of rules says about rules that could go: a line above the list, and a
//! window with the reasons.

use crate::logic::{self, Users, isolated, line};
use crate::{Backend, ui};
use adw::prelude::*;
use gtk::{gio, glib};
use snitch_core::protocol::{Request, State};
use snitch_core::rules::Rule;
use snitch_core::tidy::{self, Finding, Reason};
use snitch_core::tr;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

/// More rows would take long to show. The others come when these are gone.
const MOST_ROWS: usize = 100;

pub struct Tidy {
    backend: Backend,
    users: Users,
    /// The line above the list. Hidden while there is nothing to say.
    pub bar: gtk::ListBox,
    row: adw::ActionRow,
    dialog: RefCell<Option<adw::Dialog>>,
    content: gtk::Box,
    state: RefCell<State>,
    found: RefCell<Vec<Finding>>,
    /// Counts the states, as an answer about an older one is of no use.
    turn: Cell<u64>,
}

/// Rules that are being removed, one after the other.
struct Removal {
    waiting: Vec<u64>,
    gone: Vec<Rule>,
}

impl Tidy {
    pub fn new(backend: &Backend) -> Rc<Self> {
        let row = adw::ActionRow::builder().use_markup(false).activatable(true).build();
        row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
        let bar = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(["boxed-list", "snitch-tidy"])
            .visible(false)
            .build();
        bar.append(&row);
        let tidy = Rc::new(Self {
            backend: backend.clone(),
            users: Users::read(),
            bar,
            row,
            dialog: RefCell::default(),
            content: gtk::Box::new(gtk::Orientation::Vertical, 24),
            state: RefCell::default(),
            found: RefCell::default(),
            turn: Cell::default(),
        });
        let weak = Rc::downgrade(&tidy);
        tidy.row.connect_activated(move |_| {
            if let Some(tidy) = weak.upgrade() {
                tidy.open();
            }
        });
        tidy
    }

    /// Looks for them in another thread, as there may be many rules.
    pub fn set_state(self: &Rc<Self>, state: &State) {
        self.state.replace(state.clone());
        self.turn.set(self.turn.get() + 1);
        let (turn, state, weak) = (self.turn.get(), state.clone(), Rc::downgrade(self));
        glib::spawn_future_local(async move {
            let found = gio::spawn_blocking(move || tidy::check(&state, ui::now())).await;
            let (Ok(found), Some(tidy)) = (found, weak.upgrade()) else { return };
            if tidy.turn.get() == turn {
                tidy.show(found);
            }
        });
    }

    fn show(self: &Rc<Self>, found: Vec<Finding>) {
        if *self.found.borrow() == found {
            return;
        }
        let needless = found.iter().filter(|one| one.reason.removable()).count();
        let unused = found.len() - needless;
        let unused_text = (unused > 0).then(|| tr!("tidy-unused", count = unused));
        let needless_text = (needless > 0).then(|| tr!("tidy-needless", count = needless));
        let mut texts = needless_text.into_iter().chain(unused_text);
        self.row.set_title(&texts.next().unwrap_or_default());
        self.row.set_subtitle(&texts.next().unwrap_or_default());
        self.bar.set_visible(!found.is_empty());
        self.found.replace(found);
        self.fill();
    }

    fn open(self: &Rc<Self>) {
        let view = adw::ToolbarView::builder().content(&ui::page(&self.content)).build();
        view.add_top_bar(&adw::HeaderBar::new());
        let dialog = adw::Dialog::builder()
            .title(tr!("tidy-title"))
            .child(&view)
            .content_width(620)
            .content_height(560)
            .css_classes(["snitch-form"])
            .build();
        if adw::StyleManager::default().is_dark() {
            dialog.add_css_class("dark");
        }
        let weak = Rc::downgrade(self);
        dialog.connect_closed(move |_| {
            let Some(tidy) = weak.upgrade() else { return };
            tidy.dialog.take();
            // It belongs to the next window then.
            if let Some(clamp) = tidy.content.parent().and_downcast::<adw::Clamp>() {
                clamp.set_child(gtk::Widget::NONE);
            }
        });
        self.dialog.replace(Some(dialog.clone()));
        self.fill();
        dialog.present(Some(&self.bar));
    }

    fn fill(self: &Rc<Self>) {
        let Some(dialog) = self.dialog.borrow().clone() else { return };
        while let Some(child) = self.content.first_child() {
            self.content.remove(&child);
        }
        let found = self.found.borrow().clone();
        if found.is_empty() {
            dialog.close();
            return;
        }
        let (needless, unused): (Vec<_>, Vec<_>) =
            found.into_iter().partition(|one| one.reason.removable());
        if !needless.is_empty() {
            let group =
                self.group(&tr!("tidy-needless-title"), &tr!("tidy-needless-about"), &needless);
            let all = gtk::Button::builder()
                .label(tr!("tidy-remove-all"))
                .valign(gtk::Align::Center)
                .css_classes(["snitch-tidy-all"])
                .build();
            let weak = Rc::downgrade(self);
            let ids: Vec<u64> = needless.iter().map(|one| one.id).collect();
            all.connect_clicked(move |_| {
                if let Some(tidy) = weak.upgrade() {
                    tidy.remove(ids.clone());
                }
            });
            group.set_header_suffix(Some(&all));
            self.content.append(&group);
        }
        if !unused.is_empty() {
            let about = tr!("tidy-unused-about", count = tidy::UNUSED_DAYS);
            self.content.append(&self.group(&tr!("tidy-unused-title"), &about, &unused));
        }
    }

    fn group(
        self: &Rc<Self>,
        title: &str,
        about: &str,
        found: &[Finding],
    ) -> adw::PreferencesGroup {
        let group = ui::group(title, Some(about));
        let state = self.state.borrow();
        let rule = |id: u64| state.rules.iter().find(|rule| rule.id == id);
        for one in found.iter().take(MOST_ROWS) {
            let Some(own) = rule(one.id) else { continue };
            let reason = match one.reason {
                Reason::Redundant { by } => {
                    rule(by).map(|by| tr!("tidy-redundant", rule = isolated(&self.summary(by))))
                }
                Reason::NoProfile => Some(tr!("tidy-no-profile")),
                Reason::Unused => Some(if own.last_used > 0 {
                    let days = (ui::now() - own.last_used) / 86400;
                    tr!("tidy-last-used", count = days)
                } else {
                    tr!("tidy-never-used")
                }),
            };
            group.add(&self.finding(own, &reason.unwrap_or_default()));
        }
        if found.len() > MOST_ROWS {
            let more = tr!("tidy-more", count = found.len() - MOST_ROWS);
            group.add(&adw::ActionRow::builder().title(more).use_markup(false).build());
        }
        group
    }

    fn finding(self: &Rc<Self>, rule: &Rule, reason: &str) -> adw::ActionRow {
        let row = adw::ActionRow::builder()
            .use_markup(false)
            .title(self.summary(rule))
            .subtitle(reason)
            .title_lines(3)
            .subtitle_lines(4)
            .build();
        let remove = gtk::Button::builder()
            .label(tr!("tidy-remove"))
            .valign(gtk::Align::Center)
            .css_classes(["flat"])
            .build();
        let (weak, id) = (Rc::downgrade(self), rule.id);
        remove.connect_clicked(move |_| {
            if let Some(tidy) = weak.upgrade() {
                tidy.remove(vec![id]);
            }
        });
        row.add_suffix(&remove);
        row
    }

    /// The whole rule in a line.
    fn summary(&self, rule: &Rule) -> String {
        let details = logic::details(rule, ui::now(), |id| self.users.name(id));
        let parts = [
            logic::action_text(rule.action),
            isolated(&logic::app_text(rule)),
            logic::remote_text(&rule.remote),
            details,
        ];
        line(parts.into_iter().filter(|part| !part.trim_matches('\u{200f}').is_empty()))
    }

    fn remove(self: &Rc<Self>, ids: Vec<u64>) {
        // Nothing else can be pressed while the service may ask for a password.
        self.content.set_sensitive(false);
        self.next(Removal { waiting: ids.into_iter().rev().collect(), gone: Vec::new() });
    }

    /// Removes the next one. A refusal ends it, so that nobody has to refuse each of them.
    fn next(self: &Rc<Self>, mut removal: Removal) {
        let Some(id) = removal.waiting.pop() else { return self.done(&removal, None) };
        let rule = self.state.borrow().rules.iter().find(|rule| rule.id == id).cloned();
        let Some(rule) = rule.filter(|_| self.may_go(id)) else { return self.next(removal) };
        let tidy = self.clone();
        self.backend.send(Request::DeleteRule(id), move |reply| match reply {
            Ok(_) => {
                removal.gone.push(rule);
                tidy.next(removal);
            }
            Err(problem) => tidy.done(&removal, Some(&problem)),
        });
    }

    /// Other rules may have changed since, also while a password was entered.
    fn may_go(&self, id: u64) -> bool {
        let unused = Finding { id, reason: Reason::Unused };
        self.found.borrow().contains(&unused) || tidy::removable(&self.state.borrow(), id)
    }

    fn done(self: &Rc<Self>, removal: &Removal, problem: Option<&str>) {
        self.content.set_sensitive(true);
        let count = removal.gone.len();
        let text = match problem {
            Some(problem) if count == 0 => tr!("manage-failed", problem = isolated(problem)),
            Some(problem) => tr!("tidy-stopped", count = count, problem = isolated(problem)),
            None if count == 0 => return,
            None => tr!("tidy-removed", count = count),
        };
        // In the window, if that does not close now because nothing is left.
        let gone = |one: &Finding| removal.gone.iter().any(|rule| rule.id == one.id);
        let left = !self.found.borrow().iter().all(gone);
        let near = if left { self.near() } else { self.bar.upcast_ref() };
        let Some(toast) = ui::toast(near, &text) else { return };
        if count == 0 {
            return;
        }
        toast.set_button_label(Some(&tr!("manage-undo")));
        let (weak, rules) = (Rc::downgrade(self), removal.gone.clone());
        toast.connect_button_clicked(move |_| {
            if let Some(tidy) = weak.upgrade() {
                tidy.put_back(rules.clone());
            }
        });
    }

    /// Where a message can be seen.
    fn near(&self) -> &gtk::Widget {
        let open = self.dialog.borrow().is_some();
        if open { self.content.upcast_ref() } else { self.bar.upcast_ref() }
    }

    fn put_back(self: &Rc<Self>, mut rules: Vec<Rule>) {
        let Some(rule) = rules.pop() else { return };
        let rule = logic::put_back(&rule, &self.state.borrow().rules);
        let tidy = self.clone();
        self.backend.send(Request::SaveRule(Box::new(rule)), move |reply| match reply {
            Ok(_) => tidy.put_back(rules),
            Err(problem) => ui::complain(tidy.near(), &problem),
        });
    }
}
