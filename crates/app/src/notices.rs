//! Tells about apps that connected for the first time. The service decides which are new and
//! when to say so.

use crate::connection::Callback;
use crate::icons;
use crate::notify::{self, CLICK, Notification, Notifier};
use snitch_core::identity::App;
use snitch_core::net::{Direction, Zone, zone};
use snitch_core::notice::Notice;
use snitch_core::protocol::{Entry, Reply, Request};
use snitch_core::rules::{Action, Rule};
use snitch_core::tr;
use std::cell::RefCell;
use std::rc::Rc;

const NEW: &str = "new-apps";
const SUMMARY: &str = "summary";
const BLOCK: &str = "block";
const SHOW: &str = "show";
/// Names in one notification.
const MOST_NAMES: usize = 3;

type Ask = Box<dyn Fn(Request, Callback)>;
/// These apps, by their `id`, with what lets the window come to the front.
type Show = Box<dyn Fn(Vec<String>, Option<String>)>;

pub struct Notices {
    notifier: Notifier,
    ask: Ask,
    show: Show,
    /// What the notification says, as long as it is open.
    shown: RefCell<Notice>,
}

impl Notices {
    pub fn new(
        notifier: &Notifier,
        ask: impl Fn(Request, Callback) + 'static,
        show: impl Fn(Vec<String>, Option<String>) + 'static,
    ) -> Rc<Self> {
        Rc::new(Self {
            notifier: notifier.clone(),
            ask: Box::new(ask),
            show: Box::new(show),
            shown: RefCell::default(),
        })
    }

    pub fn take(self: &Rc<Self>, notice: Notice) {
        if notice.summary {
            return self.tell(SUMMARY, &notice);
        }
        let mut shown = self.shown.take();
        if !self.notifier.is_open(NEW) {
            shown = Notice::default();
        }
        // Whoever was away sees all of them.
        shown.apps.extend(notice.apps);
        shown.count += notice.count;
        self.tell(NEW, &shown);
        self.shown.replace(shown);
    }

    fn tell(self: &Rc<Self>, slot: &'static str, notice: &Notice) {
        let only = (notice.count == 1).then(|| notice.apps.first()).flatten();
        let only = only.map(|new| new.app.clone());
        let icon = only.as_ref().and_then(icons::for_desktop);
        let apps: Vec<String> = notice.apps.iter().map(|new| new.app.id.clone()).collect();
        let this = Rc::downgrade(self);
        self.notifier.show(slot, describe(notice, icon), move |key, token| {
            let Some(notices) = this.upgrade() else { return };
            if slot == NEW {
                notices.shown.take();
            }
            match (key, &only) {
                (BLOCK, Some(app)) => notices.block(app),
                (SHOW | CLICK, _) => (notices.show)(apps.clone(), token),
                _ => {}
            }
        });
    }

    fn block(self: &Rc<Self>, app: &App) {
        let rule = Rule {
            action: Action::Deny,
            app: Some(app.id.clone()),
            app_name: Some(app.name.clone()),
            ..Rule::default()
        };
        let (this, app) = (Rc::downgrade(self), app.clone());
        let done = move |reply| {
            let Some(notices) = this.upgrade() else { return };
            match reply {
                Ok(_) => notices.check(app),
                Err(problem) => notices.say(&app, "notice-failed", problem),
            }
        };
        (self.ask)(Request::SaveRule(Box::new(rule)), Box::new(done));
    }

    /// Is it really blocked? A more specific rule goes before the new one.
    fn check(self: &Rc<Self>, app: App) {
        let this = Rc::downgrade(self);
        let done = move |reply| {
            let Some(notices) = this.upgrade() else { return };
            let partly =
                matches!(reply, Ok(Reply::Entries(entries)) if still_allowed(&entries, &app.id));
            let key = if partly { "notice-blocked-partly" } else { "notice-blocked" };
            notices.say(&app, key, tr!(&format!("{key}-about")));
        };
        (self.ask)(Request::Entries, Box::new(done));
    }

    /// How it went, in the place of the question.
    fn say(self: &Rc<Self>, app: &App, title: &str, body: String) {
        let notification = Notification {
            title: tr!(title, app = notify::name(&app.name)),
            body,
            icon: icons::for_desktop(app),
            buttons: show_buttons(),
        };
        let (this, id) = (Rc::downgrade(self), app.id.clone());
        self.notifier.show(NEW, notification, move |_, token| {
            if let Some(notices) = this.upgrade() {
                (notices.show)(vec![id.clone()], token);
            }
        });
    }
}

fn show_buttons() -> Vec<(&'static str, String)> {
    [CLICK, SHOW].map(|key| (key, tr!("notice-show"))).into()
}

fn describe(notice: &Notice, icon: Option<String>) -> Notification {
    let mut buttons = show_buttons();
    let (title, body) = match &notice.apps[..] {
        _ if notice.summary => {
            (tr!("notice-summary", count = notice.count), tr!("notice-summary-about"))
        }
        [new] if notice.count == 1 => {
            buttons.insert(1, (BLOCK, tr!("notice-block")));
            (
                tr!("notice-new", app = notify::name(&new.app.name)),
                tr!("notice-new-about", server = notify::server(&new.server)),
            )
        }
        apps => {
            let names: Vec<String> =
                apps.iter().take(MOST_NAMES).map(|new| notify::name(&new.app.name)).collect();
            let list = names.join(&tr!("list-comma"));
            let more = notice.count - names.len();
            let body =
                if more == 0 { list } else { tr!("notice-and-more", list = list, count = more) };
            (tr!("notice-joined", count = notice.count), body)
        }
    };
    Notification { title, body, icon, buttons }
}

/// What a device at home is found with is allowed to all apps, and not meant here.
fn still_allowed(entries: &[Entry], app: &str) -> bool {
    entries.iter().any(|entry| {
        entry.app.id == app
            && entry.direction == Direction::Out
            && zone(entry.address) == Zone::Internet
            && !matches!(entry.decision, Some((Action::Deny, _)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::tests::entry;
    use snitch_core::notice::NewApp;
    use snitch_core::rules::Source;

    fn notice(names: &[&str], count: usize) -> Notice {
        let new = |name: &&str| {
            let entry = entry(1, name, "www.example.com", 0);
            NewApp { server: entry.server(), app: entry.app, entry: 1, time: 0 }
        };
        Notice { apps: names.iter().map(new).collect(), count, summary: false }
    }

    #[test]
    fn what_it_says() {
        let text = |notice: &Notice| {
            let one = describe(notice, None);
            let keys: Vec<&str> = one.buttons.iter().map(|(key, _)| *key).collect();
            (one.title, one.body, keys.contains(&BLOCK))
        };
        let (title, body, block) = text(&notice(&["<i>Zoom"], 1));
        assert_eq!(title, "‹i›Zoom connected to the internet for the first time");
        assert_eq!((body.as_str(), block), ("Server: www.example.com", true));
        let (title, body, block) = text(&notice(&["A", "B"], 2));
        assert_eq!(title, "2 apps connected to the internet for the first time");
        assert_eq!((body.as_str(), block), ("A, B", false));
        assert_eq!(text(&notice(&["A", "B", "C", "D"], 40)).1, "A, B, C and 37 more");
        let summary = Notice { count: 23, summary: true, ..Notice::default() };
        assert_eq!(text(&summary).0, "23 apps connected so far");
    }

    #[test]
    fn blocked_or_not() {
        let with = |action| {
            let mut one = entry(1, "Zoom", "zoom.us", 0);
            one.decision = Some((action, Source::Rule(1000)));
            one
        };
        assert!(!still_allowed(&[with(Action::Deny)], "app:Zoom"));
        assert!(still_allowed(&[with(Action::Deny), with(Action::Allow)], "app:Zoom"));
        assert!(!still_allowed(&[with(Action::Allow)], "app:Other"));
    }
}
