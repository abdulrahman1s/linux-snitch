//! Tells the user about a data limit that is nearly or fully used.

use crate::ID;
use gtk::prelude::*;
use gtk::{gio, glib};
use snitch_core::limits::{FULL, Notice};
use std::cell::Cell;
use std::collections::HashMap;
use std::rc::Rc;

const NAME: &str = "org.freedesktop.Notifications";

/// Over the notifications of the desktop, as those of GTK cannot be quiet everywhere. At the
/// start of a session it waits for what shows them.
pub fn tell(notice: &Notice) {
    let parameters = parameters(notice);
    let watch = Rc::new(Cell::new(None::<gio::WatcherId>));
    let own = watch.clone();
    let parameters = Cell::new(Some(parameters));
    let id = gio::bus_watch_name(
        gio::BusType::Session,
        NAME,
        gio::BusNameWatcherFlags::AUTO_START,
        move |bus, _, _| {
            let Some(parameters) = parameters.take() else { return };
            bus.call(
                Some(NAME),
                "/org/freedesktop/Notifications",
                NAME,
                "Notify",
                Some(&parameters),
                None,
                gio::DBusCallFlags::NONE,
                10_000,
                gio::Cancellable::NONE,
                |reply| {
                    if let Err(problem) = reply {
                        eprintln!("linux-snitch: no notification: {problem}");
                    }
                },
            );
            own.take().into_iter().for_each(gio::bus_unwatch_name);
        },
        |_, _| {},
    );
    watch.set(Some(id));
}

fn parameters(notice: &Notice) -> glib::Variant {
    let urgency = u8::from(notice.level == FULL);
    let hints = HashMap::from([
        ("urgency", urgency.to_variant()),
        ("suppress-sound", true.to_variant()),
        ("desktop-entry", ID.to_variant()),
    ]);
    // The makers of an app chose its name. Not every desktop takes a title as it is.
    let title: String = notice
        .title()
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '<' | '>' | '&'))
        .take(120)
        .collect();
    let buttons: Vec<String> = Vec::new();
    ("Linux Snitch", 0_u32, ID, title, notice.text(), buttons, hints, -1_i32).to_variant()
}

#[cfg(test)]
mod tests {
    use super::*;
    use snitch_core::limits::{EARLY, Limit, Usage};

    #[test]
    fn what_the_desktop_gets() {
        let limit =
            Limit { app: Some("app:x".into()), app_name: Some("<b>X".into()), ..Limit::default() };
        let usage = Usage { limit: Limit { bytes: 5_000_000_000, ..limit }, ..Usage::default() };
        for (level, urgency) in [(EARLY, 0), (FULL, 1)] {
            let sent = parameters(&Notice { usage: usage.clone(), level });
            assert_eq!(sent.type_().as_str(), "(susssasa{sv}i)");
            assert!(!sent.child_value(3).str().unwrap().contains('<'));
            let hints: HashMap<String, glib::Variant> = sent.child_value(6).get().unwrap();
            assert_eq!(hints["urgency"].get::<u8>(), Some(urgency));
        }
    }
}
