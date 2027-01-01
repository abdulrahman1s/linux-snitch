//! Notifications of the desktop, over `org.freedesktop.Notifications`. Unlike those of GTK
//! they need no installed `.desktop` file, can be quiet, and say when they are gone.
//!
//! Each has a slot, such as `new-apps`: another one for the same slot takes its place. What
//! the desktop cannot show yet, as at the start of a session, is shown when it can.

use crate::ID;
use gtk::prelude::*;
use gtk::{gio, glib};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

const NAME: &str = "org.freedesktop.Notifications";
const PATH: &str = "/org/freedesktop/Notifications";
/// The key of a click on the notification itself.
pub const CLICK: &str = "default";

/// Names of others in it have to go through [`name`] or [`server`] first.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Notification {
    pub title: String,
    /// Without markup.
    pub body: String,
    /// A name in the theme or the address of a file, as from [`crate::icons::for_desktop`].
    pub icon: Option<String>,
    /// A key for each, and its text.
    pub buttons: Vec<(&'static str, String)>,
}

/// Called with the key of the button, and with what allows a window to come to the front.
type Pressed = Rc<dyn Fn(&str, Option<String>)>;

struct Slot {
    notification: Notification,
    pressed: Pressed,
    /// From the desktop. 0: not shown yet.
    id: u32,
    /// The desktop has not got this one.
    unsent: bool,
    sending: bool,
}

#[derive(Default)]
struct Inner {
    bus: RefCell<Option<gio::DBusConnection>>,
    slots: RefCell<HashMap<&'static str, Slot>>,
    /// For the action that comes next.
    token: RefCell<Option<(u32, String)>>,
    signals: RefCell<Vec<gio::SignalSubscription>>,
}

#[derive(Clone, Default)]
pub struct Notifier {
    inner: Rc<Inner>,
}

impl Notifier {
    pub fn new() -> Self {
        let this = Self::default();
        match gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE) {
            Ok(bus) => this.listen(bus),
            Err(problem) => eprintln!("linux-snitch: no notifications: {problem}"),
        }
        this
    }

    fn listen(&self, bus: gio::DBusConnection) {
        let weak = Rc::downgrade(&self.inner);
        let signal = bus.subscribe_to_signal(
            Some(NAME),
            Some(NAME),
            None,
            Some(PATH),
            None,
            gio::DBusSignalFlags::NONE,
            move |signal| {
                if let Some(inner) = weak.upgrade() {
                    inner.signal(signal.signal_name, signal.parameters);
                }
            },
        );
        self.inner.signals.borrow_mut().push(signal);
        let (here, gone) = (Rc::downgrade(&self.inner), Rc::downgrade(&self.inner));
        gio::bus_watch_name_on_connection(
            &bus,
            NAME,
            gio::BusNameWatcherFlags::NONE,
            move |_, _, _| {
                if let Some(inner) = here.upgrade() {
                    let slots: Vec<&'static str> = inner.slots.borrow().keys().copied().collect();
                    slots.into_iter().for_each(|slot| inner.send(slot));
                }
            },
            move |_, _| {
                // The next one counts from the start, and its numbers mean others.
                if let Some(inner) = gone.upgrade() {
                    inner.slots.borrow_mut().retain(|_, slot| {
                        slot.id = 0;
                        slot.unsent
                    });
                }
            },
        );
        self.inner.bus.replace(Some(bus));
    }

    pub fn show(
        &self,
        slot: &'static str,
        notification: Notification,
        pressed: impl Fn(&str, Option<String>) + 'static,
    ) {
        if self.inner.bus.borrow().is_none() {
            return;
        }
        let mut slots = self.inner.slots.borrow_mut();
        let (id, sending) = slots.get(slot).map_or((0, false), |old| (old.id, old.sending));
        let pressed = Rc::new(pressed);
        slots.insert(slot, Slot { notification, pressed, id, unsent: true, sending });
        drop(slots);
        self.inner.send(slot);
    }

    /// Is there still one that the user has not closed? Then a new one would hide it.
    pub fn is_open(&self, slot: &str) -> bool {
        self.inner.slots.borrow().contains_key(slot)
    }

    /// Before the program ends, as nobody would hear the buttons any more.
    pub fn close_all(&self) {
        let Some(bus) = self.inner.bus.take() else { return };
        for slot in self.inner.slots.take().into_values().filter(|slot| slot.id != 0) {
            close(&bus, slot.id);
        }
        let _ = bus.flush_sync(gio::Cancellable::NONE);
    }
}

impl Inner {
    fn signal(&self, name: &str, parameters: &glib::Variant) {
        match name {
            "ActivationToken" => drop(self.token.replace(parameters.get())),
            "ActionInvoked" => {
                let Some((id, key)) = parameters.get::<(u32, String)>() else { return };
                let token = self.token.take().filter(|(of, _)| *of == id).map(|(_, token)| token);
                // While another one is on its way, the click was meant for the one before.
                let found = self.slots.borrow().iter().find_map(|(name, slot)| {
                    (slot.id == id && id != 0 && !slot.sending)
                        .then(|| (*name, slot.pressed.clone()))
                });
                let Some((name, pressed)) = found else { return };
                // Not every desktop does this by itself.
                if let Some(bus) = &*self.bus.borrow() {
                    close(bus, id);
                }
                self.slots.borrow_mut().remove(name);
                pressed(&key, token);
            }
            "NotificationClosed" => {
                let Some((id, _)) = parameters.get::<(u32, u32)>() else { return };
                self.slots.borrow_mut().retain(|_, slot| {
                    if slot.id == id {
                        slot.id = 0;
                    }
                    // One that should take its place still comes.
                    slot.id != 0 || slot.unsent || slot.sending
                });
            }
            _ => {}
        }
    }

    fn send(self: &Rc<Self>, name: &'static str) {
        let Some(bus) = self.bus.borrow().clone() else { return };
        match self.slots.borrow_mut().get_mut(name) {
            Some(slot) if slot.unsent && !slot.sending => slot.sending = true,
            _ => return,
        }
        let this = self.clone();
        glib::spawn_future_local(async move {
            while let Some((notification, id)) = this.next(name) {
                let result = send(&bus, &notification, id).await;
                let mut slots = this.slots.borrow_mut();
                let Some(slot) = slots.get_mut(name) else { return };
                match result {
                    Ok(id) => slot.id = id,
                    Err(problem) => {
                        // It is tried again when something that shows them appears.
                        eprintln!("linux-snitch: no notification: {problem}");
                        (slot.unsent, slot.sending) = (true, false);
                        return;
                    }
                }
            }
        });
    }

    /// What is to be sent for this slot. There may be another one since the last time.
    fn next(&self, name: &str) -> Option<(Notification, u32)> {
        let mut slots = self.slots.borrow_mut();
        let slot = slots.get_mut(name)?;
        slot.sending = std::mem::take(&mut slot.unsent);
        slot.sending.then(|| (slot.notification.clone(), slot.id))
    }
}

fn close(bus: &gio::DBusConnection, id: u32) {
    bus.call(
        Some(NAME),
        PATH,
        NAME,
        "CloseNotification",
        Some(&(id,).to_variant()),
        None,
        gio::DBusCallFlags::NO_AUTO_START,
        -1,
        gio::Cancellable::NONE,
        // It may be gone already.
        |_| {},
    );
}

async fn call(
    bus: &gio::DBusConnection,
    method: &str,
    parameters: Option<&glib::Variant>,
    reply: &str,
) -> Result<glib::Variant, glib::Error> {
    let reply = glib::VariantTy::new(reply).expect("written here");
    let flags = gio::DBusCallFlags::NONE;
    bus.call_future(Some(NAME), PATH, NAME, method, parameters, Some(reply), flags, 10_000).await
}

async fn send(
    bus: &gio::DBusConnection,
    notification: &Notification,
    replaces: u32,
) -> Result<u32, glib::Error> {
    // Not all of them know markup or buttons.
    let can = call(bus, "GetCapabilities", None, "(as)").await?;
    let (can,) = can.get::<(Vec<String>,)>().unwrap_or_default();
    let parameters = parameters(notification, replaces, &can);
    let reply = call(bus, "Notify", Some(&parameters), "(u)").await?;
    Ok(reply.get::<(u32,)>().map_or(0, |(id,)| id))
}

fn parameters(notification: &Notification, replaces: u32, can: &[String]) -> glib::Variant {
    let can = |what: &str| can.iter().any(|one| one == what);
    let mut hints = HashMap::from([
        ("urgency", 0_u8.to_variant()),
        ("suppress-sound", true.to_variant()),
        ("desktop-entry", ID.to_variant()),
    ]);
    if let Some(icon) = &notification.icon {
        hints.insert("image-path", icon.to_variant());
    }
    let buttons = notification.buttons.iter().filter(|_| can("actions"));
    let buttons: Vec<String> =
        buttons.flat_map(|(key, text)| [(*key).to_owned(), text.clone()]).collect();
    let body = &notification.body;
    let body = if can("body-markup") { escape(body) } else { body.clone() };
    let title = &notification.title;
    ("Linux Snitch", replaces, ID, title, body, buttons, hints, -1_i32).to_variant()
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Without what could break out of a line, turn the text around, or be markup. Titles have
/// no markup, but not every desktop keeps to that.
fn clean(text: &str) -> String {
    let hidden = |c: &char| matches!(c, '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}');
    let plain: String = text
        .chars()
        .filter(|c| !hidden(c))
        .map(|c| match c {
            '<' => '‹',
            '>' => '›',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect();
    plain.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The name of an app, which its makers chose.
pub fn name(text: &str) -> String {
    const MOST: usize = 40;
    let text = clean(text);
    if text.chars().count() <= MOST {
        return text;
    }
    let start: String = text.chars().take(MOST - 1).collect();
    start.trim_end().to_owned() + "…"
}

/// Of a server, the end says whose it is.
pub fn server(text: &str) -> String {
    const MOST: usize = 40;
    let text = clean(text);
    let long = (text.chars().count() + 1).saturating_sub(MOST);
    if long <= 1 { text } else { format!("…{}", text.chars().skip(long).collect::<String>()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_strangers() {
        assert_eq!(name("  Zoom\n<b>Workplace</b>\u{202e} "), "Zoom ‹b›Workplace‹/b›");
        let long = name(&"ab".repeat(50));
        assert_eq!((long.chars().count(), long.ends_with("a…")), (40, true));
        assert_eq!(server("www.example.com"), "www.example.com");
        let long = server(&format!("www.bank.com.{}.evil.example", "a".repeat(60)));
        assert_eq!(long.chars().count(), 40);
        assert!(long.starts_with('…') && long.ends_with("a.evil.example"));
        assert_eq!(server(&"é".repeat(40)), "é".repeat(40));
    }

    #[test]
    fn what_the_desktop_gets() {
        let notification = Notification {
            title: "AT&T".into(),
            body: "a & b".into(),
            icon: None,
            buttons: vec![("show", "Show".into())],
        };
        let all = ["actions".to_owned(), "body-markup".to_owned()];
        for (can, body, buttons) in [(&all[..], "a &amp; b", 2), (&[], "a & b", 0)] {
            let sent = parameters(&notification, 7, can);
            assert_eq!(sent.type_().as_str(), "(susssasa{sv}i)");
            assert_eq!(sent.child_value(3).str(), Some("AT&T"));
            assert_eq!(sent.child_value(4).str(), Some(body));
            assert_eq!(sent.child_value(5).n_children(), buttons);
        }
    }
}
