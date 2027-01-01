//! Where keys are kept: in the keyring of the desktop, over the Secret Service API that GNOME
//! Keyring, KWallet and KeePassXC have. It is the only place. Without one, a key is forgotten
//! when the program ends.
//! <https://specifications.freedesktop.org/secret-service-spec/latest/>

use gtk::gio::{self, prelude::*};
use gtk::glib::variant::{ObjectPath, ToVariant, Variant};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fmt;
use std::rc::Rc;

const NAME: &str = "org.freedesktop.secrets";
const SERVICE: &str = "/org/freedesktop/secrets";
/// Of an object that is none.
const NOTHING: &str = "/";
/// Milliseconds. Questions to the user have no limit.
const PATIENCE: i32 = 15_000;

/// Cannot be printed by mistake.
#[derive(Clone, PartialEq, Eq)]
pub struct Key(String);

impl Key {
    /// `None` if it cannot be one: it goes into a line of HTTP.
    pub fn new(text: &str) -> Option<Self> {
        let text = text.trim();
        let fits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_graphic());
        fits.then(|| Self(text.to_owned()))
    }

    pub fn reveal(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("Key")
    }
}

/// Where a key is now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kept {
    Keyring,
    /// Until the program ends.
    Memory,
    Nowhere,
}

/// The user did not unlock the keyring.
#[derive(Debug, PartialEq, Eq)]
pub struct Locked;

thread_local! {
    /// By the origin of the server.
    static MEMORY: RefCell<HashMap<String, Key>> = RefCell::default();
}

fn remembered(origin: &str) -> Option<Key> {
    MEMORY.with_borrow(|keys| keys.get(origin).cloned())
}

/// The key for this server and no other. May ask the user to unlock the keyring.
pub async fn load(origin: &str) -> Result<Option<Key>, Locked> {
    if let Some(key) = remembered(origin) {
        return Ok(Some(key));
    }
    // That there is no keyring is not worth a word: most servers here need no key, and others
    // will say that it is missing.
    let Ok(keyring) = Keyring::open().await else { return Ok(None) };
    match keyring.load(origin).await {
        Ok(key) => Ok(key),
        Err(Trouble::Refused) => Err(Locked),
        Err(Trouble::Broken) => Ok(None),
    }
}

/// Without unlocking anything.
pub async fn kept(origin: &str) -> Kept {
    if remembered(origin).is_some() {
        return Kept::Memory;
    }
    let found = async { Keyring::open().await?.find(origin).await };
    match found.await {
        Ok((open, locked)) if !(open.is_empty() && locked.is_empty()) => Kept::Keyring,
        _ => Kept::Nowhere,
    }
}

pub async fn save(origin: &str, key: Key) -> Kept {
    let saved = async { Keyring::open().await?.save(origin, &key).await };
    let saved = saved.await;
    MEMORY.with_borrow_mut(|keys| {
        if saved.is_ok() {
            keys.remove(origin);
            Kept::Keyring
        } else {
            keys.insert(origin.to_owned(), key);
            Kept::Memory
        }
    })
}

/// Is it gone?
pub async fn remove(origin: &str) -> bool {
    MEMORY.with_borrow_mut(|keys| keys.remove(origin));
    let Ok(keyring) = Keyring::open().await else { return true };
    let removed = keyring.remove(origin).await;
    removed.is_ok()
}

/// Without details, as nothing about keys belongs into messages.
#[derive(Debug)]
enum Trouble {
    /// By the user.
    Refused,
    Broken,
}

impl From<gtk::glib::Error> for Trouble {
    fn from(_: gtk::glib::Error) -> Self {
        Self::Broken
    }
}

struct Keyring {
    bus: gio::DBusConnection,
    session: ObjectPath,
}

fn attributes(origin: &str) -> HashMap<String, String> {
    HashMap::from([
        ("xdg:schema".to_owned(), "io.github.abdulrahman1s.LinuxSnitch.Ask".to_owned()),
        ("server".to_owned(), origin.to_owned()),
    ])
}

fn parse<T: gtk::glib::variant::FromVariant>(reply: &Variant) -> Result<T, Trouble> {
    reply.get().ok_or(Trouble::Broken)
}

impl Keyring {
    async fn open() -> Result<Self, Trouble> {
        if cfg!(test) && std::env::var_os("LINUX_SNITCH_TEST_KEYRING").is_none() {
            return Err(Trouble::Broken);
        }
        let bus = gio::bus_get_future(gio::BusType::Session).await?;
        let mut keyring = Self { bus, session: path(NOTHING)? };
        // The bus is only of this user, so the secrets need no encryption on it.
        let plain = ("plain", "".to_variant().to_variant());
        let plain = Variant::tuple_from_iter([plain.0.to_variant(), plain.1]);
        let reply = keyring.call(SERVICE, "Service", "OpenSession", Some(plain)).await?;
        keyring.session = parse::<(Variant, ObjectPath)>(&reply)?.1;
        Ok(keyring)
    }

    async fn call(
        &self,
        object: &str,
        interface: &str,
        method: &str,
        arguments: Option<Variant>,
    ) -> Result<Variant, Trouble> {
        let interface = format!("org.freedesktop.Secret.{interface}");
        let flags = gio::DBusCallFlags::NONE;
        let arguments = arguments.as_ref();
        let call = self.bus.call_future(
            Some(NAME),
            object,
            &interface,
            method,
            arguments,
            None,
            flags,
            PATIENCE,
        );
        Ok(call.await?)
    }

    /// Lets the keyring ask the user, if it wants to.
    async fn prompt(&self, prompt: &ObjectPath) -> Result<(), Trouble> {
        if prompt.as_str() == NOTHING {
            return Ok(());
        }
        let over = gio::Cancellable::new();
        let refused = Rc::new(Cell::new(true));
        let _answer = self.bus.subscribe_to_signal(
            Some(NAME),
            Some("org.freedesktop.Secret.Prompt"),
            Some("Completed"),
            Some(prompt.as_str()),
            None,
            gio::DBusSignalFlags::NONE,
            {
                let (over, refused) = (over.clone(), refused.clone());
                move |signal| {
                    let answer = signal.parameters.get::<(bool, Variant)>();
                    refused.set(answer.is_none_or(|(dismissed, _)| dismissed));
                    over.cancel();
                }
            },
        );
        self.call(prompt.as_str(), "Prompt", "Prompt", Some(("",).to_variant())).await?;
        over.future().await;
        if refused.get() { Err(Trouble::Refused) } else { Ok(()) }
    }

    /// Those that are open, and those that are locked.
    async fn find(&self, origin: &str) -> Result<(Vec<ObjectPath>, Vec<ObjectPath>), Trouble> {
        let wanted = (attributes(origin),).to_variant();
        parse(&self.call(SERVICE, "Service", "SearchItems", Some(wanted)).await?)
    }

    async fn unlock(&self, object: &ObjectPath) -> Result<(), Trouble> {
        let wanted = (vec![object.clone()],).to_variant();
        let reply = self.call(SERVICE, "Service", "Unlock", Some(wanted)).await?;
        let (_, prompt) = parse::<(Vec<ObjectPath>, ObjectPath)>(&reply)?;
        self.prompt(&prompt).await
    }

    async fn load(&self, origin: &str) -> Result<Option<Key>, Trouble> {
        let (open, locked) = self.find(origin).await?;
        let item = match (open.into_iter().next(), locked.into_iter().next()) {
            (Some(item), _) => item,
            (None, Some(item)) => {
                self.unlock(&item).await?;
                item
            }
            (None, None) => return Ok(None),
        };
        let session = (self.session.clone(),).to_variant();
        let reply = self.call(item.as_str(), "Item", "GetSecret", Some(session)).await?;
        type Secret = (ObjectPath, Vec<u8>, Vec<u8>, String);
        let ((_, _, secret, _),) = parse::<(Secret,)>(&reply)?;
        Ok(std::str::from_utf8(&secret).ok().and_then(Key::new))
    }

    /// Where new keys go. Makes one if this is the first of the user.
    async fn collection(&self) -> Result<ObjectPath, Trouble> {
        let usual = ("default",).to_variant();
        let reply = self.call(SERVICE, "Service", "ReadAlias", Some(usual)).await?;
        let (found,) = parse::<(ObjectPath,)>(&reply)?;
        if found.as_str() != NOTHING {
            return Ok(found);
        }
        let label = "org.freedesktop.Secret.Collection.Label".to_owned();
        let properties = HashMap::from([(label, "Default".to_variant())]);
        let arguments = (properties, "default").to_variant();
        let reply = self.call(SERVICE, "Service", "CreateCollection", Some(arguments)).await?;
        let (_, prompt) = parse::<(ObjectPath, ObjectPath)>(&reply)?;
        self.prompt(&prompt).await?;
        path("/org/freedesktop/secrets/aliases/default")
    }

    async fn save(&self, origin: &str, key: &Key) -> Result<(), Trouble> {
        let collection = self.collection().await?;
        self.unlock(&collection).await?;
        let name = |name: &str| format!("org.freedesktop.Secret.Item.{name}");
        let properties = HashMap::from([
            (name("Label"), format!("Linux Snitch: {origin}").to_variant()),
            (name("Attributes"), attributes(origin).to_variant()),
        ]);
        let secret = key.reveal().as_bytes().to_vec();
        let secret = (self.session.clone(), Vec::<u8>::new(), secret, "text/plain");
        let arguments = (properties, secret, true).to_variant();
        let made =
            self.call(collection.as_str(), "Collection", "CreateItem", Some(arguments)).await?;
        let (_, prompt) = parse::<(ObjectPath, ObjectPath)>(&made)?;
        self.prompt(&prompt).await
    }

    async fn remove(&self, origin: &str) -> Result<(), Trouble> {
        let (open, locked) = self.find(origin).await?;
        for item in open.iter().chain(&locked) {
            let reply = self.call(item.as_str(), "Item", "Delete", None).await?;
            self.prompt(&parse::<(ObjectPath,)>(&reply)?.0).await?;
        }
        Ok(())
    }
}

fn path(text: &str) -> Result<ObjectPath, Trouble> {
    ObjectPath::try_from(text.to_owned()).map_err(|_| Trouble::Broken)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_can_be_a_key() {
        assert_eq!(Key::new(" sk-1 \n").unwrap().reveal(), "sk-1");
        for wrong in ["", " ", "a b", "a\r\nhost: b", "مفتاح"] {
            assert!(Key::new(wrong).is_none(), "{wrong}");
        }
    }

    /// With a real keyring, but never that of the user: `AGENTS.md` says how.
    #[test]
    #[ignore = "needs a keyring of its own"]
    fn in_a_real_keyring() {
        assert!(std::env::var_os("LINUX_SNITCH_TEST_KEYRING").is_some(), "not in that of a person");
        gtk::glib::MainContext::new().block_on(async {
            let (one, other) = ("https://one.example:443", "https://other.example:443");
            let key = |text| Key::new(text).unwrap();
            assert_eq!(kept(one).await, Kept::Nowhere);
            assert_eq!(load(one).await, Ok(None));
            assert_eq!(save(one, key("first")).await, Kept::Keyring);
            assert_eq!(save(one, key("second")).await, Kept::Keyring);
            assert_eq!(load(one).await, Ok(Some(key("second"))));
            assert_eq!(remembered(one), None);
            assert_eq!((kept(one).await, kept(other).await), (Kept::Keyring, Kept::Nowhere));
            assert_eq!(load(other).await, Ok(None));
            assert!(remove(one).await);
            assert_eq!((kept(one).await, load(one).await), (Kept::Nowhere, Ok(None)));
        });
    }

    /// Run with a bus where nobody has a keyring.
    #[test]
    #[ignore = "needs a bus of its own"]
    fn without_a_keyring() {
        assert!(std::env::var_os("LINUX_SNITCH_TEST_KEYRING").is_some(), "not in that of a person");
        gtk::glib::MainContext::new().block_on(async {
            let (one, other) = ("https://one.example:443", "https://other.example:443");
            let key = Key::new("first").unwrap();
            assert_eq!(save(one, key.clone()).await, Kept::Memory);
            assert_eq!((load(one).await, kept(one).await), (Ok(Some(key)), Kept::Memory));
            assert_eq!(load(other).await, Ok(None));
            assert!(remove(one).await);
            assert_eq!(load(one).await, Ok(None));
        });
    }
}
