//! How the window looks. The service has nothing to do with it, so the user keeps it in a file;
//! the configuration of the system can have one, too, for who has chosen nothing.

use crate::ask::write;
use gtk::glib;
use serde::{Deserialize, Serialize};
use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::Rc;

const FILE: &str = "linux-snitch/window.json";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Look {
    transparent: bool,
}

type Listener = Rc<dyn Fn(bool)>;

thread_local! {
    static LOOK: Cell<Option<Look>> = const { Cell::new(None) };
    static DEMO: Cell<bool> = const { Cell::new(false) };
    static LISTENER: RefCell<Option<Listener>> = const { RefCell::new(None) };
}

/// The first file that can be read counts.
fn read(files: impl IntoIterator<Item = PathBuf>) -> Look {
    let parse = |file: &Path| serde_json::from_slice(&std::fs::read(file).ok()?).ok();
    files.into_iter().find_map(|file| parse(&file)).unwrap_or_default()
}

/// The demo neither reads nor writes what the user has chosen.
pub fn use_demo(transparent: bool) {
    DEMO.set(true);
    LOOK.set(Some(Look { transparent }));
}

/// If the desktop can be seen behind the window.
pub fn is_transparent() -> bool {
    let look = LOOK.get().unwrap_or_else(|| {
        let folders = std::iter::once(glib::user_config_dir()).chain(glib::system_config_dirs());
        read(folders.map(|folder| folder.join(FILE)))
    });
    LOOK.set(Some(look));
    look.transparent
}

pub(crate) fn set_transparent(transparent: bool) -> Result<(), String> {
    if transparent == is_transparent() {
        return Ok(());
    }
    let look = Look { transparent };
    LOOK.set(Some(look));
    let listener = LISTENER.with_borrow(Clone::clone);
    if let Some(listener) = listener {
        listener(transparent);
    }
    if DEMO.get() {
        return Ok(());
    }
    let text = serde_json::to_vec_pretty(&look).map_err(|problem| problem.to_string())?;
    write(&glib::user_config_dir().join(FILE), &text).map_err(|problem| problem.to_string())
}

/// Calls it with each change. There is only one.
pub fn connect_transparent(listener: impl Fn(bool) + 'static) {
    LISTENER.set(Some(Rc::new(listener)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_user_chose_comes_first() {
        let folder = std::env::temp_dir().join(format!("snitch-look-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let (user, system) = (folder.join("user.json"), folder.join("system.json"));
        let found = || read([user.clone(), system.clone()]).transparent;
        assert!(!found());
        std::fs::write(&system, r#"{"transparent": true}"#).unwrap();
        assert!(found());
        std::fs::write(&user, r#"{"transparent": false, "later": 1}"#).unwrap();
        assert!(!found());
        std::fs::write(&user, "broken").unwrap();
        assert!(found());
        std::fs::remove_dir_all(folder).unwrap();
    }
}
