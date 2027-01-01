//! Tells about apps that connect for the first time. What is new is decided in
//! [`snitch_core::notice`].

use super::{Engine, now};
use crate::store::{self, Task};
use snitch_core::notice::Apps;
use snitch_core::protocol::{Event, Mode};
use std::path::PathBuf;

impl Engine {
    fn apps_file(&self) -> PathBuf {
        self.folder.join("apps.json")
    }

    pub(super) fn load_apps(&mut self) {
        let file = self.apps_file();
        let known = store::read_json(&file).unwrap_or_else(|problem| {
            eprintln!("{problem:#}. It starts anew with what is in the history");
            None
        });
        self.apps = known.unwrap_or_else(|| Apps::new(self.entries.values(), now()));
    }

    /// On the thread of the history, as it waits for the disk.
    pub(super) fn save_apps(&mut self) {
        if self.apps.take_changed() {
            let _ = self.history.send(Task::Apps(self.apps_file(), Box::new(self.apps.clone())));
        }
    }

    /// A connection of this entry was allowed, maybe after the user was `asked`.
    pub(super) fn connected(&mut self, entry: u64, asked: bool) {
        let tell = !asked && self.saved.settings.new_apps && self.mode() != Mode::Alert;
        let Some(entry) = self.entries.get(&entry) else { return };
        if let Some(new) = self.apps.connected(entry, now(), tell) {
            self.tell(&Event::NewApp(Box::new(new)));
        }
    }

    pub(super) fn tell_notice(&mut self, time: i64) {
        if !self.saved.settings.new_apps {
            return self.apps.drop_waiting();
        }
        let Some(mut notice) = self.apps.due(time) else { return };
        for new in &mut notice.apps {
            // Its name may have become known since.
            let entry = self.entries.get(&new.entry).filter(|entry| entry.app.id == new.app.id);
            if let Some(entry) = entry {
                new.server = entry.server();
            }
        }
        let event = Event::Notice(Box::new(notice));
        // The last one that came: more likely that of the user who is there now.
        while let Some(at) = self.watchers.iter().rposition(|watcher| watcher.notices) {
            if self.watchers[at].events.try_send(event.clone()).is_ok() {
                return self.apps.told(time);
            }
            self.watchers.remove(at);
        }
    }
}
