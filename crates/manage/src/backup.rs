//! Saves what the user decided in a file, and brings it back.

use crate::logic::isolated;
use crate::{Backend, ui};
use adw::prelude::*;
use gtk::{gio, glib};
use snitch_core::backup::Backup;
use snitch_core::protocol::{Reply, Request};
use snitch_core::tr;
use std::path::{Path, PathBuf};

/// Longer than usual: what changed is on other pages.
const UNDO_SECONDS: u32 = 20;

/// The part of the settings with the two buttons.
#[derive(Clone)]
pub struct Backups {
    backend: Backend,
    pub group: adw::PreferencesGroup,
}

impl Backups {
    pub fn new(backend: &Backend) -> Self {
        let group = ui::group(&tr!("backup-title"), Some(&tr!("backup-about")));
        let own = Self { backend: backend.clone(), group };
        let row = |title: &str, about: &str| {
            let row = adw::ActionRow::builder()
                .title(title)
                .subtitle(about)
                .use_markup(false)
                .activatable(true)
                .build();
            let arrow = gtk::Image::from_icon_name("go-next-symbolic");
            arrow.set_accessible_role(gtk::AccessibleRole::Presentation);
            row.add_suffix(&arrow);
            own.group.add(&row);
            row
        };
        // The rows are in the group, so they must not keep it.
        let weak = own.group.downgrade();
        let connect = |row: adw::ActionRow, action: fn(Self)| {
            let (backend, weak) = (backend.clone(), weak.clone());
            row.connect_activated(move |_| {
                if let Some(group) = weak.upgrade() {
                    action(Self { backend: backend.clone(), group });
                }
            });
        };
        connect(row(&tr!("backup-save"), &tr!("backup-save-about")), |own| {
            glib::spawn_future_local(async move { own.choose_new().await });
        });
        connect(row(&tr!("backup-restore"), &tr!("backup-restore-about")), |own| {
            glib::spawn_future_local(async move { own.choose().await });
        });
        own
    }

    fn window(&self) -> Option<gtk::Window> {
        self.group.root().and_downcast()
    }

    fn complain(&self, problem: &str) {
        ui::complain(self.group.upcast_ref(), problem);
    }

    /// `None` if the user changed their mind, which is no problem.
    fn chosen(&self, file: Result<gio::File, glib::Error>) -> Option<PathBuf> {
        match file {
            Ok(file) => {
                let path = file.path();
                if path.is_none() {
                    self.complain(&tr!("backup-not-local"));
                }
                path
            }
            Err(problem) => {
                if !problem.matches(gtk::DialogError::Dismissed) {
                    self.complain(problem.message());
                }
                None
            }
        }
    }

    async fn choose_new(self) {
        let today = glib::DateTime::now_local().and_then(|now| now.format("%Y-%m-%d"));
        let name = today.map_or_else(
            |_| "linux-snitch.json".to_owned(),
            |today| format!("linux-snitch-{today}.json"),
        );
        let dialog =
            gtk::FileDialog::builder().title(tr!("backup-save")).initial_name(name).build();
        let file = dialog.save_future(self.window().as_ref()).await;
        let Some(path) = self.chosen(file) else { return };
        let own = self.clone();
        // As it is now, not as it was before the dialog.
        self.backend.send(Request::State, move |reply| match reply {
            Ok(Reply::State(state)) => {
                let backup = Backup::of(&state, ui::now());
                glib::spawn_future_local(async move { own.save(backup, path).await });
            }
            Ok(_) => {}
            Err(problem) => own.complain(&problem),
        });
    }

    async fn save(self, backup: Backup, path: PathBuf) {
        let content = backup.summary();
        // The file may be on a slow disk.
        match gio::spawn_blocking(move || backup.save(&path)).await {
            Ok(Ok(())) => {
                ui::toast(&self.group, &tr!("backup-saved", content = content));
            }
            Ok(Err(problem)) => self.complain(&problem),
            Err(_) => {}
        }
    }

    async fn choose(self) {
        let dialog = gtk::FileDialog::builder().title(tr!("backup-restore")).build();
        let file = dialog.open_future(self.window().as_ref()).await;
        if let Some(path) = self.chosen(file) {
            self.open(&path).await;
        }
    }

    /// Shows what is in it, and asks what to do with that.
    pub async fn open(self, path: &Path) {
        let path = path.to_owned();
        let read = move || {
            let file = std::fs::File::open(path).map_err(|problem| problem.to_string())?;
            Backup::load(file, ui::now())
        };
        match gio::spawn_blocking(read).await {
            Ok(Ok(backup)) => self.ask(backup),
            Ok(Err(problem)) => self.complain(&problem),
            Err(_) => {}
        }
    }

    fn ask(self, backup: Backup) {
        let mut about = backup.summary();
        if let Some(date) = date(backup.created) {
            about = format!("{about}\n{}", tr!("backup-from", date = date));
        }
        let choices = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(["boxed-list"])
            .build();
        let add = gtk::CheckButton::builder().active(true).valign(gtk::Align::Center).build();
        let replace = gtk::CheckButton::builder().group(&add).valign(gtk::Align::Center).build();
        for (button, title, about) in [
            (&add, tr!("backup-add"), tr!("backup-add-about")),
            (&replace, tr!("backup-replace"), tr!("backup-replace-about")),
        ] {
            let row = adw::ActionRow::builder()
                .title(title)
                .subtitle(about)
                .use_markup(false)
                .activatable_widget(button)
                .build();
            row.add_prefix(button);
            choices.append(&row);
        }
        let dialog = adw::AlertDialog::new(Some(&tr!("backup-question")), Some(&about));
        dialog.set_extra_child(Some(&choices));
        // Readable, whatever the style of the user makes of other windows.
        dialog.add_css_class("snitch-form");
        if adw::StyleManager::default().is_dark() {
            dialog.add_css_class("dark");
        }
        dialog.add_response("cancel", &tr!("manage-cancel"));
        dialog.add_response("restore", &tr!("backup-restore-now"));
        dialog.set_response_appearance("restore", adw::ResponseAppearance::Suggested);
        dialog.set_default_response(Some("cancel"));
        dialog.set_close_response("cancel");
        let group = self.group.clone();
        dialog.connect_response(Some("restore"), move |_, _| {
            self.clone().restore(backup.clone(), replace.is_active());
        });
        dialog.present(Some(&group));
    }

    fn restore(self, backup: Backup, replace: bool) {
        let request = Request::Restore { backup: Box::new(backup), replace };
        let own = self.clone();
        self.backend.send(request, move |reply| {
            let before = match reply {
                Ok(Reply::Restored(before)) => before,
                Ok(_) => return,
                Err(problem) => return own.complain(&problem),
            };
            let Some(toast) = ui::toast(&own.group, &tr!("backup-restored")) else { return };
            toast.set_timeout(UNDO_SECONDS);
            toast.set_button_label(Some(&tr!("manage-undo")));
            toast.connect_button_clicked(move |_| {
                let request = Request::Restore { backup: before.clone(), replace: true };
                own.backend.change(request, &own.group);
            });
        });
    }
}

/// `3 March 2026`
fn date(time: i64) -> Option<String> {
    let date = glib::DateTime::from_unix_local(time).ok().filter(|_| time > 0)?;
    date.format("%-e %B %Y").ok().map(|date| isolated(&date))
}
