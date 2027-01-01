//! Pictures of apps and sites, and our own.

use crate::sites::{Fetcher, Found, Job};
use crate::widgets::Tile;
use gtk::prelude::*;
use gtk::{gdk, gio, glib, graphene};
use snitch_core::exe_icon;
use snitch_core::identity::{App, Kind};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

/// Shows the icon of the app, or one for its kind.
pub fn show(image: &gtk::Image, app: &App) {
    forget(image);
    if let Some(file) = file(app) {
        // Unlike with its name, GTK then draws it in the pixels of the screen.
        image.set_from_gicon(&gio::FileIcon::new(&file));
        return;
    }
    if let Some(name) = themed(app) {
        image.set_icon_name(Some(&name));
        return;
    }
    image.set_icon_name(Some(match app.kind {
        Kind::App => "snitch-kind-app-symbolic",
        Kind::Service => "snitch-kind-service-symbolic",
        Kind::Command => "snitch-kind-command-symbolic",
        Kind::Container => "snitch-kind-container-symbolic",
        Kind::Kernel => "snitch-kind-kernel-symbolic",
        Kind::Unknown => "snitch-kind-unknown-symbolic",
    }));
}

fn file(app: &App) -> Option<gio::File> {
    let icon = app.icon.as_deref().and_then(exe_icon::resolve)?;
    let path = Path::new(&icon);
    (path.is_absolute() && path.exists()).then(|| gio::File::for_path(path))
}

fn themed(app: &App) -> Option<String> {
    let theme = gtk::IconTheme::for_display(&gdk::Display::default()?);
    names(app).into_iter().find(|name| theme.has_icon(name))
}

/// The address of a file, for a program that shows it for us: some know no themes. Or else
/// its name in the theme.
pub fn for_desktop(app: &App) -> Option<String> {
    let in_theme = |name: &String| {
        let theme = gtk::IconTheme::for_display(&gdk::Display::default()?);
        let (size, scale) = (64, 1);
        let (direction, flags) = (gtk::TextDirection::None, gtk::IconLookupFlags::empty());
        theme.lookup_icon(name, &[], size, scale, direction, flags).file()
    };
    let name = themed(app);
    let file = file(app).or_else(|| name.as_ref().and_then(in_theme));
    file.filter(gio::File::is_native).map(|file| file.uri().into()).or(name)
}

/// What its icon could be called in the theme.
fn names(app: &App) -> Vec<String> {
    let mut names: Vec<String> = app.icon.clone().into_iter().collect();
    if matches!(app.kind, Kind::App | Kind::Service | Kind::Command) {
        let id = app.id.split_once(':').map_or(app.id.as_str(), |(_, id)| id);
        let file = id.rsplit('/').next().unwrap_or(id);
        names.extend([file.to_owned(), app.name.clone(), app.name.to_lowercase()]);
        if app.id.starts_with("steam:") {
            names.push("steam".into());
        } else if app.id.starts_with("windows:") {
            names.push("wine".into());
        }
    }
    names.retain(|name| !name.is_empty() && !name.contains('/'));
    names
}

/// One of ours, in an image that may have shown something else before.
pub fn show_symbol(image: &gtk::Image, name: &str) {
    forget(image);
    image.set_icon_name(Some(&format!("snitch-{name}-symbolic")));
}

/// Shows the flag of a country, by its code of two letters. There are no pictures of them
/// here, as the fonts of most systems have all.
pub fn show_flag(image: &gtk::Image, code: &str) {
    forget(image);
    let letters = code.bytes().filter(u8::is_ascii_alphabetic).filter_map(|letter| {
        char::from_u32(0x1F1E6 + u32::from(letter.to_ascii_uppercase() - b'A'))
    });
    let layout = image.create_pango_layout(Some(&letters.collect::<String>()));
    let (width, height) = layout.pixel_size();
    if code.len() != 2 || layout.unknown_glyphs_count() > 0 || width == 0 || height == 0 {
        show_symbol(image, "country");
        return;
    }
    // Large, and then as small as needed.
    const SIZE: f32 = 64.0;
    let scale = SIZE / width.max(height) as f32;
    let snapshot = gtk::Snapshot::new();
    snapshot.translate(&graphene::Point::new(
        (SIZE - width as f32 * scale) / 2.0,
        (SIZE - height as f32 * scale) / 2.0,
    ));
    snapshot.scale(scale, scale);
    snapshot.append_layout(&layout, &image.color());
    let size = graphene::Size::new(SIZE, SIZE);
    image.set_paintable(snapshot.to_paintable(Some(&size)).as_ref());
}

/// Shows the icon of a site: at first its letter, and the real one as soon as there is one.
pub fn show_site(image: &gtk::Image, domain: &str) {
    if domain.parse::<std::net::IpAddr>().is_ok() {
        show_symbol(image, "globe");
        return;
    }
    SITES.with(|sites| {
        let key = image.as_ptr() as usize;
        sites.images.borrow_mut().insert(key, (image.downgrade(), domain.to_owned()));
        sites.draw(image, domain);
        sites.look_soon();
    });
}

fn forget(image: &gtk::Image) {
    SITES.with(|sites| sites.images.borrow_mut().remove(&(image.as_ptr() as usize)));
}

/// Of these domains, those that may be fetched, and all that something is denied to.
type Ask = Box<dyn Fn(&[String]) -> (HashSet<String>, HashSet<String>)>;

/// How many at a time.
const THREADS: usize = 2;

enum Known {
    Icon(gdk::Texture),
    Nothing,
    /// A thread has it.
    Waiting,
    /// Not kept from before, and it was not allowed to fetch it. That can change.
    NotAllowed,
}

#[derive(Default)]
pub struct Sites {
    /// Which domain an image is for, by its address in memory.
    images: RefCell<HashMap<usize, (glib::WeakRef<gtk::Image>, String)>>,
    known: RefCell<HashMap<String, Known>>,
    ask: RefCell<Option<Ask>>,
    /// Without these there is no network: in the demo.
    threads: RefCell<Option<(Fetcher, mpsc::Sender<Job>)>>,
    on: Cell<bool>,
    soon: Cell<bool>,
}

thread_local! {
    static SITES: Rc<Sites> = Rc::default();
}

/// From now on icons may be fetched, when they are turned on as well.
pub fn start_sites(ask: impl Fn(&[String]) -> (HashSet<String>, HashSet<String>) + 'static) {
    let fetcher = Fetcher::new();
    let (jobs, waiting) = mpsc::channel::<Job>();
    let waiting = Arc::new(Mutex::new(waiting));
    for at in 0..THREADS {
        let (fetcher, waiting) = (fetcher.clone(), waiting.clone());
        let work = move || {
            if at == 0 {
                fetcher.clean();
            }
            loop {
                let job = match waiting.lock() {
                    Ok(waiting) => waiting.recv(),
                    Err(_) => return,
                };
                let Ok(job) = job else { return };
                let found = fetcher.run(&job);
                glib::idle_add_once(move || {
                    SITES.with(|sites| sites.found(&job.domain, found));
                });
            }
        };
        if let Err(problem) = std::thread::Builder::new().name("sites".into()).spawn(work) {
            eprintln!("linux-snitch: no icons of sites: {problem}");
        }
    }
    SITES.with(|sites| {
        sites.ask.replace(Some(Box::new(ask)));
        sites.threads.replace(Some((fetcher, jobs)));
    });
}

/// As in the settings.
pub fn set_sites(on: bool) {
    SITES.with(|sites| {
        if let Some((fetcher, _)) = &*sites.threads.borrow() {
            fetcher.on.store(on, Ordering::Relaxed);
        }
        if sites.on.replace(on) != on {
            sites.draw_all(None);
        }
        sites.look_soon();
    });
}

/// After scrolling, or when something may be allowed now that was not.
pub fn look_for_sites() {
    SITES.with(Sites::look_soon);
}

impl Sites {
    fn draw(&self, image: &gtk::Image, domain: &str) {
        let tile = match self.known.borrow().get(domain) {
            Some(Known::Icon(texture)) if self.on.get() => Tile::icon(texture.clone()),
            _ => Tile::letter(image, domain),
        };
        image.set_paintable(Some(&tile));
    }

    fn draw_all(&self, only: Option<&str>) {
        for (image, domain) in self.images.borrow().values() {
            if only.is_none_or(|only| only == domain)
                && let Some(image) = image.upgrade()
            {
                self.draw(&image, domain);
            }
        }
    }

    fn found(&self, domain: &str, found: Found) {
        let known = match found {
            Found::Icon(png) => gdk::Texture::from_bytes(&glib::Bytes::from_owned(png))
                .map_or(Known::Nothing, Known::Icon),
            Found::Nothing => Known::Nothing,
            Found::Unknown => Known::NotAllowed,
        };
        let icon = matches!(known, Known::Icon(_));
        self.known.borrow_mut().insert(domain.to_owned(), known);
        if icon {
            self.draw_all(Some(domain));
        }
        self.look();
    }

    /// Not at once: while scrolling, most rows are gone again a moment later.
    fn look_soon(self: &Rc<Self>) {
        if self.threads.borrow().is_none() || self.soon.replace(true) {
            return;
        }
        let sites = Rc::downgrade(self);
        glib::timeout_add_local_once(Duration::from_millis(250), move || {
            if let Some(sites) = sites.upgrade() {
                sites.soon.set(false);
                sites.look();
            }
        });
    }

    /// Gives the threads what is on the screen now. There is no queue, so nothing is
    /// fetched that has been scrolled away since.
    fn look(&self) {
        let threads = self.threads.borrow();
        let (Some((_, jobs)), true) = (&*threads, self.on.get()) else { return };
        self.images.borrow_mut().retain(|_, (image, _)| image.upgrade().is_some());
        let mut known = self.known.borrow_mut();
        let busy = known.values().filter(|known| matches!(known, Known::Waiting)).count();
        if busy >= THREADS {
            return;
        }
        let mut wanted: Vec<String> = Vec::new();
        for (image, domain) in self.images.borrow().values() {
            if matches!(known.get(domain), None | Some(Known::NotAllowed))
                && !wanted.contains(domain)
                && image.upgrade().is_some_and(|image| on_screen(&image))
            {
                wanted.push(domain.clone());
            }
        }
        if wanted.is_empty() {
            return;
        }
        let Some((fine, against)) = self.ask.borrow().as_ref().map(|ask| ask(&wanted)) else {
            return;
        };
        let against = Arc::new(against);
        wanted.retain(|domain| !known.contains_key(domain) || fine.contains(domain));
        for domain in wanted.into_iter().take(THREADS - busy) {
            let fetch = fine.contains(&domain);
            known.insert(domain.clone(), Known::Waiting);
            // They only end with the program.
            let _ = jobs.send(Job { domain, fetch, against: against.clone() });
        }
    }
}

/// Lists also have rows outside of what can be seen.
fn on_screen(image: &gtk::Image) -> bool {
    if !image.is_mapped() {
        return false;
    }
    let mut inside = image.ancestor(gtk::ScrolledWindow::static_type());
    while let Some(view) = inside {
        let seen = graphene::Rect::new(0.0, 0.0, view.width() as f32, view.height() as f32);
        if image.compute_bounds(&view).is_none_or(|place| place.intersection(&seen).is_none()) {
            return false;
        }
        inside = view.parent().and_then(|above| above.ancestor(gtk::ScrolledWindow::static_type()));
    }
    true
}

pub fn symbol(name: &str) -> gtk::Image {
    gtk::Image::from_icon_name(&format!("snitch-{name}-symbolic"))
}

/// A flat button with one of our icons. The text is for the tooltip and for those who
/// cannot see the icon.
pub fn button<B>(name: &str, text: &str) -> B
where
    B: IsA<gtk::Widget> + IsA<gtk::Accessible> + IsA<glib::Object> + glib::object::IsClass,
{
    let button: B = glib::Object::builder()
        .property("icon-name", format!("snitch-{name}-symbolic"))
        .property("tooltip-text", text)
        .property("focus-on-click", false)
        .build();
    button.add_css_class("flat");
    button.update_property(&[gtk::accessible::Property::Label(text)]);
    button
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_in_the_theme() {
        let app = |id: &str, name: &str, icon: Option<&str>, kind| App {
            id: id.into(),
            name: name.into(),
            icon: icon.map(Into::into),
            kind,
        };
        let git = app("command:/usr/bin/git", "git", None, Kind::Command);
        assert_eq!(names(&git)[0], "git");
        let code = app("app:code", "Visual Studio Code", Some("vscode"), Kind::App);
        assert_eq!(names(&code)[..2], ["vscode", "code"]);
        assert!(names(&App::unknown()).is_empty());
        assert!(names(&App::kernel()).is_empty());
    }
}
