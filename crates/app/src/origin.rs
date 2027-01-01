//! Where a program comes from: the package that its file belongs to, who made or signed that,
//! and whether the file is still the same. macOS has signatures in each program for this;
//! on Linux the package manager knows.
//!
//! Package managers are asked as the user and only when somebody looks, never by the service.

use gtk::{gio, glib};
use snitch_core::identity::Kind;
use snitch_core::protocol::Entry;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

/// Large packages are read as a whole to compare them.
const PATIENCE: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Nix,
    Debian,
    Rpm,
    Arch,
    Flatpak,
    Snap,
    Steam,
    AppImage,
    /// Downloaded or made by hand.
    Nobody,
}

impl Source {
    pub fn key(self) -> &'static str {
        match self {
            Self::Nix => "origin-nix",
            Self::Debian => "origin-debian",
            Self::Rpm => "origin-rpm",
            Self::Arch => "origin-arch",
            Self::Flatpak => "origin-flatpak",
            Self::Snap => "origin-snap",
            Self::Steam => "origin-steam",
            Self::AppImage => "origin-appimage",
            Self::Nobody => "origin-nobody",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    pub source: Source,
    /// With its version.
    pub package: String,
    /// Who made it, or the shop that it is from.
    pub from: String,
    /// Keys whose signatures were checked.
    pub signed: Vec<String>,
    pub built_here: bool,
    /// Is the file as it was installed? `None`: nobody can tell.
    pub same: Option<bool>,
}

impl Origin {
    fn new(source: Source) -> Self {
        Self {
            source,
            package: String::new(),
            from: String::new(),
            signed: Vec::new(),
            built_here: false,
            same: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Found {
    Searching,
    Known(Origin),
}

/// The file, and when it was changed.
type Asked = (String, String, Option<std::time::SystemTime>);

#[derive(Default)]
pub struct Origins {
    known: RefCell<HashMap<Asked, Origin>>,
    /// One after the other, as going through the list would start many.
    searching: Cell<bool>,
}

impl Origins {
    /// Of the program of these connections, if it is only one. Calls `found` when there is
    /// more to say than now.
    pub fn of(self: &Rc<Self>, entries: &[&Entry], found: impl Fn() + 'static) -> Option<Found> {
        let (first, others) = entries.split_first()?;
        let same = |entry: &&Entry| entry.path == first.path && entry.app.id == first.app.id;
        // The files of containers are others than those with the same names here.
        let ours = matches!(first.app.kind, Kind::App | Kind::Service | Kind::Command);
        if !ours || !first.path.starts_with('/') || !others.iter().all(same) {
            return None;
        }
        if crate::is_demo() {
            return Some(Found::Known(invented(first)));
        }
        let changed = std::fs::metadata(&first.path).and_then(|file| file.modified()).ok();
        let asked = (first.path.clone(), first.app.id.clone(), changed);
        if let Some(origin) = self.known.borrow().get(&asked) {
            return Some(Found::Known(origin.clone()));
        }
        if !self.searching.replace(true) {
            let this = self.clone();
            glib::spawn_future_local(async move {
                let origin = search(&asked.0, &asked.1).await;
                this.known.borrow_mut().insert(asked, origin);
                this.searching.set(false);
                found();
            });
        }
        Some(Found::Searching)
    }
}

async fn search(path: &str, app: &str) -> Origin {
    if let Some(store) = nix_path(path) {
        return nix(store).await;
    }
    if let Some(origin) = by_place(path) {
        return origin;
    }
    if let Some(name) = flatpak_id(path, app) {
        return flatpak(name).await;
    }
    if let Some(name) = path.strip_prefix("/snap/").and_then(|rest| rest.split('/').next()) {
        let text = run(&["snap", "list", name]).await.unwrap_or_default();
        return snap(name, &text);
    }
    // Names with these would be patterns for dpkg.
    if Path::new("/var/lib/dpkg/status").exists()
        && !path.contains(['*', '?', '[', '\\'])
        && let Some(origin) = debian(path).await
    {
        return origin;
    }
    if Path::new("/var/lib/pacman/local").exists()
        && let Some(origin) = arch(path).await
    {
        return origin;
    }
    let places = ["/usr/lib/sysimage/rpm", "/var/lib/rpm"];
    if places.iter().any(|place| Path::new(place).exists())
        && let Some(origin) = rpm(path).await
    {
        return origin;
    }
    Origin::new(Source::Nobody)
}

/// What it says, also if it ends with an error, as that can only mean that a file changed.
async fn run(command: &[&str]) -> Option<String> {
    run_code(command).await.map(|(text, _)| text)
}

async fn run_code(command: &[&str]) -> Option<(String, i32)> {
    // pacman tells there which files changed, but also warns about other things.
    let errors = if command.contains(&"-Qkk") {
        gio::SubprocessFlags::STDERR_MERGE
    } else {
        gio::SubprocessFlags::STDERR_SILENCE
    };
    let flags = gio::SubprocessFlags::STDOUT_PIPE | errors;
    let launcher = gio::SubprocessLauncher::new(flags);
    launcher.setenv("LC_ALL", "C.UTF-8", true);
    let command: Vec<&OsStr> = command.iter().map(OsStr::new).collect();
    let process = launcher.spawn(&command).ok()?;
    match glib::future_with_timeout(PATIENCE, process.communicate_future(None)).await {
        Ok(Ok((Some(text), _))) => {
            let text = String::from_utf8_lossy(&text).into_owned();
            Some((text, if process.has_exited() { process.exit_status() } else { -1 }))
        }
        Ok(_) => None,
        Err(_) => {
            process.force_exit();
            None
        }
    }
}

// ── Nix ──────────────────────────────────────────────────────────

fn nix_path(path: &str) -> Option<&str> {
    let name = path.strip_prefix("/nix/store/")?.split('/').next()?;
    (name.len() > 33).then(|| &path[.."/nix/store/".len() + name.len()])
}

async fn nix(store: &str) -> Origin {
    let nix = ["nix", "--extra-experimental-features", "nix-command"];
    let ask = |words: &[&'static str]| {
        let words: Vec<String> =
            nix.iter().chain(words).copied().chain([store]).map(str::to_owned).collect();
        async move { run_code(&words.iter().map(String::as_str).collect::<Vec<_>>()).await }
    };
    let keys = ask(&["path-info", "--sigs"]).await.filter(|(_, code)| *code == 0);
    let checked = ask(&["store", "verify"]).await.map(|(_, code)| code);
    nix_origin(store, keys.map(|(text, _)| text).as_deref(), checked)
}

/// `checked` is a sum: 1 if the files differ, 2 if nobody who is trusted signed them.
fn nix_origin(store: &str, keys: Option<&str>, checked: Option<i32>) -> Origin {
    let name = store.rsplit('/').next().and_then(|name| name.get(33..)).unwrap_or_default();
    let mut origin = Origin { package: named(name), ..Origin::new(Source::Nix) };
    let checked = checked.filter(|code| (0..4).contains(code));
    origin.same = checked.map(|code| code & 1 == 0);
    if checked.is_some_and(|code| code & 2 == 0) {
        let words = || keys.unwrap_or_default().split_whitespace();
        origin.built_here = words().any(|word| word == "ultimate");
        let keys = words().filter(|word| !word.starts_with('/'));
        let names = keys.filter_map(|word| word.split_once(':')).map(|(name, _)| name.to_owned());
        origin.signed = names.collect();
        // Those who built it here did not have to sign it.
        if origin.built_here {
            origin.signed.clear();
        }
    }
    origin
}

/// `firefox-unwrapped-150.0` is the version 150.0 of firefox-unwrapped.
fn named(name: &str) -> String {
    let digit = |at: &usize| name[at + 1..].starts_with(|c: char| c.is_ascii_digit());
    match name.match_indices('-').map(|(at, _)| at).find(digit) {
        Some(at) => format!("{} {}", &name[..at], &name[at + 1..]),
        None => name.to_owned(),
    }
}

// ── Those of distributions ───────────────────────────────────────

async fn debian(path: &str) -> Option<Origin> {
    // Packages can still say `/bin` or `/lib` for what is a link to them in `/usr`.
    let short = path
        .strip_prefix("/usr")
        .filter(|rest| ["/bin/", "/sbin/", "/lib"].iter().any(|start| rest.starts_with(start)));
    for path in std::iter::once(path).chain(short) {
        let Some((text, 0)) = run_code(&["dpkg-query", "-S", "--", path]).await else { continue };
        let Some(package) = debian_package(&text, path) else { continue };
        let format = "-f=${Version}\n${Maintainer}\n";
        let about = run(&["dpkg-query", "-W", format, "--", package]).await.unwrap_or_default();
        // Without a checksum, nothing is said about the file.
        let name = package.split(':').next().unwrap_or(package);
        let sums = [package, name].into_iter().find_map(|name| {
            std::fs::read_to_string(format!("/var/lib/dpkg/info/{name}.md5sums")).ok()
        });
        let mut origin = debian_origin(name, &about);
        if sums.is_some_and(|sums| has_sum(&sums, path)) {
            let checked = run(&["dpkg", "--verify", "--", package]).await;
            origin.same = checked.map(|text| !differs(&text, path));
        }
        return Some(origin);
    }
    None
}

/// `firefox: /usr/lib/firefox/firefox`, or several packages with commas.
fn debian_package<'a>(text: &'a str, path: &str) -> Option<&'a str> {
    text.lines()
        .filter(|line| !line.starts_with("diversion "))
        .filter_map(|line| line.split_once(": "))
        .find(|(_, file)| *file == path)
        .and_then(|(packages, _)| packages.split(", ").next())
}

fn debian_origin(name: &str, about: &str) -> Origin {
    let mut lines = about.lines();
    let version = lines.next().unwrap_or_default();
    let from = without_address(lines.next().unwrap_or_default());
    Origin { package: format!("{name} {version}"), from, ..Origin::new(Source::Debian) }
}

fn has_sum(sums: &str, path: &str) -> bool {
    let files = sums.lines().filter_map(|line| line.split_once("  "));
    files.map(|(_, file)| file).any(|file| path.strip_prefix('/') == Some(file))
}

/// dpkg and rpm have the same lines: `??5??????   /usr/bin/curl`, with a 5 for the checksum.
fn differs(text: &str, path: &str) -> bool {
    let of_it = |line: &&str| line.strip_suffix(path).is_some_and(|rest| rest.ends_with(' '));
    text.lines()
        .filter(of_it)
        .any(|line| line.starts_with("missing") || line.as_bytes().get(2) == Some(&b'5'))
}

fn without_address(name: &str) -> String {
    name.split(" <").next().unwrap_or(name).trim().to_owned()
}

async fn rpm(path: &str) -> Option<Origin> {
    let format = "--qf=%{NAME} %{VERSION}-%{RELEASE}\n%{VENDOR}\n";
    let (text, code) = run_code(&["rpm", "-q", format, "-f", path]).await?;
    if code != 0 {
        return None;
    }
    let mut origin = rpm_origin(&text)?;
    let checked = run(&["rpm", "-V", "--nodeps", "--noscripts", "-f", path]).await;
    origin.same = checked.map(|text| !differs(&text, path));
    Some(origin)
}

fn rpm_origin(text: &str) -> Option<Origin> {
    let mut lines = text.lines();
    let package = lines.next().filter(|line| !line.is_empty())?.to_owned();
    let from = lines.next().filter(|from| *from != "(none)").unwrap_or_default().to_owned();
    Some(Origin { package, from, ..Origin::new(Source::Rpm) })
}

async fn arch(path: &str) -> Option<Origin> {
    let (name, code) = run_code(&["pacman", "-Qqo", "--", path]).await?;
    let name = name.trim();
    if code != 0 || name.is_empty() || name.contains(char::is_whitespace) {
        return None;
    }
    let mut origin = arch_origin(&run(&["pacman", "-Qi", "--", name]).await?);
    let checked = run(&["pacman", "-Qkk", "--", name]).await;
    origin.same = checked.map(|text| !arch_differs(&text, path));
    Some(origin)
}

fn arch_origin(text: &str) -> Origin {
    let fact = |wanted: &str| {
        let facts = text.lines().filter_map(|line| line.split_once(" : "));
        let found = facts.filter(|(name, _)| name.trim() == wanted).map(|(_, value)| value.trim());
        found.take(1).collect::<String>()
    };
    let from = without_address(&fact("Packager"));
    Origin {
        package: format!("{} {}", fact("Name"), fact("Version")),
        from: if from == "Unknown Packager" { String::new() } else { from },
        ..Origin::new(Source::Arch)
    }
}

fn arch_differs(text: &str, path: &str) -> bool {
    let what = ["checksum mismatch", "Size mismatch", "No such file"];
    text.lines()
        .filter_map(|line| line.split_once(path)?.1.strip_prefix(" ("))
        .any(|problem| what.iter().any(|what| problem.contains(what)))
}

// ── Those of apps ────────────────────────────────────────────────

fn by_place(path: &str) -> Option<Origin> {
    let steam = path.contains("/steamapps/common/");
    let image = path.starts_with("/tmp/.mount_") || path.to_lowercase().ends_with(".appimage");
    let source = match (steam, image) {
        (true, _) => Source::Steam,
        (_, true) => Source::AppImage,
        _ => return None,
    };
    Some(Origin::new(source))
}

/// In its sandbox, `/app` is the app, and other paths are not those of this computer.
fn flatpak_id<'a>(path: &str, app: &'a str) -> Option<&'a str> {
    let name = app.strip_prefix("app:")?;
    let own = glib::user_data_dir().join("flatpak/app");
    let places = [Path::new("/var/lib/flatpak/app"), &own];
    let installed = || places.iter().any(|place| place.join(name).is_dir());
    let inside = path.starts_with("/app/") || !Path::new(path).exists();
    (inside && name.contains('.') && !name.contains('/') && installed()).then_some(name)
}

async fn flatpak(name: &str) -> Origin {
    let text = run(&["flatpak", "info", name]).await.unwrap_or_default();
    flatpak_origin(name, &text)
}

fn flatpak_origin(name: &str, text: &str) -> Origin {
    let fact = |wanted: &str| {
        let facts = text.lines().filter_map(|line| line.split_once(": "));
        let found = facts.filter(|(name, _)| name.trim() == wanted).map(|(_, value)| value.trim());
        found.take(1).collect::<String>()
    };
    let package = format!("{name} {}", fact("Version")).trim_end().to_owned();
    Origin { package, from: fact("Origin"), ..Origin::new(Source::Flatpak) }
}

/// Columns: name, version, revision, channel, publisher and notes.
fn snap(name: &str, text: &str) -> Origin {
    let line = text.lines().map(|line| line.split_whitespace().collect::<Vec<_>>());
    let line = line.into_iter().find(|parts| parts.first() == Some(&name)).unwrap_or_default();
    let part = |at: usize| line.get(at).copied().unwrap_or_default();
    Origin {
        package: format!("{name} {}", part(1)).trim_end().to_owned(),
        // Stars and check marks say how well it is known.
        from: part(4).trim_end_matches(['*', '✓', '✪']).to_owned(),
        ..Origin::new(Source::Snap)
    }
}

fn invented(entry: &Entry) -> Origin {
    let name = entry.path.rsplit('/').next().unwrap_or_default();
    let version = format!("{}.{}.1-1", 1 + name.len() % 7, name.len());
    match entry.path.as_str() {
        path if path.starts_with("/opt/code") => Origin::new(Source::Nobody),
        path => Origin {
            package: format!("{name} {version}"),
            from: "Example Linux Developers".into(),
            same: Some(!path.contains("spotify")),
            ..Origin::new(Source::Debian)
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STORE: &str = "/nix/store/bx3rs81wwi6r6q8ygvs9jwdd6q24j2vd-curl-8.23.0-bin";

    #[test]
    fn from_nix() {
        assert_eq!(nix_path(&format!("{STORE}/bin/curl")), Some(STORE));
        assert_eq!(nix_path("/nix/store/short"), None);
        assert_eq!(nix_path("/usr/bin/curl"), None);
        let keys = format!("{STORE}\tcache.nixos.org-1:abc+/= mine-2:def\n");
        let origin = nix_origin(STORE, Some(&keys), Some(0));
        assert_eq!(origin.package, "curl 8.23.0-bin");
        assert_eq!(origin.signed, ["cache.nixos.org-1", "mine-2"]);
        assert_eq!((origin.same, origin.built_here), (Some(true), false));
        let bad = nix_origin(STORE, Some(&keys), Some(3));
        assert_eq!((bad.same, bad.signed.len()), (Some(false), 0), "nobody trusted signed it");
        let here = nix_origin(STORE, Some(&format!("{STORE}\tultimate\n")), Some(0));
        assert!(here.built_here);
        let unknown = nix_origin(STORE, Some(&keys), None);
        assert_eq!((unknown.same, unknown.signed.len()), (None, 0), "nothing was checked");
    }

    /// What the package manager of this computer says about the file in `LINUX_SNITCH_FILE`.
    #[test]
    #[ignore = "needs a package manager"]
    fn from_this_computer() {
        let file = std::env::var("LINUX_SNITCH_FILE").unwrap();
        let origin = glib::MainContext::new().block_on(search(&file, "command:x"));
        println!("{origin:?}");
        assert_ne!(origin.source, Source::Nobody);
        assert_eq!(origin.same, Some(true));
    }

    #[test]
    fn names_and_versions() {
        assert_eq!(named("firefox-unwrapped-150.0"), "firefox-unwrapped 150.0");
        assert_eq!(named("system-path"), "system-path");
        assert_eq!(named("a-"), "a-");
    }

    #[test]
    fn from_debian() {
        let text = "diversion by dash from: /bin/sh\ncurl: /usr/bin/curl\n";
        assert_eq!(debian_package(text, "/usr/bin/curl"), Some("curl"));
        let text = "libc6:amd64, libc6:i386: /usr/share/doc/libc6\n";
        assert_eq!(debian_package(text, "/usr/share/doc/libc6"), Some("libc6:amd64"));
        assert_eq!(debian_package("curl: /usr/bin/curl2", "/usr/bin/curl"), None);
        let origin = debian_origin("curl", "8.14.1-2\nDebian Curl <a@example.org>\n");
        assert_eq!((&*origin.package, &*origin.from), ("curl 8.14.1-2", "Debian Curl"));
        assert!(has_sum("00ff  usr/bin/curl\n", "/usr/bin/curl"));
        assert!(!has_sum("00ff  usr/bin/curl2\n", "/usr/bin/curl"));
    }

    #[test]
    fn files_that_changed() {
        let text = "??5?????? c /etc/curlrc\n??5??????   /usr/bin/curl\n.......T.  /usr/bin/git\n\
            missing     /usr/bin/gone\n";
        assert!(differs(text, "/usr/bin/curl") && differs(text, "/usr/bin/gone"));
        assert!(!differs(text, "/usr/bin/git"), "only its time");
        assert!(!differs(text, "/bin/curl") && !differs("", "/usr/bin/curl"));
        let text = "warning: git: /usr/bin/git (Modification time mismatch)\n\
            warning: curl: /usr/bin/curl (SHA256 checksum mismatch)\n";
        assert!(arch_differs(text, "/usr/bin/curl"));
        assert!(!arch_differs(text, "/usr/bin/git") && !arch_differs(text, "/usr/bin/cur"));
    }

    #[test]
    fn from_others() {
        let origin = rpm_origin("curl 8.15.0-2.fc43\nFedora Project\n").unwrap();
        assert_eq!((&*origin.package, &*origin.from), ("curl 8.15.0-2.fc43", "Fedora Project"));
        assert_eq!(rpm_origin("a 1-1\n(none)\n").unwrap().from, "");
        let text = "Name            : curl\nVersion         : 8.15.0-1\n\
            Description     : a : b\nPackager        : Some One <one@example.org>\n";
        let origin = arch_origin(text);
        assert_eq!((&*origin.package, &*origin.from), ("curl 8.15.0-1", "Some One"));
        let text =
            "\n  Weather - Show it\n\n      ID: org.a.B\n Version: 48.0\n  Origin: flathub\n";
        let origin = flatpak_origin("org.a.B", text);
        assert_eq!((&*origin.package, &*origin.from), ("org.a.B 48.0", "flathub"));
        let text = "Name  Version  Rev  Tracking  Publisher  Notes\nfirefox 150.0-1 7 latest/stable mozilla** -\n";
        let origin = snap("firefox", text);
        assert_eq!((&*origin.package, &*origin.from), ("firefox 150.0-1", "mozilla"));
        assert_eq!(snap("gone", "error: no matching snaps").package, "gone");
        let game = by_place("/home/a/.steam/steamapps/common/Game/game").unwrap();
        assert_eq!(game.source, Source::Steam);
        assert_eq!(by_place("/usr/bin/curl"), None);
    }
}
