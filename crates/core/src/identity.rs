//! Which program is it? The answer has to stay the same after an update and a restart,
//! because rules are kept under it.
//!
//! The control group comes first: desktops put each app in one of its own, with everything
//! that the app starts, and a sandbox in front of it does not change that. Then the program
//! file, or the script if the file is an interpreter. Before all that come programs that are
//! known to connect for another one, see [`helpers`].

use crate::helpers;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    App,
    Service,
    Command,
    Container,
    Kernel,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct App {
    /// What rules refer to, such as `app:org.mozilla.firefox`.
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    pub kind: Kind,
}

impl App {
    pub fn unknown() -> Self {
        Self::new("unknown", "Unknown process", Kind::Unknown)
    }
    /// Linux Snitch itself. It shows its own connections as those of others.
    pub fn ours() -> Self {
        let app = Self::new("app:io.github.abdulrahman1s.LinuxSnitch", "Linux Snitch", Kind::App);
        Self { icon: Some("io.github.abdulrahman1s.LinuxSnitch".into()), ..app }
    }
    /// Our resolver. Apart from the others, as it asks for all programs, and its rule goes
    /// before block lists.
    fn our_resolver() -> Self {
        let app = Self::new("service:linux-snitch-dns", "Linux Snitch DNS", Kind::Service);
        Self { icon: Self::ours().icon, ..app }
    }
    pub fn kernel() -> Self {
        Self::new("kernel", "Linux kernel", Kind::Kernel)
    }
    pub fn container(name: &str) -> Self {
        Self::new(&format!("container:{name}"), &title(name), Kind::Container)
    }
    fn new(id: &str, name: &str, kind: Kind) -> Self {
        Self { id: id.into(), name: name.into(), icon: None, kind }
    }
}

/// What is known about a process.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    /// As in `/proc/PID/cgroup`, without the `0::`.
    pub cgroup: String,
    pub program: Program,
    /// Its name in Flatpak, from the file that this puts into each sandbox.
    pub flatpak: Option<String>,
    /// Who started it, and who started that. Only if [`helpers::works_for_others`].
    pub parents: Vec<Program>,
    /// The Windows programs that share the folder of this [server](helpers::is_wineserver).
    pub windows: Vec<String>,
    /// Where Wine keeps the drives of these programs.
    pub wine_folder: Option<String>,
    /// What Steam tells Wine about the game.
    pub steam_folder: Option<String>,
    /// What Steam knows about the game in that [folder](helpers::steam_folder).
    pub steam_game: Option<helpers::SteamGame>,
}

impl Facts {
    /// What is left if only the control group counts.
    fn without_program(&self) -> Self {
        Self { cgroup: self.cgroup.clone(), ..Self::default() }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Program {
    /// Empty for a thread of the kernel.
    pub path: String,
    pub arguments: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub app: App,
    /// The program file without what changes in an update. Empty if it is unknown.
    pub process: String,
    /// The terminal that it was started in.
    pub via: Option<String>,
}

/// An app as its `.desktop` file describes it.
#[derive(Clone, Debug, Default)]
pub struct Desktop {
    pub id: String,
    pub name: String,
    pub icon: Option<String>,
    /// The name of the program file.
    pub program: String,
    pub terminal: bool,
}

impl Desktop {
    pub fn parse(id: &str, text: &str) -> Option<Self> {
        let mut entry = Self { id: id.into(), ..Self::default() };
        let mut inside = false;
        let mut hidden = false;
        for line in text.lines() {
            if line.starts_with('[') {
                inside = line.trim() == "[Desktop Entry]";
                continue;
            }
            let Some((key, value)) = line.split_once('=').filter(|_| inside) else { continue };
            let value = value.trim();
            match key.trim() {
                "Name" => entry.name = value.into(),
                "Icon" => entry.icon = Some(value.into()),
                "Exec" => entry.program = program(value),
                "Categories" => entry.terminal = value.split(';').any(|c| c == "TerminalEmulator"),
                "Hidden" => hidden = value == "true",
                _ => {}
            }
        }
        (!entry.name.is_empty() && !hidden).then_some(entry)
    }

    fn app(&self) -> App {
        App {
            id: format!("app:{}", self.id),
            name: self.name.clone(),
            icon: self.icon.clone(),
            kind: Kind::App,
        }
    }
}

/// The name of the program in an `Exec` line, which may start with `env A=B`.
fn program(exec: &str) -> String {
    exec.split_whitespace()
        .map(|word| word.trim_matches('"'))
        .find(|word| !word.contains('=') && !word.ends_with("env"))
        .map(|word| unwrapped(word.rsplit('/').next().unwrap_or(word)).to_owned())
        .unwrap_or_default()
}

#[derive(Debug, Default)]
pub struct Desktops {
    entries: Vec<Desktop>,
    names: HashMap<String, usize>,
    programs: HashMap<String, usize>,
}

impl Desktops {
    pub fn new(entries: Vec<Desktop>) -> Self {
        let mut result = Self::default();
        for (at, entry) in entries.iter().enumerate() {
            let id = entry.id.to_lowercase();
            // `ghostty` of `com.mitchellh.ghostty`.
            if let Some((_, last)) = id.rsplit_once('.') {
                result.names.entry(last.to_owned()).or_insert(at);
            }
            if !entry.program.is_empty() && interpreter(&entry.program).is_none() {
                result.programs.entry(entry.program.clone()).or_insert(at);
            }
        }
        // A full name goes before the last part of another.
        for (at, entry) in entries.iter().enumerate() {
            result.names.insert(entry.id.to_lowercase(), at);
        }
        result.entries = entries;
        result
    }

    fn named(&self, name: &str) -> Option<&Desktop> {
        self.names.get(&name.to_lowercase()).map(|at| &self.entries[*at])
    }

    fn running(&self, program: &str) -> Option<&Desktop> {
        self.programs.get(program).map(|at| &self.entries[*at])
    }
}

/// What a control group says about who owns it.
#[derive(Debug, PartialEq, Eq)]
enum Group {
    /// Possible names of the app, the best first.
    App(Vec<String>),
    /// Of the system, or of a user.
    Service(String),
    Container(String),
    Other,
}

fn group(path: &str) -> Group {
    for part in path.split('/').rev() {
        if let Some(name) = part.strip_prefix("lxc.payload.") {
            return Group::Container(name.into());
        }
        let Some((unit, kind)) = part.rsplit_once('.') else { continue };
        if !matches!(kind, "scope" | "service") {
            continue;
        }
        for (prefix, label) in [("docker-", "docker"), ("libpod-", "podman"), ("crio-", "crio")] {
            if let Some(id) = unit.strip_prefix(prefix).filter(|id| id.len() == 64) {
                return Group::Container(format!("{label}-{}", &id[..12]));
            }
        }
        if let Some(machine) = unit.strip_prefix("machine-") {
            // `machine-qemu\x2d1\x2dwindows`
            let machine = unescaped(machine);
            return Group::Container(machine.splitn(3, '-').last().unwrap_or(&machine).into());
        }
        if let Some(app) = unit.strip_prefix("app-") {
            let app = app.split('@').next().unwrap_or(app);
            let app = match app.rsplit_once('-') {
                Some((name, number)) if number.bytes().all(|b| b.is_ascii_digit()) => name,
                _ => app,
            };
            let mut names = vec![unescaped(app)];
            // The name of the desktop may be in front of it.
            names.extend(app.split_once('-').map(|(_, rest)| unescaped(rest)));
            names.extend(app.split_once('-').map(|(first, _)| unescaped(first)));
            return Group::App(names);
        }
        // Nixbox, which runs apps in services of the system.
        if let Some(app) = unit.strip_prefix("sandboxed-") {
            let app = unescaped(app.split('@').next().unwrap_or(app));
            return Group::App(vec![format!("com.sandboxed.{app}"), app]);
        }
        // `snap.firefox.firefox-` and a random number. Their desktop files are `firefox_firefox`.
        if kind == "scope"
            && let Some((snap, app)) = unit.strip_prefix("snap.").and_then(|u| u.split_once('.'))
        {
            let app = app.split('.').next().unwrap_or(app);
            let plain = app.len().checked_sub(37).and_then(|end| app.get(..end)).unwrap_or(app);
            return Group::App(vec![format!("{snap}_{plain}"), snap.into()]);
        }
        if kind == "scope" || unit.starts_with("user@") {
            return Group::Other;
        }
        return Group::Service(unescaped(unit.split('@').next().unwrap_or(unit)));
    }
    Group::Other
}

/// systemd writes `-` inside of names as `\x2d`.
fn unescaped(text: &str) -> String {
    let mut result = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let [first, tail @ ..] = rest {
        let code = tail.get(1..3).and_then(|hex| std::str::from_utf8(hex).ok());
        let code = code.and_then(|hex| u8::from_str_radix(hex, 16).ok());
        if let (b'\\', Some(b'x'), Some(code)) = (first, tail.first(), code) {
            result.push(code);
            rest = &tail[3..];
        } else {
            result.push(*first);
            rest = tail;
        }
    }
    String::from_utf8_lossy(&result).into_owned()
}

/// The path without what an update changes: the hash and version of a package in the Nix
/// store, folders that are only a version or the number of a snap, and the folder of a
/// running AppImage.
pub fn stable_path(path: &str) -> String {
    let path = path.strip_suffix(" (deleted)").unwrap_or(path);
    let mut parts: Vec<&str> = path.split('/').collect();
    if let ["", "nix", "store", package, ..] = parts[..]
        && package.as_bytes().get(32) == Some(&b'-')
    {
        parts.splice(0..4, [package_name(&package[33..])]);
    } else if let ["", "tmp", mount, ..] = parts[..]
        && mount.starts_with(".mount_")
    {
        parts.splice(0..3, ["AppImage"]);
    } else if let ["", "snap", _, number, ..] = &mut parts[..] {
        *number = "*";
    }
    let version = |part: &str| {
        part.contains('.')
            && part.trim_start_matches('v').bytes().all(|b| b.is_ascii_digit() || b == b'.')
    };
    for part in &mut parts {
        if version(part) {
            *part = "*";
        }
    }
    if let Some(last) = parts.last_mut() {
        *last = unwrapped(last);
    }
    parts.join("/")
}

/// `firefox` of `firefox-140.0.2-bin`.
fn package_name(package: &str) -> &str {
    let bytes = package.as_bytes();
    let version = (1..bytes.len().max(1))
        .find(|at| bytes[at - 1] == b'-' && bytes.get(*at).is_some_and(u8::is_ascii_digit));
    version.map_or(package, |at| &package[..at - 1])
}

/// `brave` of `.brave-wrapped`, as Nix calls a program behind a wrapper.
fn unwrapped(name: &str) -> &str {
    let inner = name.trim_end_matches('_');
    inner.strip_prefix('.').and_then(|name| name.strip_suffix("-wrapped")).unwrap_or(name)
}

/// Options of an interpreter that are followed by a value.
fn interpreter(name: &str) -> Option<&'static [&'static str]> {
    let plain = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    Some(match plain {
        "python" | "pypy" => &["-W", "-X", "-Q"],
        "node" | "nodejs" | "bun" | "deno" => &["-r", "--require", "--import", "--loader"],
        "sh" | "bash" | "zsh" | "dash" | "fish" | "ksh" => &["-o", "+o", "-O"],
        "perl" | "ruby" | "luajit" | "lua" | "php" | "Rscript" | "guile" => &["-I"],
        "electron" => &[],
        "java" => &["-cp", "-classpath", "--class-path"],
        _ => return None,
    })
}

/// The file that an interpreter runs, as it was given.
pub(crate) fn script_file<'a>(path: &str, arguments: &'a [String]) -> Option<&'a str> {
    match script(path, arguments)? {
        Script::File(path) => Some(path),
        Script::Module(_) => None,
    }
}

enum Script<'a> {
    File(&'a str),
    Module(&'a str),
}

fn script<'a>(path: &str, arguments: &'a [String]) -> Option<Script<'a>> {
    let path = stable_path(path);
    let program = path.rsplit('/').next().unwrap_or(&path);
    let with_value = interpreter(program)?;
    let mut rest = arguments.iter().skip(1).map(String::as_str);
    while let Some(word) = rest.next() {
        if matches!(word, "-c" | "-e" | "-" | "--eval" | "-p") {
            return None;
        }
        // `python -m http.server`, `java -jar app.jar`
        if matches!(word, "-m" | "-jar") {
            return rest.next().map(if word == "-m" { Script::Module } else { Script::File });
        }
        if with_value.contains(&word) {
            rest.next();
        } else if !word.starts_with(['-', '+']) {
            let command = matches!(word, "run" | "x") && matches!(program, "deno" | "bun");
            if !command {
                return Some(Script::File(word));
            }
        }
    }
    None
}

/// What people call a script: `npm` for `npm/bin/npm-cli.js`, and for the apps of Electron,
/// whose files are all called the same, `tool` for `/usr/lib/tool/resources/app.asar`.
fn script_name(path: &str) -> &str {
    let mut parts = path.rsplit('/');
    let name = parts.next().unwrap_or(path);
    if let Some(name) = name.strip_suffix("-cli.js") {
        return name;
    }
    match name {
        "yarn.js" => "yarn",
        "pnpm.cjs" => "pnpm",
        "app" | "app.asar" => {
            let usual = ["", "resources", "lib", "share", "libexec", "dist", "app", "opt", "*"];
            parts.find(|part| !usual.contains(part)).unwrap_or(name)
        }
        _ => name,
    }
}

/// `system-monitor` as `System monitor`.
fn title(name: &str) -> String {
    let mut letters = name.chars();
    letters.next().map_or_else(String::new, |first| first.to_uppercase().chain(letters).collect())
}

pub fn identify(facts: &Facts, desktops: &Desktops) -> Identity {
    let path = &facts.program.path;
    let process = stable_path(path);
    let with = |app: App, via| Identity { app, process: process.clone(), via };
    let group = group(&facts.cgroup);
    let mut flatpak = facts.flatpak.as_deref();
    let entry = match &group {
        Group::Container(name) => return with(App::container(name), None),
        Group::App(names) => {
            flatpak = flatpak.or_else(|| names.first()?.strip_prefix("flatpak-"));
            names.iter().find_map(|name| desktops.named(name))
        }
        Group::Service(name) => desktops.named(name),
        Group::Other => None,
    };
    // Where it was started does not matter for these.
    let entry = match flatpak {
        Some(name) => desktops.named(name),
        None => entry,
    };
    if let Some(app) = helpers::steam_game(facts).or_else(|| helpers::windows(facts)) {
        return with(app, entry.map(|entry| entry.name.clone()));
    }
    let service = match &group {
        Group::Service(name) => Some(name.as_str()),
        _ => None,
    };
    if let Some(app) = helpers::packages(facts, service) {
        // `apt-daily` is worth knowing, the service of `nix-daemon` itself is not.
        let own = |name: &str| process.ends_with(&format!("/{name}"));
        let service = service.filter(|name| {
            let name = name.to_lowercase();
            let usual = helpers::packages(&facts.without_program(), Some(&name));
            !own(&name) && usual.is_none_or(|usual| usual.id != app.id)
        });
        let via = entry.map(|entry| entry.name.as_str()).or(service);
        return with(app, via.map(str::to_owned));
    }
    if let Some(id) = flatpak.filter(|_| entry.is_none()) {
        // It has no entry in the menu.
        let name = id.rsplit('.').next().unwrap_or(id);
        let app = App::new(&format!("app:{id}"), &title(name), Kind::App);
        return with(App { icon: Some(id.to_owned()), ..app }, None);
    }
    let mut via = None;
    match entry {
        Some(entry) if !entry.terminal => return with(entry.app(), None),
        Some(entry) if service.is_none() => via = Some(entry.name.clone()),
        _ => {}
    }
    if let Some(name) = service {
        // The one that the user sees also has what the service downloads.
        if matches!(name, "linux-snitch" | "linux-snitch-alerts") {
            return with(App::ours(), None);
        }
        if name == "linux-snitch-dns" {
            return with(App::our_resolver(), None);
        }
        return with(App::new(&format!("service:{name}"), name, Kind::Service), None);
    }
    if process.is_empty() {
        // Threads of the kernel are in the first group, and have no file.
        let app = if facts.cgroup == "/" { App::kernel() } else { App::unknown() };
        return with(app, None);
    }
    let program = process.rsplit('/').next().unwrap_or(&process);
    if let Some(entry) = desktops.running(program) {
        // The terminal itself, or an app that was started from it.
        return with(entry.app(), via.filter(|_| !entry.terminal));
    }
    let (id, name) = match script(path, &facts.program.arguments) {
        Some(Script::File(script) | Script::Module(script)) => {
            let script = stable_path(script);
            let name = script_name(&script).to_owned();
            (script, name)
        }
        None => (process.clone(), program.to_owned()),
    };
    with(App::new(&format!("command:{id}"), &name, Kind::Command), via)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desktops() -> Desktops {
        let entry = |id: &str, name: &str, program: &str, terminal| Desktop {
            id: id.into(),
            name: name.into(),
            icon: None,
            program: program.into(),
            terminal,
        };
        Desktops::new(vec![
            entry("com.sandboxed.brave", "Brave", "brave", false),
            entry("com.mitchellh.ghostty", "Ghostty", "ghostty", true),
            entry("org.gnome.Nautilus", "Files", "nautilus", false),
            entry("steam", "Steam", "steam", false),
        ])
    }

    fn identify(cgroup: &str, path: &str, arguments: &[&str]) -> Identity {
        let facts = Facts {
            cgroup: cgroup.into(),
            program: Program {
                path: path.into(),
                arguments: arguments.iter().map(|a| a.to_string()).collect(),
            },
            ..Facts::default()
        };
        super::identify(&facts, &desktops())
    }

    const USER: &str = "/user.slice/user-1000.slice/user@1000.service/app.slice";

    #[test]
    fn sandbox_in_front_of_an_app() {
        let found = identify(
            "/sandboxed.slice/sandboxed-brave@2-41272-267693_268591-1000.service",
            "/nix/store/ffzydhs05aswg0cq5l2ljc8408xj95kb-passt-2026_12_01.abc/bin/pasta.avx2",
            &["pasta"],
        );
        assert_eq!(found.app.id, "app:com.sandboxed.brave");
        assert_eq!(found.app.name, "Brave");
        assert_eq!(found.process, "passt/bin/pasta.avx2");
    }

    #[test]
    fn apps_of_desktops() {
        for unit in
            ["app-niri-steam-4711.scope", "app-steam-4711.scope", "app-gnome-steam@0123abc.service"]
        {
            let found = identify(&format!("{USER}/{unit}"), "/opt/game/game", &[]);
            assert_eq!(found.app.id, "app:steam", "{unit}");
        }
        let found = identify(&format!("{USER}/app-gnome-org.gnome.Nautilus-9.scope"), "/x", &[]);
        assert_eq!(found.app.name, "Files");
    }

    #[test]
    fn apps_of_flatpak() {
        let scope = format!("{USER}/app-flatpak-org.gnome.Nautilus-4711.scope");
        assert_eq!(identify(&scope, "/app/bin/x", &[]).app.name, "Files");
        let scope = format!("{USER}/app-flatpak-org.example.paint-4711.scope");
        let app = identify(&scope, "/app/bin/x", &[]).app;
        assert_eq!((app.id.as_str(), app.name.as_str()), ("app:org.example.paint", "Paint"));
        assert_eq!(app.icon.as_deref(), Some("org.example.paint"));
        // Started in a terminal, without a group of its own.
        let facts = Facts {
            cgroup: format!("{USER}/app-ghostty-surface-transient-4032592.scope"),
            flatpak: Some("org.gnome.Nautilus".into()),
            ..Facts::default()
        };
        assert_eq!(super::identify(&facts, &desktops()).app.name, "Files");
    }

    #[test]
    fn snaps() {
        let firefox =
            Desktop { id: "firefox_firefox".into(), name: "Fox".into(), ..Desktop::default() };
        let desktops = Desktops::new(vec![firefox]);
        let number = "d6e5b6ae-5a73-4b0a-9a2c-9b0b5f0a7f11";
        for unit in
            [format!("snap.firefox.firefox-{number}"), format!("snap.firefox.firefox.{number}")]
        {
            let facts = Facts { cgroup: format!("{USER}/{unit}.scope"), ..Facts::default() };
            assert_eq!(super::identify(&facts, &desktops).app.name, "Fox", "{unit}");
        }
    }

    #[test]
    fn commands_in_a_terminal() {
        let scope = format!("{USER}/app-ghostty-surface-transient-4032592.scope");
        let curl = identify(
            &scope,
            "/nix/store/ffzydhs05aswg0cq5l2ljc8408xj95kb-curl-8.17.0-bin/bin/curl",
            &["curl", "https://example.com"],
        );
        assert_eq!(curl.app.id, "command:curl/bin/curl");
        assert_eq!((curl.app.name.as_str(), curl.via.as_deref()), ("curl", Some("Ghostty")));
        let own = identify(&scope, "/usr/bin/ghostty", &[]);
        assert_eq!((own.app.name.as_str(), own.via), ("Ghostty", None));
    }

    #[test]
    fn services_and_containers() {
        let id = |cgroup: &str| identify(cgroup, "/usr/bin/x", &[]).app.id;
        assert_eq!(id("/system.slice/dnsproxy.service"), "service:dnsproxy");
        assert_eq!(id("/system.slice/system-getty.slice/getty@tty1.service"), "service:getty");
        assert_eq!(id(&format!("{USER}/noctalia.service")), "service:noctalia");
        assert_eq!(id("/system.slice/linux-snitch.service"), App::ours().id);
        assert_eq!(id(&format!("{USER}/linux-snitch-alerts.service")), App::ours().id);
        assert_eq!(id("/system.slice/linux-snitch-dns.service"), "service:linux-snitch-dns");
        assert_eq!(id("/lxc.payload.waydroid"), "container:waydroid");
        let hash = "0123456789abcdef".repeat(4);
        let docker = format!("/system.slice/docker-{hash}.scope");
        assert_eq!(id(&docker), "container:docker-0123456789ab");
        assert_eq!(
            id("/machine.slice/machine-qemu\\x2d1\\x2dwindows\\x2d11.scope"),
            "container:windows-11"
        );
        assert_eq!(identify("/", "", &[]).app, App::kernel());
        assert_eq!(identify("", "", &[]).app, App::unknown());
    }

    #[test]
    fn scripts() {
        let scope = "/user.slice/user-1000.slice/session-2.scope";
        let run = |path: &str, arguments: &[&str]| identify(scope, path, arguments).app;
        let store = "/nix/store/blcahibb46qvb3pabf2gmnn6pzxmhx21-clef-watch/bin/clef-watch";
        let script = run("/usr/bin/python3.14", &["python3", "-W", "ignore", store, "--notify"]);
        assert_eq!(script.id, "command:clef-watch/bin/clef-watch");
        assert_eq!(script.name, "clef-watch");
        assert_eq!(run("/usr/bin/python3", &["python3", "-m", "http.server"]).name, "http.server");
        assert_eq!(
            run("/usr/bin/java", &["java", "-cp", "a", "-jar", "/o/app.jar"]).name,
            "app.jar"
        );
        assert_eq!(run("/usr/bin/bash", &["bash", "-c", "curl x"]).id, "command:/usr/bin/bash");
        assert_eq!(run("/usr/bin/node", &["node"]).name, "node");
        let npm = run("/usr/bin/node", &["node", "/usr/lib/node_modules/npm/bin/npm-cli.js"]);
        assert_eq!(npm.name, "npm");
        for app in [
            "/nix/store/b27pfnr0b9d0xqjfasrh6nr0lwpfp4zl-obsidian-1.9/share/obsidian/app.asar",
            "/usr/lib/obsidian/resources/app.asar",
            "/opt/obsidian/app",
        ] {
            assert_eq!(run("/usr/lib/electron37/electron", &["electron", app]).name, "obsidian");
        }
    }

    #[test]
    fn paths_after_an_update() {
        for (path, expected) in [
            (
                "/nix/store/b27pfnr0b9d0xqjfasrh6nr0lwpfp4zl-brave-1.85.1/opt/brave/.brave-wrapped",
                "brave/opt/brave/brave",
            ),
            ("/opt/app/124.0.1/app (deleted)", "/opt/app/*/app"),
            ("/tmp/.mount_abcXYZ/usr/bin/thing", "AppImage/usr/bin/thing"),
            ("/usr/bin/python3.14", "/usr/bin/python3.14"),
            (
                "/snap/firefox/4848/usr/lib/firefox/firefox",
                "/snap/firefox/*/usr/lib/firefox/firefox",
            ),
        ] {
            assert_eq!(stable_path(path), expected);
        }
    }

    #[test]
    fn desktop_files() {
        let entry = Desktop::parse(
            "x",
            "[Desktop Entry]\nName=Ghostty\nName[de]=Geist\nExec=env A=1 /usr/bin/ghostty --gtk\n\
             Categories=System;TerminalEmulator;\n[Desktop Action new]\nName=New\n",
        )
        .unwrap();
        assert_eq!((entry.name.as_str(), entry.program.as_str()), ("Ghostty", "ghostty"));
        assert!(entry.terminal);
        assert!(Desktop::parse("x", "[Desktop Entry]\nName=A\nHidden=true").is_none());
    }
}
