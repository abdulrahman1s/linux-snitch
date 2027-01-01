//! What `/proc` knows about processes and sockets.

use snitch_core::helpers::{self, SteamGame};
use snitch_core::identity::{App, Desktop, Desktops, Facts, Identity, Program, identify};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::os::unix::fs::{DirEntryExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::kernel::Owner;
use crate::packet::{TCP, UDP};

/// Folders with `.desktop` files, in the order of their importance.
fn desktop_folders() -> Vec<String> {
    let mut folders = vec![
        "/run/current-system/sw/share".to_owned(),
        "/usr/local/share".into(),
        "/usr/share".into(),
        "/var/lib/flatpak/exports/share".into(),
        "/var/lib/snapd/desktop".into(),
    ];
    let below = |parent: &str, rest: &[&str]| -> Vec<String> {
        let entries = fs::read_dir(parent).into_iter().flatten().flatten();
        entries
            .flat_map(|entry| rest.iter().map(move |rest| entry.path().join(rest)))
            .map(|path| path.to_string_lossy().into_owned())
            .collect()
    };
    folders.extend(below("/etc/profiles/per-user", &["share"]));
    folders.extend(below(
        "/home",
        &[".local/share", ".nix-profile/share", ".local/share/flatpak/exports/share"],
    ));
    folders
}

fn desktops() -> Desktops {
    let mut known = HashSet::new();
    let mut entries = Vec::new();
    for folder in desktop_folders() {
        for file in fs::read_dir(format!("{folder}/applications")).into_iter().flatten().flatten() {
            let name = file.file_name().to_string_lossy().into_owned();
            let Some(id) = name.strip_suffix(".desktop") else { continue };
            // Other users write some of these: no endless files, no pipes.
            let plain = fs::metadata(file.path()).is_ok_and(|m| m.is_file() && m.len() < 1 << 20);
            if !plain || known.contains(id) {
                continue;
            }
            let text = fs::read_to_string(file.path()).unwrap_or_default();
            if let Some(entry) = Desktop::parse(id, &text) {
                known.insert(id.to_owned());
                entries.push(entry);
            }
        }
    }
    Desktops::new(entries)
}

/// A process, and what it is.
#[derive(Clone, Debug)]
pub struct Process {
    pub pid: u32,
    pub user: u32,
    pub path: String,
    /// When it started, to tell it from a later one with the same number.
    pub started: u64,
    pub identity: Identity,
}

pub struct Processes {
    desktops: Desktops,
    desktops_read: Instant,
    known: HashMap<u32, (Process, Instant)>,
    groups: HashMap<u64, String>,
    containers: HashMap<String, String>,
    sockets: Option<(Instant, Sockets)>,
    /// By their folders.
    games: HashMap<String, Option<SteamGame>>,
}

/// `None` for a process that is gone.
pub fn started(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The name before it may contain anything, also brackets.
    stat.rsplit_once(')')?.1.split_whitespace().nth(19)?.parse().ok()
}

/// The first process of the terminal it runs in, if it does.
pub fn terminal(pid: u32) -> Option<u32> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    terminal_in(&stat)
}

fn terminal_in(stat: &str) -> Option<u32> {
    let mut fields = stat.rsplit_once(')')?.1.split_whitespace().skip(3);
    let (session, terminal) = (fields.next()?, fields.next()?);
    (terminal != "0").then(|| session.parse().ok())?
}

fn user(pid: u32) -> u32 {
    fs::metadata(format!("/proc/{pid}")).map_or(u32::MAX, |data| data.uid())
}

impl Processes {
    pub fn new() -> Self {
        Self {
            desktops: desktops(),
            desktops_read: Instant::now(),
            known: HashMap::new(),
            groups: HashMap::new(),
            containers: HashMap::new(),
            sockets: None,
            games: HashMap::new(),
        }
    }

    /// `program` is what it started as, for one that is gone already.
    pub fn get(&mut self, owner: &Owner, program: impl FnOnce() -> Option<String>) -> Process {
        let now = started(owner.pid);
        if let Some((process, seen)) = self.known.get_mut(&owner.pid) {
            // It may have started another program since, as shells do.
            let same = now.is_none_or(|now| now == process.started);
            if same && seen.elapsed() < Duration::from_secs(2) {
                return process.clone();
            }
        }
        if self.desktops_read.elapsed() > Duration::from_secs(300) {
            self.desktops = desktops();
            self.games.clear();
            self.desktops_read = Instant::now();
        }
        let Program { mut path, arguments } = running(owner.pid);
        let group =
            fs::read_to_string(format!("/proc/{}/cgroup", owner.pid)).ok().and_then(|text| {
                text.lines().find_map(|line| line.strip_prefix("0::")).map(str::to_owned)
            });
        if path.is_empty() {
            // It is over, or about to be.
            path = program().map(|path| real(&path)).unwrap_or_default();
        }
        let cgroup = group.unwrap_or_else(|| self.group(owner.cgroup));
        let mut facts = Facts {
            cgroup,
            program: Program { path: path.clone(), arguments },
            ..behind(owner.pid, &path)
        };
        if let Some((library, name)) = helpers::steam_folder(&path, facts.steam_folder.as_deref()) {
            let flatpak = facts.flatpak.as_deref();
            let known = self.games.entry(format!("{library}/{name}"));
            facts.steam_game =
                known.or_insert_with(|| steam_game(owner.pid, library, name, flatpak)).clone();
        }
        let mut identity = identify(&facts, &self.desktops);
        if path.is_empty() && identity.app == App::unknown() && !owner.name.is_empty() {
            identity.app.name.clone_from(&owner.name);
            identity.app.id = format!("unknown:{}", owner.name);
        }
        if let Some(id) = identity.app.id.strip_prefix("container:docker-") {
            let name = self.containers.entry(id.to_owned()).or_insert_with_key(|id| docker(id));
            identity.app = App::container(name);
        }
        let process = Process {
            pid: owner.pid,
            user: owner.user,
            path: path.trim_end_matches(" (deleted)").to_owned(),
            started: now.unwrap_or(0),
            identity,
        };
        if self.known.len() > 10_000 {
            self.known.retain(|_, (_, seen)| seen.elapsed() < Duration::from_secs(60));
        }
        self.known.insert(owner.pid, (process.clone(), Instant::now()));
        process
    }

    /// The path of a control group, whose number is that of its folder.
    fn group(&mut self, id: u64) -> String {
        if let Some(path) = self.groups.get(&id) {
            return path.clone();
        }
        self.groups.clear();
        let root = Path::new("/sys/fs/cgroup");
        let mut open = vec![root.to_path_buf()];
        while let Some(folder) = open.pop() {
            for entry in fs::read_dir(&folder).into_iter().flatten().flatten() {
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                    let path = entry.path();
                    let name = path.strip_prefix(root).unwrap_or(&path);
                    self.groups.insert(entry.ino(), format!("/{}", name.display()));
                    open.push(path);
                }
            }
        }
        self.groups.get(&id).cloned().unwrap_or_default()
    }

    /// Who has this port open. Slower than asking the eBPF program, so it is for sockets
    /// that are older than it, and for those that wait for connections.
    pub fn socket(&mut self, protocol: u8, port: u16) -> Option<Found> {
        // One that is missing may have been opened just now.
        for age in [Duration::from_secs(1), Duration::from_millis(50)] {
            if self.sockets.as_ref().is_none_or(|(read, _)| read.elapsed() > age) {
                self.sockets = Some((Instant::now(), Sockets::read()));
            }
            let found = self.sockets.as_ref()?.1.find(protocol, port);
            if found.is_some() {
                return found;
            }
        }
        None
    }
}

/// The owner of a socket. `None`: the kernel itself, as for WireGuard.
#[derive(Clone, Debug)]
pub struct Found {
    pub owner: Option<Owner>,
    pub listens: bool,
}

#[derive(Default)]
struct Sockets {
    /// The number of the socket, and whether it waits for connections.
    ports: HashMap<(u8, u16), (u64, bool)>,
    owners: HashMap<u64, u32>,
}

impl Sockets {
    fn read() -> Self {
        let mut sockets = Self::default();
        for (file, protocol) in [("tcp", TCP), ("tcp6", TCP), ("udp", UDP), ("udp6", UDP)] {
            let text = fs::read_to_string(format!("/proc/net/{file}")).unwrap_or_default();
            for line in text.lines().skip(1) {
                let Some((port, socket, listens)) = socket_line(line, protocol) else { continue };
                let known = sockets.ports.entry((protocol, port)).or_insert((socket, listens));
                // One that listens goes before the connections that came from it.
                if listens || known.0 == 0 {
                    *known = (socket, listens || known.1);
                }
            }
        }
        for process in fs::read_dir("/proc").into_iter().flatten().flatten() {
            let Ok(pid) = process.file_name().to_string_lossy().parse::<u32>() else { continue };
            for file in fs::read_dir(process.path().join("fd")).into_iter().flatten().flatten() {
                let Ok(target) = fs::read_link(file.path()) else { continue };
                let number = target.to_str().and_then(|t| t.strip_prefix("socket:["));
                let number = number.and_then(|t| t.strip_suffix(']')).and_then(|t| t.parse().ok());
                if let Some(number) = number {
                    sockets.owners.entry(number).or_insert(pid);
                }
            }
        }
        sockets
    }

    fn find(&self, protocol: u8, port: u16) -> Option<Found> {
        let (socket, listens) = *self.ports.get(&(protocol, port))?;
        if socket == 0 {
            // TCP connections that nobody owns any more look the same.
            return (protocol == UDP).then_some(Found { owner: None, listens });
        }
        let pid = *self.owners.get(&socket)?;
        let owner = Owner { cgroup: 0, pid, user: user(pid), name: String::new() };
        Some(Found { owner: Some(owner), listens })
    }
}

/// Both are empty for a process that is gone.
fn running(pid: u32) -> Program {
    let path = fs::read_link(format!("/proc/{pid}/exe"));
    let arguments = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    Program {
        path: path.map(|path| path.to_string_lossy().into_owned()).unwrap_or_default(),
        arguments: arguments
            .split(|byte| *byte == 0)
            .take(64)
            .map(|word| String::from_utf8_lossy(word).into_owned())
            .collect(),
    }
}

/// What tells for whom a program works, if it is one that works for others.
fn behind(pid: u32, path: &str) -> Facts {
    let mut facts = Facts { flatpak: flatpak(pid), ..Facts::default() };
    if helpers::works_for_others(path) {
        let parents = std::iter::successors(parent(pid), |pid| parent(*pid));
        facts.parents = parents.take(12).map(running).collect();
    } else if helpers::is_wine(path) {
        facts.steam_folder = variable(pid, "STEAM_COMPAT_INSTALL_PATH");
        facts.wine_folder = wine_folder(pid, facts.flatpak.as_deref());
        if facts.steam_folder.is_none() && helpers::is_wineserver(path) {
            facts.windows = windows_programs(pid);
        }
    }
    facts
}

fn flatpak(pid: u32) -> Option<String> {
    let text = small_file(Path::new(&format!("/proc/{pid}/root/.flatpak-info")))?;
    let (_, app) = text.split_once("[Application]")?;
    let name = app.lines().find_map(|line| line.strip_prefix("name="))?.trim();
    let fits = |byte: u8| byte.is_ascii_alphanumeric() || b"._-".contains(&byte);
    (name.contains('.') && name.bytes().all(fits)).then(|| name.to_owned())
}

fn parent(pid: u32) -> Option<u32> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let parent = stat.rsplit_once(')')?.1.split_whitespace().nth(1)?.parse().ok()?;
    (parent > 1).then_some(parent)
}

/// From what the process was started with.
fn variable(pid: u32, name: &str) -> Option<String> {
    let all = fs::read(format!("/proc/{pid}/environ")).ok()?;
    all.split(|byte| *byte == 0).find_map(|one| {
        let value = one.strip_prefix(name.as_bytes())?.strip_prefix(b"=")?;
        (!value.is_empty()).then(|| String::from_utf8_lossy(value).into_owned())
    })
}

/// Where a file really is: an app in Flatpak may have another home folder than it thinks.
fn outside(path: &str, home: &str, flatpak: Option<&str>) -> Option<String> {
    let rest = path.strip_prefix(home)?;
    Some(format!("{home}/.var/app/{}{rest}", flatpak?))
}

fn wine_folder(pid: u32, flatpak: Option<&str>) -> Option<String> {
    let home = variable(pid, "HOME")?;
    let folder = variable(pid, "WINEPREFIX").unwrap_or_else(|| format!("{home}/.wine"));
    let other = outside(&folder, &home, flatpak).filter(|path| Path::new(path).is_dir());
    Some(other.unwrap_or(folder))
}

/// What Steam wrote about the game in this folder of a library.
fn steam_game(pid: u32, library: &str, folder: &str, flatpak: Option<&str>) -> Option<SteamGame> {
    let home = variable(pid, "HOME")?;
    let outside = |path: &str| outside(path, &home, flatpak);
    let libraries = [outside(library), Some(library.to_owned())];
    let library = libraries.into_iter().flatten().find(|path| Path::new(path).is_dir())?;
    let files = fs::read_dir(&library).ok()?.flatten();
    let mut game = files
        .filter(|file| file.file_name().to_string_lossy().starts_with("appmanifest_"))
        .filter_map(|file| SteamGame::parse(&small_file(&file.path())?))
        .find(|game| game.folder == folder)?;
    // The pictures are where Steam itself is, which may be on another disk than its games.
    let steam = library.strip_suffix("/steamapps").map(str::to_owned);
    let told = variable(pid, "STEAM_COMPAT_CLIENT_INSTALL_PATH");
    let usual = format!("{home}/.local/share/Steam");
    let other = told.as_deref().and_then(outside).or_else(|| outside(&usual));
    game.icon = [steam, other, told, Some(usual)].into_iter().flatten().find_map(|steam| {
        let cache = format!("{steam}/appcache/librarycache");
        // Of the pictures there, only the icon has a hash for a name.
        let icon = |name: &str| {
            name.strip_suffix(".jpg")
                .is_some_and(|hash| hash.len() == 40 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
        };
        let new = fs::read_dir(format!("{cache}/{}", game.number)).into_iter().flatten().flatten();
        let new = new.filter(|file| file.file_name().to_str().is_some_and(icon)).map(|f| f.path());
        let old = PathBuf::from(format!("{cache}/{}_icon.jpg", game.number));
        let found = new.chain([old]).find(|path| path.is_file())?;
        Some(found.to_str()?.to_owned())
    });
    Some(game)
}

/// The text of a file that somebody else may have made: a pipe would never end.
fn small_file(path: &Path) -> Option<String> {
    let mut options = fs::OpenOptions::new();
    let file = options.read(true).custom_flags(libc::O_NONBLOCK).open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = Vec::new();
    file.take(64 * 1024).read_to_end(&mut text).ok()?;
    Some(String::from_utf8_lossy(&text).into_owned())
}

/// Those of the same user with the same folder of Wine.
fn windows_programs(server: u32) -> Vec<String> {
    let folder = |pid| variable(pid, "WINEPREFIX");
    let (owner, shared) = (user(server), folder(server));
    let all = fs::read_dir("/proc").into_iter().flatten().flatten();
    all.filter_map(|process| process.file_name().to_str()?.parse().ok())
        .filter(|pid| *pid != server && user(*pid) == owner)
        .filter_map(|pid| {
            let program = running(pid);
            let fits = helpers::is_wine(&program.path) && folder(pid) == shared;
            helpers::windows_program(&program.arguments).filter(|_| fits).map(str::to_owned)
        })
        .collect()
}

/// Follows links, as the kernel does in `/proc/PID/exe`. Empty for a path that means something
/// else here than for the process that used it: `/proc/self/exe` would be this service.
fn real(path: &str) -> String {
    if !path.starts_with('/') || path.starts_with("/proc/") || path.starts_with("/dev/fd/") {
        return String::new();
    }
    fs::canonicalize(path).map_or_else(|_| path.to_owned(), |path| path.display().to_string())
}

/// A line of `/proc/net/tcp`: the local port, the number of the socket, does it listen?
fn socket_line(line: &str, protocol: u8) -> Option<(u16, u64, bool)> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let port = u16::from_str_radix(words.get(1)?.rsplit_once(':')?.1, 16).ok()?;
    let remote = words.get(2)?.rsplit_once(':')?.1;
    let listens = if protocol == TCP { words.get(3) == Some(&"0A") } else { remote == "0000" };
    Some((port, words.get(9)?.parse().ok()?, listens))
}

/// The name that someone gave a container.
fn docker(id: &str) -> String {
    let folders = fs::read_dir("/var/lib/docker/containers").into_iter().flatten().flatten();
    let folder = folders
        .map(|entry| entry.path())
        .find(|path| path.file_name().is_some_and(|name| name.to_string_lossy().starts_with(id)));
    folder
        .and_then(|folder| fs::read_to_string(folder.join("config.v2.json")).ok())
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .and_then(|value| Some(value["Name"].as_str()?.trim_start_matches('/').to_owned()))
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| id.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_lines() {
        let line = "  0: 0100007F:14EA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   100        0 27911 1";
        assert_eq!(socket_line(line, TCP), Some((5354, 27911, true)));
        assert_eq!(socket_line("sl local", TCP), None);
    }

    #[test]
    fn terminals() {
        let stat = |terminal| format!("9 (a) b) S 8 9 7 {terminal} 9 4194304");
        assert_eq!(terminal_in(&stat(34816)), Some(7));
        assert_eq!(terminal_in(&stat(0)), None);
        assert_eq!(terminal_in("9 (a) S"), None);
    }

    #[test]
    fn programs_that_ended() {
        for path in ["/proc/self/exe", "/dev/fd/3", "./tool", "tool", ""] {
            assert_eq!(real(path), "", "{path}");
        }
        assert_eq!(real("/nowhere/tool"), "/nowhere/tool");
        assert_eq!(real("/../"), "/");
    }

    #[test]
    fn finds_itself() {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        let mut processes = Processes::new();
        let found = processes.socket(TCP, port).unwrap();
        assert!(found.listens);
        let owner = found.owner.unwrap();
        assert_eq!(owner.pid, std::process::id());
        let process = processes.get(&owner, || None);
        assert_eq!(process.path, std::env::current_exe().unwrap().to_string_lossy());
        assert!(process.started > 0);
    }
}
