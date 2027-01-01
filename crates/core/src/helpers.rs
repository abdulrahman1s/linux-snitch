//! Programs that connect for others. A package manager is one app to people, whether it
//! loads files itself or starts `curl`, and a game is not called `wineserver`.

use crate::identity::{App, Facts, Kind, Program, script_file, stable_path};

/// The ID behind `packages:`, the name, and the names of its program files.
const MANAGERS: &[(&str, &str, &[&str])] = &[
    (
        "apt",
        "APT",
        &["apt", "apt-get", "aptitude", "apt-helper", "unattended-upgrade", "unattended-upgrades"],
    ),
    (
        "dnf",
        "DNF",
        &["dnf", "dnf-3", "dnf4", "dnf5", "dnf-automatic", "dnf5daemon-server", "microdnf", "yum"],
    ),
    ("rpm-ostree", "rpm-ostree", &["rpm-ostree", "rpm-ostreed"]),
    ("zypper", "Zypper", &["zypper"]),
    ("pacman", "pacman", &["pacman", "pacman-key"]),
    ("makepkg", "makepkg", &["makepkg"]),
    ("yay", "yay", &["yay"]),
    ("paru", "paru", &["paru"]),
    ("pamac", "Pamac", &["pamac", "pamac-daemon"]),
    ("portage", "Portage", &["emerge", "ebuild"]),
    ("eopkg", "eopkg", &["eopkg"]),
    ("nix", "Nix", &["nix", "nix-daemon", "nixos-rebuild", "nixos-rebuild-ng"]),
    ("flatpak", "Flatpak", &["flatpak", "flatpak-system-helper"]),
    ("snap", "Snap", &["snap", "snapd"]),
    ("homebrew", "Homebrew", &["brew", "brew.rb"]),
    ("packagekit", "PackageKit", &["packagekitd"]),
];

/// Services of the system in which everything works for a package manager, such as the
/// builders of Nix.
const SERVICES: &[(&str, &str)] = &[
    ("nix-daemon", "nix"),
    ("packagekit", "packagekit"),
    ("snapd", "snap"),
    ("flatpak-system-helper", "flatpak"),
];

/// They load something for whoever started them.
const LOADERS: &[&str] = &[
    "curl",
    "wget",
    "wget2",
    "aria2c",
    "axel",
    "git",
    "git-remote-http",
    "git-remote-https",
    "ssh",
    "rsync",
    "svn",
    "hg",
];

/// Where only the administrator, or the package manager itself, can put programs. Anybody
/// can call a file `apt`.
const INSTALLED: &[&str] = &[
    "/usr/",
    "/bin/",
    "/sbin/",
    "/opt/",
    "/nix/store/",
    "/run/wrappers/",
    "/run/current-system/",
    "/etc/profiles/per-user/",
    "/snap/snapd/",
    "/home/linuxbrew/.linuxbrew/",
];

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn manager_app(id: &str) -> Option<App> {
    let (id, name, _) = MANAGERS.iter().find(|(known, ..)| *known == id)?;
    Some(App {
        id: format!("packages:{id}"),
        name: (*name).into(),
        // That of NixOS is in its themes, those of others are not.
        icon: Some(if *id == "nix" { "nix-snowflake" } else { "package-x-generic" }.into()),
        kind: Kind::App,
    })
}

fn manager(program: &Program) -> Option<App> {
    let path = script_file(&program.path, &program.arguments).unwrap_or(&program.path);
    if !INSTALLED.iter().any(|folder| path.starts_with(folder)) {
        return None;
    }
    // One program for each way to load files: `http`, `mirror+https` ...
    if path.contains("/apt/methods/") {
        return manager_app("apt");
    }
    let stable = stable_path(path);
    let name = file_name(&stable);
    let (id, ..) = MANAGERS.iter().find(|(.., files)| files.contains(&name))?;
    manager_app(id)
}

/// Is it worth knowing who started this program?
pub fn works_for_others(path: &str) -> bool {
    LOADERS.contains(&file_name(&stable_path(path)))
}

/// The package manager that this process is, or works for.
pub fn packages(facts: &Facts, service: Option<&str>) -> Option<App> {
    if let Some(app) = manager(&facts.program) {
        return Some(app);
    }
    if works_for_others(&facts.program.path)
        && let Some(app) = facts.parents.iter().find_map(manager)
    {
        return Some(app);
    }
    // Everybody can have a service of this name among their own.
    let service = service.filter(|_| !facts.cgroup.contains("/user@"))?;
    let (_, id) = SERVICES.iter().find(|(name, _)| *name == service)?;
    manager_app(id)
}

/// Does it run programs for Windows?
pub fn is_wine(path: &str) -> bool {
    let name = file_name(path).trim_end_matches("-preloader");
    matches!(name, "wine" | "wine64") || is_wineserver(path)
}

/// It opens the connections for all Windows programs that share a folder of Wine.
pub fn is_wineserver(path: &str) -> bool {
    matches!(file_name(path), "wineserver" | "wineserver32" | "wineserver64")
}

/// The Windows program in the arguments of Wine: `C:\Tool\tool.exe`.
pub fn windows_program(arguments: &[String]) -> Option<&str> {
    let program = |word: &&String| {
        let end = word.rsplit('.').next().unwrap_or_default();
        word.len() > end.len() && matches!(&*end.to_lowercase(), "exe" | "com" | "scr" | "tmp")
    };
    // The names of Wine's own programs may still be in front of it.
    arguments.iter().take(3).find(program).map(String::as_str)
}

/// `C:\windows` has the programs that are part of Wine.
fn is_part_of_wine(program: &str) -> bool {
    let path = program.replace('\\', "/").to_lowercase();
    let path = path.trim_start_matches("//?/");
    path.get(1..).is_some_and(|rest| rest.starts_with(":/windows/"))
}

fn windows_app(program: &str, folder: Option<&str>) -> App {
    let path = program.replace('\\', "/");
    let path = path.trim_start_matches("//?/");
    let name = file_name(path);
    let name = name.rsplit_once('.').map_or(name, |(name, _)| name);
    // `Z:` is the root folder of Linux, where the case of letters counts.
    let root = path.strip_prefix("Z:").or_else(|| path.strip_prefix("z:")).unwrap_or(path);
    let id = match root {
        path if path.starts_with('/') => stable_path(path),
        _ => {
            // Many programs that update themselves have folders such as `app-1.2.3`.
            let parts = path.split('/').map(|part| match part.strip_prefix("app-") {
                Some(rest) if rest.starts_with(|c: char| c.is_ascii_digit()) => "*",
                _ => part,
            });
            stable_path(&parts.collect::<Vec<_>>().join("/").to_lowercase())
        }
    };
    // The file itself: `exe_icon` looks into it later, with the rights of the user.
    let file = match (path.split_once(":/"), folder) {
        _ if root.starts_with('/') => Some(root.to_owned()),
        (Some((drive, rest)), Some(folder)) if drive.len() == 1 => {
            Some(format!("{folder}/dosdevices/{}:/{rest}", drive.to_lowercase()))
        }
        _ => None,
    };
    App {
        id: format!("windows:{id}"),
        name: name.into(),
        icon: Some(file.unwrap_or_else(|| "wine".into())),
        kind: Kind::App,
    }
}

/// The Windows program that this process is, or works for. Never a guess: if it could be
/// one of several, it is Wine.
pub fn windows(facts: &Facts) -> Option<App> {
    if !is_wine(&facts.program.path) {
        return None;
    }
    let mut programs: Vec<App> = Vec::new();
    let own = windows_program(&facts.program.arguments);
    let others = facts.windows.iter().map(String::as_str);
    for program in own.into_iter().chain(others).filter(|program| !is_part_of_wine(program)) {
        let app = windows_app(program, facts.wine_folder.as_deref());
        if !programs.iter().any(|known| known.id == app.id) {
            programs.push(app);
        }
    }
    if programs.len() == 1 {
        return programs.pop();
    }
    Some(App { id: "wine".into(), name: "Wine".into(), icon: Some("wine".into()), kind: Kind::App })
}

/// From the file `appmanifest_NUMBER.acf` of Steam.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SteamGame {
    pub number: String,
    pub name: String,
    /// In `steamapps/common`. Often an older name of the game.
    pub folder: String,
    /// A picture, if there is one.
    pub icon: Option<String>,
}

impl SteamGame {
    pub fn parse(text: &str) -> Option<Self> {
        let value = |wanted: &str| {
            text.lines().find_map(|line| {
                let (key, value) = line.trim().strip_prefix('"')?.split_once('"')?;
                let value = value.trim().strip_prefix('"')?.strip_suffix('"')?;
                key.eq_ignore_ascii_case(wanted).then(|| value.replace("\\\"", "\""))
            })
        };
        let number = value("appid").filter(|n| n.bytes().all(|byte| byte.is_ascii_digit()))?;
        let name = value("name")?.chars().filter(|c| !c.is_control()).take(80).collect();
        Some(Self { number, name, folder: value("installdir")?, icon: None })
    }
}

/// The folder `steamapps` and the one of the game in it. Games for Windows run in Wine,
/// which knows that only from Steam.
pub fn steam_folder<'a>(path: &'a str, told: Option<&'a str>) -> Option<(&'a str, &'a str)> {
    const TOOLS: [&str; 5] =
        ["Proton", "SteamLinuxRuntime", "Steam Linux Runtime", "LegacySteamRuntime", "Steamworks"];
    let split = |path: &'a str| {
        let at = path.find("/steamapps/common/")? + "/steamapps".len();
        let name = path[at..].trim_start_matches("/common/").split('/').next()?;
        let fits = !name.is_empty() && !TOOLS.iter().any(|tool| name.starts_with(tool));
        fits.then_some((&path[..at], name))
    };
    told.filter(|_| is_wine(path)).and_then(split).or_else(|| split(path))
}

pub fn steam_game(facts: &Facts) -> Option<App> {
    let (_, folder) = steam_folder(&facts.program.path, facts.steam_folder.as_deref())?;
    let game = facts.steam_game.as_ref().filter(|game| game.folder == folder);
    let name = game.map(|game| &*game.name).filter(|name| !name.trim().is_empty());
    Some(App {
        // Unlike the name, this stays.
        id: format!("steam:{folder}"),
        name: name.unwrap_or(folder).into(),
        icon: game.map(|game| {
            // Steam puts these there with an entry in the menu.
            game.icon.clone().unwrap_or_else(|| format!("steam_icon_{}", game.number))
        }),
        kind: Kind::App,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{Desktop, Desktops, Identity, identify};

    const TERMINAL: &str = "/user.slice/user-1000.slice/user@1000.service/app.slice/\
                            app-ghostty-surface-transient-4032592.scope";

    fn program(line: &str) -> Program {
        let (path, arguments) = line.split_once(" | ").unwrap_or((line, line));
        Program { path: path.into(), arguments: arguments.split("  ").map(str::to_owned).collect() }
    }

    fn who(facts: &Facts) -> Identity {
        let entry = |id: &str, name: &str, terminal| Desktop {
            id: id.into(),
            name: name.into(),
            terminal,
            ..Desktop::default()
        };
        let desktops = Desktops::new(vec![
            entry("com.mitchellh.ghostty", "Ghostty", true),
            entry("com.usebottles.bottles", "Bottles", false),
            entry("steam", "Steam", false),
        ]);
        identify(facts, &desktops)
    }

    fn run(cgroup: &str, line: &str, parents: &[&str]) -> Identity {
        who(&Facts {
            cgroup: cgroup.into(),
            program: program(line),
            parents: parents.iter().map(|line| program(line)).collect(),
            ..Facts::default()
        })
    }

    #[test]
    fn package_managers() {
        for (line, id) in [
            ("/usr/lib/apt/methods/https", "apt"),
            ("/usr/bin/python3.12 | /usr/bin/python3  /usr/bin/unattended-upgrade", "apt"),
            ("/usr/bin/python3.13 | /usr/bin/python3  /usr/bin/dnf  upgrade", "dnf"),
            ("/usr/bin/dnf5", "dnf"),
            (
                "/nix/store/ffzydhs05aswg0cq5l2ljc8408xj95kb-python3-3.14/bin/python3.14 | \
                 python3  /run/current-system/sw/bin/nixos-rebuild  switch",
                "nix",
            ),
            ("/usr/bin/pacman | pacman  -Syu", "pacman"),
            ("/nix/store/ijvvbnzx7jq3lx1l6cs31f7qwy9k25kp-nix-2.35.6/bin/nix", "nix"),
            ("/snap/snapd/21759/usr/lib/snapd/snapd", "snap"),
        ] {
            let found = run(TERMINAL, line, &[]);
            assert_eq!(found.app.id, format!("packages:{id}"), "{line}");
            assert_eq!(found.via.as_deref(), Some("Ghostty"), "{line}");
        }
        // Everybody can write these.
        for line in [
            "/home/a/apt",
            "/tmp/apt/methods/http",
            "/usr/bin/python3 | python3  /home/a/dnf",
            "/usr/bin/python3 | python3  dnf",
            "/usr/bin/python3 | python3  -c  /usr/bin/dnf",
        ] {
            assert_eq!(run(TERMINAL, line, &[]).app.kind, Kind::Command, "{line}");
        }
    }

    #[test]
    fn who_loads_something_for_a_package_manager() {
        let curl = "/usr/bin/curl | curl  -O  https://example.org/a";
        let makepkg = "/usr/bin/bash | /bin/bash  /usr/bin/makepkg  -si";
        let found = run(TERMINAL, curl, &[makepkg, "/usr/bin/yay", "/usr/bin/zsh"]);
        assert_eq!((found.app.name.as_str(), found.process.as_str()), ("makepkg", "/usr/bin/curl"));
        let found = run(TERMINAL, curl, &["/usr/bin/pacman", "/usr/bin/sudo"]);
        assert_eq!(found.app.id, "packages:pacman");
        assert_eq!(run(TERMINAL, curl, &["/usr/bin/zsh"]).app.id, "command:/usr/bin/curl");
        // What a package manager starts for another reason is itself.
        let found = run(TERMINAL, "/usr/bin/nc", &["/usr/bin/pacman"]);
        assert_eq!(found.app.name, "nc");
    }

    #[test]
    fn services_of_package_managers() {
        let curl = "/nix/store/ffzydhs05aswg0cq5l2ljc8408xj95kb-curl-8.17.0-bin/bin/curl";
        let found = run("/system.slice/nix-daemon.service", curl, &[]);
        assert_eq!((found.app.id.as_str(), found.via), ("packages:nix", None));
        let found = run("/system.slice/apt-daily.service", "/usr/lib/apt/methods/http", &[]);
        assert_eq!(found.app.id, "packages:apt");
        assert_eq!(found.via.as_deref(), Some("apt-daily"));
        let found = run("/system.slice/packagekit.service", "/usr/lib/apt/methods/http", &[]);
        assert_eq!((found.app.name.as_str(), found.via.as_deref()), ("APT", Some("packagekit")));
        let own = "/user.slice/user-1000.slice/user@1000.service/app.slice/nix-daemon.service";
        assert_eq!(run(own, "/home/a/x", &[]).app.id, "service:nix-daemon");
        let hash = "0123456789abcdef".repeat(4);
        let docker = format!("/system.slice/docker-{hash}.scope");
        assert_eq!(run(&docker, "/usr/lib/apt/methods/http", &[]).app.kind, Kind::Container);
    }

    fn wine(line: &str, windows: &[&str]) -> Identity {
        who(&Facts {
            cgroup: TERMINAL.replace("ghostty-surface-transient", "gnome-com.usebottles.bottles"),
            program: program(line),
            windows: windows.iter().map(|&path| path.into()).collect(),
            wine_folder: Some("/home/a/.wine".into()),
            ..Facts::default()
        })
    }

    #[test]
    fn programs_for_windows() {
        let tool = r"C:\Program Files\Tool\app-1.9.2\Tool.exe";
        let preloader = "/usr/lib/wine/x86_64-unix/wine-preloader";
        let found = wine(&format!("{preloader} | {tool}  --quiet"), &[]);
        assert_eq!(found.app.id, "windows:c:/program files/tool/*/tool.exe");
        assert_eq!((found.app.name.as_str(), found.via.as_deref()), ("Tool", Some("Bottles")));
        let file = "/home/a/.wine/dosdevices/c:/Program Files/Tool/app-1.9.2/Tool.exe";
        assert_eq!(found.app.icon.as_deref(), Some(file));
        let line = format!("{preloader} | /usr/bin/wine  {}", r"Z:\home\a\Game.EXE");
        assert_eq!(wine(&line, &[]).app.id, "windows:/home/a/Game.EXE");

        // As it was typed.
        let line = format!("{preloader} | /usr/bin/wine  /home/a/Game.EXE");
        assert_eq!(wine(&line, &[]).app.id, "windows:/home/a/Game.EXE");

        let services = r"C:\windows\system32\services.exe";
        let server = "/usr/bin/wineserver";
        assert_eq!(wine(server, &[services, tool, tool]).app.name, "Tool");
        // It could be for either of them, or for none.
        assert_eq!(wine(server, &[tool, r"C:\other.exe"]).app.id, "wine");
        assert_eq!(wine(server, &[services]).app.id, "wine");
        assert_eq!(wine("/usr/bin/wine-helper", &[tool]).app.name, "Bottles");
    }

    const MANIFEST: &str = "\"AppState\"\n{\n\t\"appid\"\t\t\"42\"\n\t\"name\"\t\t\"Some \\\"Game\\\" 2\"\n\
                            \t\"installdir\"\t\t\"Some Game\"\n}\n";

    #[test]
    fn games_of_steam() {
        let common = "/home/a/.local/share/Steam/steamapps/common";
        let game = |line: &str| {
            who(&Facts {
                cgroup: TERMINAL.replace("ghostty-surface-transient", "steam"),
                program: program(line),
                windows: vec![r"Z:\home\a\x.exe".into(), r"C:\launcher.exe".into()],
                steam_folder: Some(format!("{common}/Some Game")),
                steam_game: SteamGame::parse(MANIFEST),
                ..Facts::default()
            })
        };
        let found = game(&format!("{common}/Proton 9.0/files/bin/wineserver"));
        assert_eq!(
            (found.app.id.as_str(), found.via.as_deref()),
            ("steam:Some Game", Some("Steam"))
        );
        assert_eq!(found.app.icon.as_deref(), Some("steam_icon_42"));
        assert_eq!(game(&format!("{common}/Other/bin/other")).app.name, "Other");
        assert_eq!(game("/home/a/.local/share/Steam/steamwebhelper").app.name, "Steam");
        assert_eq!(game(&format!("{common}/SteamLinuxRuntime_sniper/x")).app.name, "Steam");
    }
}
