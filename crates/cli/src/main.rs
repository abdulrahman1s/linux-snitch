//! `snitchctl`: the service of linux-snitch from a terminal, a script or a panel.

mod args;
mod dns;
mod log;
mod mcp;
mod panel;
mod password;
mod show;

use anyhow::{Context, Result, bail};
use args::{Arguments, Command, Groups, Limits, Lists, Rules, Scope, Shell};
use panel::{BARS, Panel, STEP, Waiting};
use password::Prompt;
use snitch_core::backup::Backup;
use snitch_core::client::{Client, socket};
use snitch_core::limits::Limit;
use snitch_core::protocol::{
    Alert, Answer, Entry, Event, ListInfo, ListKind, Period, Reply, Request,
};
use snitch_core::rules::{Origin, Remote, Rule};
use snitch_core::tidy::{self, Finding};
use snitch_core::{demo, i18n, pause, tr};
use std::collections::HashMap;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

fn main() -> ExitCode {
    i18n::start(None);
    let arguments = match args::parse(std::env::args().skip(1)) {
        Ok(arguments) => arguments,
        Err(problem) => {
            eprintln!("snitchctl: {}\n{}", show::clean(&problem), tr!("cli-see-help"));
            return ExitCode::from(2);
        }
    };
    match run(&arguments) {
        Ok(()) => ExitCode::SUCCESS,
        // Who reads has seen enough, as `head` does.
        Err(problem) if closed(&problem) => ExitCode::SUCCESS,
        Err(problem) => {
            eprintln!("snitchctl: {}", show::clean(&format!("{problem:#}")));
            ExitCode::FAILURE
        }
    }
}

fn closed(problem: &anyhow::Error) -> bool {
    is(problem, std::io::ErrorKind::BrokenPipe)
}

fn is(problem: &anyhow::Error, kind: std::io::ErrorKind) -> bool {
    problem.downcast_ref::<std::io::Error>().is_some_and(|problem| problem.kind() == kind)
}

fn print(text: &str) -> Result<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())?;
    Ok(out.flush()?)
}

fn print_json(value: &impl serde::Serialize) -> Result<()> {
    // For a program each answer is a line, for a person it is easy to read.
    let text = if std::io::stdout().is_terminal() {
        serde_json::to_string_pretty(value)?
    } else {
        serde_json::to_string(value)?
    };
    print(&(text + "\n"))
}

/// A folder that is gone with the command.
struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Starts the demo in this process, and lets `client::socket` find it.
fn start_demo() -> Result<Folder> {
    let path = std::env::temp_dir().join(format!("linux-snitch-demo-{}", std::process::id()));
    std::fs::create_dir(&path)?;
    let folder = Folder(path);
    let socket = folder.0.join("socket");
    // SAFETY: this is the only thread so far.
    unsafe { std::env::set_var("LINUX_SNITCH_SOCKET", &socket) };
    let serving = socket.clone();
    std::thread::spawn(move || demo::serve(&serving));
    wait_for(&socket)?;
    Ok(folder)
}

fn wait_for(socket: &Path) -> Result<()> {
    let start = Instant::now();
    while std::os::unix::net::UnixStream::connect(socket).is_err() {
        if start.elapsed() > Duration::from_secs(5) {
            bail!("the demo did not start");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

fn run(arguments: &Arguments) -> Result<()> {
    match &arguments.command {
        Command::Help => return print(&(show::clean(&tr!("cli-help")) + "\n")),
        Command::Version => return print(concat!("snitchctl ", env!("CARGO_PKG_VERSION"), "\n")),
        Command::Completions(shell) => {
            return print(match shell {
                Shell::Bash => include_str!("../completions/snitchctl.bash"),
                Shell::Zsh => include_str!("../completions/_snitchctl"),
                Shell::Fish => include_str!("../completions/snitchctl.fish"),
            });
        }
        Command::Demo => return serve_demo(),
        _ => {}
    }
    let _folder = if arguments.demo { Some(start_demo()?) } else { None };
    if let Command::Watch { alerts } = arguments.command {
        return if arguments.json { watch_json(alerts) } else { watch(alerts) };
    }
    if let Command::Mcp { changes } = arguments.command {
        if std::io::stdin().is_terminal() {
            eprintln!("{}", show::clean(&tr!("cli-mcp-terminal")));
        }
        return mcp::serve(changes);
    }
    if let Command::Log(wanted) = &arguments.command {
        return log::run(wanted, arguments.json);
    }
    ask(&arguments.command, arguments.json)
}

fn serve_demo() -> Result<()> {
    let path = match std::env::var_os("LINUX_SNITCH_SOCKET") {
        Some(_) => socket(),
        None => {
            let folder =
                std::env::var_os("XDG_RUNTIME_DIR").context("XDG_RUNTIME_DIR is not set")?;
            Path::new(&folder).join("linux-snitch-demo.sock")
        }
    };
    eprintln!("{}", show::clean(&tr!("cli-demo", path = path.display().to_string())));
    demo::serve(&path).with_context(|| path.display().to_string())
}

/// For what shows servers or rules. The service asks for the password, once for this process.
fn unlock(client: &mut Client) -> Result<()> {
    if !client.state()?.locked {
        return Ok(());
    }
    let _prompt = if std::io::stdin().is_terminal() { Prompt::start() } else { None };
    client.request(&Request::Unlock)?;
    Ok(())
}

fn ask(command: &Command, json: bool) -> Result<()> {
    let mut client = Client::connect()?;
    if matches!(
        command,
        Command::Connections { .. }
            | Command::Backup(_)
            | Command::Dns(dns::Dns::Log)
            | Command::Rules(Rules::List | Rules::Check | Rules::Export | Rules::Enable(..))
    ) {
        unlock(&mut client)?;
    }
    match command {
        Command::Status => {
            let state = client.state()?;
            let entries = entries(&mut client)?;
            if json { print_json(&state) } else { print(&show::status(&state, &entries)) }
        }
        Command::Connections { filter } => {
            let mut entries = entries(&mut client)?;
            if let Some(filter) = filter.as_deref().map(str::to_lowercase) {
                let has = |text: &str| text.to_lowercase().contains(&filter);
                entries.retain(|entry| has(&entry.app.name) || has(&entry.server()));
            }
            entries.sort_by_key(|entry| std::cmp::Reverse(entry.last));
            if json { print_json(&entries) } else { print(&show::connections(&entries)) }
        }
        Command::Alerts => {
            let alerts = waiting(client)?;
            if json {
                return print_json(&alerts.iter().map(Waiting::new).collect::<Vec<_>>());
            }
            if alerts.is_empty() {
                return say(&tr!("cli-no-alerts"));
            }
            let now = show::now();
            let row = |alert: &Alert| {
                let left = tr!("cli-seconds-left", count = (alert.expires - now).max(0));
                let entry = &alert.entry;
                let arrow = show::arrow(entry.direction).into();
                let server = entry.server();
                vec![alert.id.to_string(), show::app(entry), arrow, server, show::port(entry), left]
            };
            print(&show::table(&alerts.iter().map(row).collect::<Vec<_>>()))
        }
        Command::Mode(None) => {
            let mode = client.state()?.mode;
            if json { print_json(&mode) } else { say(&i18n::text(mode.key())) }
        }
        Command::Mode(Some(mode)) => change(&mut client, &Request::SetMode(*mode), json),
        Command::Pause(minutes) => {
            change(&mut client, &Request::Pause(*minutes), json)?;
            let left = pause::clock(i64::from(*minutes) * 60);
            if json { Ok(()) } else { say(&tr!("cli-pause-started", left = left)) }
        }
        Command::Resume => change(&mut client, &Request::Resume, json),
        Command::Profile(None) => {
            let state = client.state()?;
            if json {
                return print_json(&state.profile);
            }
            let active = |name: &str| state.profile.as_deref() == Some(name);
            let mark = |name: &str| if active(name) { "✓" } else { "" }.to_owned();
            let rows = state.profiles.iter().map(|p| vec![mark(&p.name), p.name.clone()]);
            print(&show::table(&rows.collect::<Vec<_>>()))
        }
        Command::Profile(Some(name)) => {
            change(&mut client, &Request::SetProfile(name.clone()), json)
        }
        Command::Rules(command) => rules(&mut client, command, json),
        Command::Lists(command) => lists(&mut client, ListKind::Blocklist, command, json),
        Command::Groups(command) => groups(&mut client, command, json),
        Command::Limits(command) => limits(&mut client, command, json),
        Command::Dns(command) => dns::run(&mut client, command, json),
        Command::Answer(reply) => {
            let alerts = waiting(Client::connect()?)?;
            let alert = alerts.iter().find(|alert| alert.id == reply.alert);
            let entry = &alert.with_context(|| tr!("cli-alert-over"))?.entry;
            let answer = Answer {
                alert: reply.alert,
                allow: reply.allow,
                remote: remote(entry, reply.scope),
                this_port: reply.this_port,
                duration: reply.duration,
                profile: None,
            };
            change(&mut client, &Request::Answer(answer), json)
        }
        Command::Backup(file) => {
            let backup = Backup::of(&client.state()?, show::now());
            if file == "-" {
                let text = backup.text().map_err(anyhow::Error::msg)?;
                return print(&String::from_utf8(text)?);
            }
            backup.save(Path::new(file)).map_err(anyhow::Error::msg).context(file.clone())?;
            if json {
                print_json(&serde_json::json!({ "done": true }))
            } else {
                say(&tr!("cli-backup-saved", content = backup.summary()))
            }
        }
        Command::Restore { file, replace } => {
            let backup = if file == "-" {
                Backup::load(std::io::stdin(), show::now())
            } else {
                Backup::load(std::fs::File::open(file).context(file.clone())?, show::now())
            };
            let backup = Box::new(backup.map_err(anyhow::Error::msg).context(file.clone())?);
            let content = backup.summary();
            change(&mut client, &Request::Restore { backup, replace: *replace }, json)?;
            if json { Ok(()) } else { say(&tr!("cli-backup-restored", content = content)) }
        }
        // `run` has done them.
        Command::Help
        | Command::Version
        | Command::Watch { .. }
        | Command::Mcp { .. }
        | Command::Log(_)
        | Command::Demo
        | Command::Completions(_) => Ok(()),
    }
}

fn say(text: &str) -> Result<()> {
    print(&(show::clean(text) + "\n"))
}

/// What an answer is about. Without a name, only the address is known.
fn remote(entry: &Entry, scope: Scope) -> Remote {
    match (scope, &entry.host) {
        (Scope::Any, _) => Remote::Any,
        (Scope::Host, Some(host)) => Remote::Hosts(vec![host.clone()]),
        (Scope::Domain, Some(_)) => Remote::Domains(vec![entry.domain()]),
        (_, None) => Remote::Addresses(vec![snitch_core::net::Range::one(entry.address)]),
    }
}

/// The rules may be hidden from us, and then only the service knows.
fn needs_password(client: &mut Client, request: &Request) -> Result<bool> {
    let state = client.state()?;
    Ok(state.locked || request.needs_password(&state))
}

/// For requests that are answered only with yes or no.
fn change(client: &mut Client, request: &Request, json: bool) -> Result<()> {
    let asks = std::io::stdin().is_terminal() && needs_password(client, request)?;
    let _prompt = if asks { Prompt::start() } else { None };
    let id = match client.request(request)? {
        Reply::Rule(id) => Some(id),
        _ => None,
    };
    match (json, id) {
        (true, id) => print_json(&serde_json::json!({ "done": true, "id": id })),
        (false, Some(id)) => say(&tr!("cli-saved", id = id.to_string())),
        (false, None) => Ok(()),
    }
}

fn entries(client: &mut Client) -> Result<Vec<Entry>> {
    match client.request(&Request::Entries)? {
        Reply::Entries(entries) => Ok(entries),
        _ => bail!("the service has another version"),
    }
}

/// They come before the first tick.
fn waiting(client: Client) -> Result<Vec<Alert>> {
    let mut alerts = Vec::new();
    client.watch(false, |event| {
        match event {
            Event::Alert(alert) => alerts.push(*alert),
            Event::AlertOver(id) => alerts.retain(|alert| alert.id != id),
            Event::Tick { .. } => return false,
            _ => {}
        }
        true
    })?;
    Ok(alerts)
}

/// With `removable`, so that no program has to know the kinds of reasons.
fn finding(found: &Finding) -> serde_json::Value {
    let mut value = serde_json::json!(found);
    value["removable"] = found.reason.removable().into();
    value
}

fn rules(client: &mut Client, command: &Rules, json: bool) -> Result<()> {
    let state = client.state()?;
    match command {
        Rules::List if json => print_json(&state.rules),
        Rules::List => print(&show::rules(&state.rules)),
        Rules::Check => {
            let found = tidy::check(&state, show::now());
            if json {
                return print_json(&found.iter().map(finding).collect::<Vec<_>>());
            }
            if found.is_empty() {
                return say(&tr!("cli-tidy-none"));
            }
            print(&show::findings(&state.rules, &found))
        }
        Rules::Add(rule) => {
            let mut rule = rule.clone();
            // The name, if that app was seen before.
            if let Some(app) = &rule.app {
                let known = entries(client)?.into_iter().find(|entry| entry.app.id == *app);
                rule.app_name = known.map(|entry| entry.app.name);
            }
            change(client, &Request::SaveRule(rule), json)
        }
        Rules::Enable(id, enabled) => {
            let rule = state.rules.into_iter().find(|rule| rule.id == *id);
            let rule = Rule { enabled: *enabled, ..rule.with_context(|| tr!("cli-no-such-rule"))? };
            client.request(&Request::SaveRule(Box::new(rule)))?;
            if json { print_json(&serde_json::json!({ "done": true, "id": id })) } else { Ok(()) }
        }
        Rules::Delete(id) => change(client, &Request::DeleteRule(*id), json),
        Rules::Export => {
            // Those of the system and of the program are there anyway.
            let own: Vec<&Rule> = state.rules.iter().filter(|rule| rule.editable()).collect();
            print(&(serde_json::to_string_pretty(&own)? + "\n"))
        }
        Rules::Import(file) => {
            let mut text = String::new();
            if file == "-" {
                std::io::stdin().read_to_string(&mut text)?;
            } else {
                text = std::fs::read_to_string(file).with_context(|| file.clone())?;
            }
            let rules: Vec<Rule> = serde_json::from_str(&text).with_context(|| file.clone())?;
            let count = rules.len();
            for rule in rules {
                let origin = if rule.editable() { rule.origin } else { Origin::User };
                client.request(&Request::SaveRule(Box::new(Rule { id: 0, origin, ..rule })))?;
            }
            if json {
                print_json(&serde_json::json!({ "done": true, "count": count }))
            } else {
                say(&tr!("cli-imported", count = count))
            }
        }
    }
}

fn lists(client: &mut Client, kind: ListKind, command: &Lists, json: bool) -> Result<()> {
    match command {
        Lists::List => {
            let mut lists = client.state()?.lists;
            lists.retain(|list| list.kind == kind);
            if json { print_json(&lists) } else { print(&show::lists(&lists, kind)) }
        }
        Lists::Add(info) => change(client, &Request::SaveList(info.clone()), json),
        Lists::Enable(id, enabled) => {
            let list = ListInfo { enabled: *enabled, ..list(client, kind, *id)? };
            change(client, &Request::SaveList(list), json)
        }
        Lists::Delete(id) => {
            let id = list(client, kind, *id)?.id;
            change(client, &Request::DeleteList(id), json)
        }
        Lists::Update(id) => {
            let id = list(client, kind, *id)?.id;
            change(client, &Request::UpdateList(id), json)
        }
    }
}

fn list(client: &mut Client, kind: ListKind, id: u64) -> Result<ListInfo> {
    let found = client.state()?.lists.into_iter().find(|list| list.id == id && list.kind == kind);
    found.with_context(|| match kind {
        ListKind::Blocklist => tr!("cli-no-such-list"),
        ListKind::Rules => tr!("cli-no-such-group"),
    })
}

fn groups(client: &mut Client, command: &Groups, json: bool) -> Result<()> {
    match command {
        Groups::Lists(command) => lists(client, ListKind::Rules, command, json),
        Groups::MayAllow(id, may_allow) => {
            let group = ListInfo { may_allow: *may_allow, ..list(client, ListKind::Rules, *id)? };
            change(client, &Request::SaveList(group), json)
        }
        Groups::Show(id) => {
            let info = list(client, ListKind::Rules, *id)?;
            let Reply::Rules(rules) = client.request(&Request::GroupRules(*id))? else {
                bail!("the service has another version");
            };
            if json { print_json(&rules) } else { print(&show::group(&info, &rules)) }
        }
    }
}

fn limits(client: &mut Client, command: &Limits, json: bool) -> Result<()> {
    let usages = client.state()?.limits;
    match command {
        Limits::List if json => print_json(&usages),
        Limits::List if usages.is_empty() => say(&tr!("cli-no-limits")),
        Limits::List => print(&show::limits(&usages)),
        Limits::Add(limit) => {
            let mut limit = limit.clone();
            if let Some(app) = &limit.app {
                let known = entries(client)?.into_iter().find(|entry| entry.app.id == *app);
                limit.app_name = known.map(|entry| entry.app.name);
            }
            change(client, &Request::SaveLimit(limit), json)
        }
        Limits::Enable(id, enabled) => {
            let usage = usages.into_iter().find(|usage| usage.limit.id == *id);
            let limit = usage.with_context(|| tr!("cli-no-such-limit"))?.limit;
            change(client, &Request::SaveLimit(Limit { enabled: *enabled, ..limit }), json)
        }
        Limits::Delete(id) => change(client, &Request::DeleteLimit(*id), json),
        Limits::Lift(id, lifted) => {
            change(client, &Request::LiftLimit { id: *id, lifted: *lifted }, json)
        }
    }
}

/// A line for each connection, as it is made or denied.
fn watch(alerts: bool) -> Result<()> {
    let mut client = Client::connect()?;
    unlock(&mut client)?;
    let known = entries(&mut client)?;
    let mut counts: HashMap<u64, (u64, u64)> =
        known.iter().map(|entry| (entry.id, (entry.allowed, entry.denied))).collect();
    let mut result = Ok(());
    client.watch(alerts, |event| {
        let mut lines = Vec::new();
        match event {
            Event::Tick { entries, .. } => {
                for entry in entries {
                    let now = (entry.allowed, entry.denied);
                    let before = counts.insert(entry.id, now).unwrap_or_default();
                    if now.0 > before.0 {
                        lines.push(line(&show::allowed(&entry), &entry));
                    }
                    if now.1 > before.1 {
                        lines.push(line(&tr!("cli-denied"), &entry));
                    }
                }
            }
            Event::Alert(alert) => {
                let what = tr!("cli-waits", id = alert.id.to_string());
                lines.push(line(&what, &alert.entry));
            }
            Event::NewApp(new) => {
                lines.push(format!("{}: {} → {}", tr!("cli-new-app"), new.app.name, new.server));
            }
            _ => {}
        }
        result = lines.iter().try_for_each(|line| say(line));
        result.is_ok()
    })?;
    result?;
    bail!("the service stopped")
}

fn line(what: &str, entry: &Entry) -> String {
    let (app, arrow) = (show::app(entry), show::arrow(entry.direction));
    format!("{what}: {app} {arrow} {} {}", entry.server(), show::port(entry))
}

/// For panels: goes on when the service comes back, and says so when it is gone.
fn watch_json(alerts: bool) -> Result<()> {
    loop {
        // What went wrong is shown by the next line, which tries again.
        let forbidden = match watch_once(alerts) {
            Err(problem) if closed(&problem) => return Err(problem),
            Err(problem) => is(&problem, std::io::ErrorKind::PermissionDenied),
            Ok(()) => false,
        };
        print(if forbidden {
            "{\"running\":false,\"forbidden\":true}\n"
        } else {
            "{\"running\":false}\n"
        })?;
        std::thread::sleep(Duration::from_secs(2));
    }
}

fn watch_once(alerts: bool) -> Result<()> {
    let mut client = Client::connect()?;
    let mut panel = Panel::new(entries(&mut client)?);
    let now = show::now();
    for step in now / STEP - BARS + 1..=now / STEP {
        let (from, to) = (step * STEP, ((step + 1) * STEP).min(now));
        let period = Period { from, to, step: STEP, entries: None };
        if let Reply::Traffic(traffic) = client.request(&Request::Traffic(period))? {
            panel.earlier(step, &traffic);
        }
    }
    let mut result = Ok(());
    client.watch(alerts, |event| {
        // Each second, and at once if someone has to look.
        let show = matches!(event, Event::Tick { .. } | Event::Alert(_) | Event::AlertOver(_));
        let now = show::now();
        panel.take(event, now);
        if show {
            result = serde_json::to_string(&panel.line(now))
                .map_err(Into::into)
                .and_then(|line| print(&(line + "\n")));
        }
        result.is_ok()
    })?;
    result
}
