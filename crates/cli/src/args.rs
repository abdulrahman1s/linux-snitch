//! What was typed, as a value. Nothing here asks the service.

use crate::dns::{self, Dns};
use snitch_core::blocklist::Names;
use snitch_core::limits::{Every, Limit, Reached, parse_size};
use snitch_core::net::{Direction, Protocol, host_name};
use snitch_core::pause;
use snitch_core::protocol::{Duration, ListInfo, ListKind, Mode};
use snitch_core::rules::{Action, Remote, Rule};
use snitch_core::tr;

#[derive(Debug, PartialEq)]
pub struct Arguments {
    pub json: bool,
    pub demo: bool,
    pub command: Command,
}

#[derive(Debug, PartialEq)]
pub enum Command {
    Help,
    Version,
    Status,
    Watch {
        alerts: bool,
    },
    Connections {
        filter: Option<String>,
    },
    Log(Log),
    Alerts,
    Mode(Option<Mode>),
    /// For this many minutes.
    Pause(u32),
    Resume,
    /// `Some(None)`: no profile.
    Profile(Option<Option<String>>),
    Rules(Rules),
    Lists(Lists),
    Groups(Groups),
    Limits(Limits),
    Dns(Dns),
    Answer(Reply),
    /// `-`: standard output, and standard input to restore it.
    Backup(String),
    Restore {
        file: String,
        replace: bool,
    },
    /// For AI assistants, which may only look without `changes`.
    Mcp {
        changes: bool,
    },
    Demo,
    Completions(Shell),
}

#[derive(Debug, PartialEq)]
pub struct Log {
    pub follow: bool,
    pub denied: bool,
    /// A part of its name, or its ID.
    pub app: Option<String>,
}

#[derive(Debug, PartialEq)]
pub enum Rules {
    List,
    Check,
    Add(Box<Rule>),
    Enable(u64, bool),
    Delete(u64),
    Export,
    /// From a file, or from standard input with `-`.
    Import(String),
}

#[derive(Debug, PartialEq)]
pub enum Lists {
    List,
    Add(ListInfo),
    Enable(u64, bool),
    Delete(u64),
    Update(u64),
}

/// Groups of rules are lists, too.
#[derive(Debug, PartialEq)]
pub enum Groups {
    Lists(Lists),
    Show(u64),
    MayAllow(u64, bool),
}

#[derive(Debug, PartialEq)]
pub enum Limits {
    List,
    Add(Limit),
    Enable(u64, bool),
    Delete(u64),
    /// More until the period ends, or not any more.
    Lift(u64, bool),
}

#[derive(Debug, PartialEq)]
pub struct Reply {
    pub alert: u64,
    pub allow: bool,
    pub scope: Scope,
    pub this_port: bool,
    pub duration: Duration,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Scope {
    Host,
    #[default]
    Domain,
    Any,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Shell {
    Bash,
    Zsh,
    Fish,
}

/// The words that are left, without those for every command.
pub struct Words(Vec<String>);

impl Words {
    fn flag(&mut self, name: &str) -> bool {
        let before = self.0.len();
        self.0.retain(|word| word != name);
        self.0.len() != before
    }

    /// `--name value` or `--name=value`.
    fn value(&mut self, name: &str) -> Result<Option<String>, String> {
        let found = self.0.iter().position(|word| {
            word.strip_prefix(name).is_some_and(|rest| rest.is_empty() || rest.starts_with('='))
        });
        let Some(at) = found else { return Ok(None) };
        let word = self.0.remove(at);
        if let Some((_, value)) = word.split_once('=') {
            return Ok(Some(value.to_owned()));
        }
        if at == self.0.len() || self.0[at].starts_with("--") {
            return Err(tr!("cli-needs-value", option = name));
        }
        Ok(Some(self.0.remove(at)))
    }

    pub fn values(&mut self, name: &str) -> Result<Vec<String>, String> {
        std::iter::from_fn(|| self.value(name).transpose()).collect()
    }

    pub fn next(&mut self) -> Option<String> {
        let at = self.0.iter().position(|word| !word.starts_with("--"))?;
        Some(self.0.remove(at))
    }

    pub fn need(&mut self, what: &str) -> Result<String, String> {
        self.next().ok_or_else(|| tr!("cli-missing", what = what))
    }

    fn number(&mut self, what: &str) -> Result<u64, String> {
        let word = self.need(what)?;
        word.parse().map_err(|_| tr!("cli-not-a-number", word = word))
    }

    fn end(self) -> Result<(), String> {
        self.0.into_iter().next().map_or(Ok(()), |word| Err(unknown(&word)))
    }
}

pub fn unknown(word: &str) -> String {
    tr!("cli-unknown", word = word)
}

pub fn parse(words: impl IntoIterator<Item = String>) -> Result<Arguments, String> {
    let mut words = Words(words.into_iter().collect());
    let json = words.flag("--json");
    let demo = words.flag("--demo");
    if words.flag("--help") || words.flag("-h") {
        return Ok(Arguments { json, demo, command: Command::Help });
    }
    if words.flag("--version") || words.flag("-V") {
        return Ok(Arguments { json, demo, command: Command::Version });
    }
    let name = words.next().unwrap_or_else(|| "help".into());
    let command = match name.as_str() {
        "help" => Command::Help,
        "version" => Command::Version,
        "status" => Command::Status,
        "watch" => Command::Watch { alerts: words.flag("--alerts") },
        "connections" => Command::Connections { filter: words.next() },
        "log" => Command::Log(Log {
            follow: words.flag("--follow"),
            denied: words.flag("--denied"),
            app: words.value("--app")?,
        }),
        "alerts" => Command::Alerts,
        "mode" => Command::Mode(words.next().map(|word| mode(&word)).transpose()?),
        "pause" => Command::Pause(minutes(&mut words)?),
        "resume" => Command::Resume,
        "profile" => Command::Profile(words.next().map(|word| (word != "none").then_some(word))),
        "rules" => Command::Rules(rules(&mut words)?),
        "lists" => Command::Lists(lists(&mut words)?),
        "groups" => Command::Groups(groups(&mut words)?),
        "limits" => Command::Limits(limits(&mut words)?),
        "dns" => Command::Dns(dns::parse(&mut words)?),
        "answer" => Command::Answer(answer(&mut words)?),
        "backup" => Command::Backup(words.need("FILE")?),
        "restore" => {
            let replace = words.flag("--replace");
            Command::Restore { file: words.need("FILE")?, replace }
        }
        "mcp" => Command::Mcp { changes: words.flag("--changes") },
        "demo" => Command::Demo,
        "completions" => Command::Completions(match words.need("bash, zsh, fish")?.as_str() {
            "bash" => Shell::Bash,
            "zsh" => Shell::Zsh,
            "fish" => Shell::Fish,
            other => return Err(unknown(other)),
        }),
        other => return Err(unknown(other)),
    };
    words.end()?;
    Ok(Arguments { json, demo, command })
}

pub fn mode_name(mode: Mode) -> &'static str {
    match mode {
        Mode::Alert => "alert",
        Mode::SilentAllow => "silent-allow",
        Mode::SilentDeny => "silent-deny",
    }
}

fn mode(word: &str) -> Result<Mode, String> {
    Mode::ALL.into_iter().find(|mode| mode_name(*mode) == word).ok_or_else(|| unknown(word))
}

fn minutes(words: &mut Words) -> Result<u32, String> {
    let Some(word) = words.next() else { return Ok(pause::USUAL) };
    let minutes = word.parse().map_err(|_| tr!("cli-not-a-number", word = word))?;
    if !pause::possible(minutes) {
        return Err(tr!("cli-pause-wrong", most = pause::LONGEST.to_string()));
    }
    Ok(minutes)
}

fn action(word: &str) -> Result<Action, String> {
    Ok(match word {
        "allow" => Action::Allow,
        "deny" => Action::Deny,
        "ask" => Action::Ask,
        _ => return Err(unknown(word)),
    })
}

fn rules(words: &mut Words) -> Result<Rules, String> {
    let name = words.next().unwrap_or_else(|| "list".into());
    Ok(match name.as_str() {
        "list" => Rules::List,
        "check" => Rules::Check,
        "add" => Rules::Add(Box::new(rule(words)?)),
        "enable" | "disable" => Rules::Enable(words.number("ID")?, name == "enable"),
        "delete" => Rules::Delete(words.number("ID")?),
        "export" => Rules::Export,
        "import" => Rules::Import(words.need("FILE")?),
        other => return Err(unknown(other)),
    })
}

fn rule(words: &mut Words) -> Result<Rule, String> {
    let name = |word: &String| host_name(word).ok_or_else(|| tr!("cli-not-a-name", word = word));
    let names = |words: Vec<String>| words.iter().map(name).collect::<Result<Vec<_>, _>>();
    let domains = names(words.values("--domain")?)?;
    let hosts = names(words.values("--host")?)?;
    let addresses = words
        .values("--address")?
        .iter()
        .map(|word| word.parse())
        .collect::<Result<Vec<_>, String>>()?;
    let mut remotes: Vec<Remote> = Vec::new();
    remotes.extend((!domains.is_empty()).then_some(Remote::Domains(domains)));
    remotes.extend((!hosts.is_empty()).then_some(Remote::Hosts(hosts)));
    remotes.extend((!addresses.is_empty()).then_some(Remote::Addresses(addresses)));
    remotes.extend(words.flag("--local").then_some(Remote::LocalNetwork));
    if remotes.len() > 1 {
        return Err(tr!("cli-one-kind"));
    }
    let (incoming, outgoing) = (words.flag("--in"), words.flag("--out"));
    let protocol = match words.value("--protocol")?.as_deref() {
        None => None,
        Some("tcp") => Some(Protocol::Tcp),
        Some("udp") => Some(Protocol::Udp),
        Some("icmp") => Some(Protocol::Icmp),
        Some(other) => return Err(unknown(other)),
    };
    Ok(Rule {
        app: words.value("--app")?,
        process: words.value("--process")?,
        ports: words.value("--port")?.map(|word| ports(&word)).transpose()?,
        profile: words.value("--profile")?,
        notes: words.value("--note")?.unwrap_or_default(),
        priority: words.flag("--priority"),
        remote: remotes.pop().unwrap_or_default(),
        direction: match (incoming, outgoing) {
            (true, false) => Some(Direction::In),
            (false, true) => Some(Direction::Out),
            _ => None,
        },
        protocol,
        // The last one: everything before it takes the values of options away.
        action: action(&words.need("allow, deny, ask")?)?,
        ..Rule::default()
    })
}

pub fn ports(word: &str) -> Result<(u16, u16), String> {
    let (low, high) = word.split_once('-').unwrap_or((word, word));
    match (low.parse(), high.parse()) {
        (Ok(low), Ok(high)) if low <= high => Ok((low, high)),
        _ => Err(tr!("cli-not-a-port", word = word)),
    }
}

fn lists(words: &mut Words) -> Result<Lists, String> {
    let name = words.next().unwrap_or_else(|| "list".into());
    Ok(match name.as_str() {
        "list" => Lists::List,
        "add" => {
            let hours = hours(words)?;
            let names = if words.flag("--hosts") { Names::Hosts } else { Names::Domains };
            let (name, url) = (words.need("NAME")?, words.need("URL")?);
            Lists::Add(ListInfo { name, url, names, hours, enabled: true, ..ListInfo::default() })
        }
        "enable" | "disable" => Lists::Enable(words.number("ID")?, name == "enable"),
        "delete" => Lists::Delete(words.number("ID")?),
        "update" => Lists::Update(words.number("ID")?),
        other => return Err(unknown(other)),
    })
}

fn hours(words: &mut Words) -> Result<u32, String> {
    let hours = words.value("--hours")?.unwrap_or_else(|| "24".into());
    hours.parse().map_err(|_| tr!("cli-not-a-number", word = hours))
}

fn groups(words: &mut Words) -> Result<Groups, String> {
    let name = words.next().unwrap_or_else(|| "list".into());
    Ok(match name.as_str() {
        "add" => {
            let (hours, may_allow) = (hours(words)?, words.flag("--may-allow"));
            let (name, url) = (words.need("NAME")?, words.need("URL")?);
            let kind = ListKind::Rules;
            Groups::Lists(Lists::Add(ListInfo {
                name,
                url,
                hours,
                may_allow,
                kind,
                enabled: true,
                ..ListInfo::default()
            }))
        }
        "show" => Groups::Show(words.number("ID")?),
        "may-allow" | "only-deny" => Groups::MayAllow(words.number("ID")?, name == "may-allow"),
        _ => {
            words.0.insert(0, name);
            Groups::Lists(lists(words)?)
        }
    })
}

fn limits(words: &mut Words) -> Result<Limits, String> {
    let name = words.next().unwrap_or_else(|| "list".into());
    Ok(match name.as_str() {
        "list" => Limits::List,
        "add" => {
            let (app, start) = (words.value("--app")?, words.value("--start")?);
            let action = match words.need("warn, block")?.as_str() {
                "warn" => Reached::Warn,
                "block" => Reached::Block,
                other => return Err(unknown(other)),
            };
            let size = words.need("SIZE")?;
            let bytes = parse_size(&size).ok_or_else(|| tr!("cli-not-a-size", word = size))?;
            let word = words.need("day, week, month")?;
            let period = Every::ALL.into_iter().find(|every| every.name() == word);
            let period = period.ok_or_else(|| unknown(&word))?;
            let start = start.map_or(Ok(1), |word| start_day(period, &word))?;
            Limits::Add(Limit { app, bytes, period, start, action, ..Limit::default() })
        }
        "enable" | "disable" => Limits::Enable(words.number("ID")?, name == "enable"),
        "delete" => Limits::Delete(words.number("ID")?),
        "allow" | "block" => Limits::Lift(words.number("ID")?, name == "allow"),
        other => return Err(unknown(other)),
    })
}

/// The day on which a week or a month starts.
fn start_day(period: Every, word: &str) -> Result<u8, String> {
    const DAYS: [&str; 7] =
        ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"];
    let day = match period {
        Every::Day => None,
        Every::Week => DAYS.iter().position(|day| *day == word).map(|at| at as u8 + 1),
        Every::Month => word.parse().ok().filter(|day| (1..=31).contains(day)),
    };
    day.ok_or_else(|| tr!("cli-not-a-start", word = word))
}

fn answer(words: &mut Words) -> Result<Reply, String> {
    let duration = match words.value("--for")?.as_deref() {
        None | Some("forever") => Duration::Forever,
        Some("once") => Duration::Once,
        Some("quit") => Duration::UntilQuit,
        Some("restart") => Duration::UntilRestart,
        Some("hour") => Duration::OneHour,
        Some(other) => return Err(unknown(other)),
    };
    let scopes = [("--host", Scope::Host), ("--domain", Scope::Domain), ("--any", Scope::Any)]
        .map(|(name, scope)| words.flag(name).then_some(scope));
    let mut scopes = scopes.into_iter().flatten();
    let scope = scopes.next().unwrap_or_default();
    if scopes.next().is_some() {
        return Err(tr!("cli-one-kind"));
    }
    let this_port = words.flag("--this-port");
    let alert = words.number("ALERT")?;
    let allow = match action(&words.need("allow, deny")?)? {
        Action::Allow => true,
        Action::Deny => false,
        Action::Ask => return Err(unknown("ask")),
    };
    Ok(Reply { alert, allow, scope, this_port, duration })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(line: &str) -> Result<Command, String> {
        super::parse(line.split_whitespace().map(Into::into)).map(|arguments| arguments.command)
    }

    #[test]
    fn simple_commands() {
        assert_eq!(parse(""), Ok(Command::Help));
        assert_eq!(parse("rules add --help"), Ok(Command::Help));
        assert_eq!(parse("mode"), Ok(Command::Mode(None)));
        assert_eq!(parse("mode silent-deny"), Ok(Command::Mode(Some(Mode::SilentDeny))));
        assert_eq!(parse("pause"), Ok(Command::Pause(10)));
        assert_eq!(parse("pause 1440"), Ok(Command::Pause(1440)));
        assert_eq!(parse("resume"), Ok(Command::Resume));
        assert_eq!(parse("profile"), Ok(Command::Profile(None)));
        assert_eq!(parse("profile none"), Ok(Command::Profile(Some(None))));
        assert_eq!(parse("profile Work"), Ok(Command::Profile(Some(Some("Work".into())))));
        assert_eq!(parse("rules check"), Ok(Command::Rules(Rules::Check)));
        assert_eq!(parse("watch --alerts"), Ok(Command::Watch { alerts: true }));
        assert_eq!(parse("mcp"), Ok(Command::Mcp { changes: false }));
        assert_eq!(parse("mcp --changes"), Ok(Command::Mcp { changes: true }));
        let log = |follow, denied, app: Option<&str>| {
            Ok(Command::Log(Log { follow, denied, app: app.map(Into::into) }))
        };
        assert_eq!(parse("log"), log(false, false, None));
        assert_eq!(parse("log --app=curl --denied --follow"), log(true, true, Some("curl")));
        assert_eq!(parse("backup a.json"), Ok(Command::Backup("a.json".into())));
        let restore = |replace| Ok(Command::Restore { file: "a.json".into(), replace });
        assert_eq!(parse("restore a.json"), restore(false));
        assert_eq!(parse("restore --replace a.json"), restore(true));
        let all = super::parse(["--json", "status", "--demo"].map(Into::into)).unwrap();
        assert_eq!(all, Arguments { json: true, demo: true, command: Command::Status });
    }

    #[test]
    fn rules_to_add() {
        let line = "rules add deny --app app:x --domain=Example.com --domain b.org --port 80-90 \
                    --protocol tcp --out --priority";
        let Ok(Command::Rules(Rules::Add(rule))) = parse(line) else { panic!() };
        let expected = Rule {
            action: Action::Deny,
            app: Some("app:x".into()),
            remote: Remote::Domains(vec!["example.com".into(), "b.org".into()]),
            ports: Some((80, 90)),
            protocol: Some(Protocol::Tcp),
            direction: Some(Direction::Out),
            priority: true,
            ..Rule::default()
        };
        assert_eq!(*rule, expected);
    }

    #[test]
    fn answers() {
        let expected = |allow, scope, duration| {
            Ok(Command::Answer(Reply { alert: 7, allow, scope, this_port: false, duration }))
        };
        assert_eq!(parse("answer 7 allow"), expected(true, Scope::Domain, Duration::Forever));
        assert_eq!(
            parse("answer 7 deny --any --for once"),
            expected(false, Scope::Any, Duration::Once)
        );
    }

    #[test]
    fn groups_of_rules() {
        assert_eq!(parse("groups"), Ok(Command::Groups(Groups::Lists(Lists::List))));
        let info = ListInfo {
            name: "Mine".into(),
            url: "https://example.org/rules".into(),
            hours: 5,
            kind: ListKind::Rules,
            enabled: true,
            ..ListInfo::default()
        };
        let line = "groups add Mine https://example.org/rules --hours 5";
        let added = |info| Ok(Command::Groups(Groups::Lists(Lists::Add(info))));
        assert_eq!(parse(line), added(info.clone()));
        let line = format!("{line} --may-allow");
        assert_eq!(parse(&line), added(ListInfo { may_allow: true, ..info }));
        let only = Groups::MayAllow(3, false);
        assert_eq!(parse("groups only-deny 3"), Ok(Command::Groups(only)));
        let off = Groups::Lists(Lists::Enable(3, false));
        assert_eq!(parse("groups disable 3"), Ok(Command::Groups(off)));
    }

    #[test]
    fn data_limits() {
        let add = |limit| Ok(Command::Limits(Limits::Add(limit)));
        let limit = Limit {
            app: Some("app:x".into()),
            bytes: 5_000_000_000,
            start: 15,
            action: Reached::Block,
            ..Limit::default()
        };
        let line = "limits add block 5GB month --app app:x --start 15";
        assert_eq!(parse(line), add(limit.clone()));
        let week =
            Limit { app: None, period: Every::Week, start: 6, action: Reached::Warn, ..limit };
        assert_eq!(parse("limits add --start saturday warn 5GB week"), add(week));
        assert_eq!(parse("limits"), Ok(Command::Limits(Limits::List)));
        assert_eq!(parse("limits allow 3"), Ok(Command::Limits(Limits::Lift(3, true))));
        assert_eq!(parse("limits disable 3"), Ok(Command::Limits(Limits::Enable(3, false))));
    }

    #[test]
    fn encrypted_dns() {
        use snitch_core::dns::{Choice, Protocol};
        let dns = |line: &str| match parse(line) {
            Ok(Command::Dns(dns)) => dns,
            other => panic!("{line}: {other:?}"),
        };
        assert_eq!(dns("dns"), Dns::Status);
        assert_eq!(dns("dns off"), Dns::On(false));
        let quad9 = Choice::of("quad9", Protocol::Https);
        assert_eq!(dns("dns set quad9"), Dns::Set(vec![quad9.clone()], None));
        let own = Choice::custom("tls://dns.example.org");
        assert_eq!(
            dns("dns set quad9 tls://dns.example.org --local corp.example"),
            Dns::Set(vec![quad9, own], Some(vec!["corp.example".into()]))
        );
        let nextdns = Choice { id: "abc123".into(), ..Choice::of("nextdns", Protocol::Quic) };
        assert_eq!(dns("dns test nextdns/quic/abc123"), Dns::Test(Some(nextdns)));
        assert_eq!(dns("dns speed tls"), Dns::Speed(Protocol::Tls));
        assert_eq!(dns("dns pause"), Dns::Pause(5));
        for line in [
            "dns set",
            "dns set nobody",
            "dns set google/quic",
            "dns set nextdns",
            "dns speed fast",
            "dns pause 600",
            "dns log maybe",
        ] {
            assert!(parse(line).is_err(), "{line}");
        }
    }

    #[test]
    fn mistakes() {
        for line in [
            "nonsense",
            "status more",
            "status --wrong",
            "status --changes",
            "mcp changes",
            "mode loud",
            "pause 0",
            "pause 1441",
            "pause -5",
            "pause long",
            "resume 5",
            "log curl",
            "log --app",
            "answer 7",
            "answer x allow",
            "answer 7 ask",
            "answer 7 allow --for ever",
            "answer 7 allow --host --any",
            "rules add",
            "rules add deny --port 9-1",
            "rules add deny --port",
            "rules add deny --app --out",
            "rules add deny --domain a.org --host b.org",
            "rules add deny --domain 1.2.3.4",
            "rules add deny --address nowhere",
            "rules delete",
            "rules check 5",
            "lists add name",
            "backup",
            "backup a.json --replace",
            "restore --replace",
            "lists add name url --may-allow",
            "groups add name",
            "groups show",
            "groups nonsense",
            "completions tcsh",
            "limits add 5GB day",
            "limits add warn 5 day",
            "limits add warn 5GB year",
            "limits add warn 5GB day --start 2",
            "limits add warn 5GB week --start 2",
            "limits add warn 5GB month --start 32",
            "limits delete",
        ] {
            assert!(parse(line).is_err(), "{line}");
        }
    }
}
