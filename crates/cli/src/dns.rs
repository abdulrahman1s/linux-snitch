//! `snitchctl dns`: what was typed, and what it does.

use crate::args::{Words, unknown};
use crate::{change, print, print_json, say, show};
use anyhow::{Result, bail};
use snitch_core::client::Client;
use snitch_core::dns::{
    self, Choice, DnsLogEntry, DnsReply, DnsRequest, DnsSettings, DnsStatus, DnsTest, PROVIDERS,
    Protocol, milliseconds, provider,
};
use snitch_core::format::ago;
use snitch_core::protocol::{Reply, Request};
use snitch_core::{i18n, tr};
use std::io::{IsTerminal, Write};

/// As long as a login page needs.
const PAUSE: u32 = 5;

#[derive(Debug, PartialEq)]
pub enum Dns {
    Status,
    Providers,
    On(bool),
    /// `None`: the local domains stay.
    Set(Vec<Choice>, Option<Vec<String>>),
    /// Without one: those in use.
    Test(Option<Choice>),
    Speed(Protocol),
    Log,
    SetLog(bool),
    Pause(u32),
    Flush,
}

pub fn parse(words: &mut Words) -> Result<Dns, String> {
    let name = words.next().unwrap_or_else(|| "status".into());
    Ok(match name.as_str() {
        "status" => Dns::Status,
        "providers" => Dns::Providers,
        "on" | "off" => Dns::On(name == "on"),
        "set" => {
            let local = words.values("--local")?;
            // `--local=` takes them away.
            let given = !local.is_empty();
            let local = local.into_iter().filter(|name| !name.is_empty()).collect();
            let mut servers = vec![choice(&words.need("SERVER")?)?];
            if let Some(second) = words.next() {
                servers.push(choice(&second)?);
            }
            Dns::Set(servers, given.then_some(local))
        }
        "test" => Dns::Test(words.next().map(|word| choice(&word)).transpose()?),
        "speed" => {
            let word = words.next().unwrap_or_else(|| Protocol::default().id().into());
            Dns::Speed(protocol(&word)?)
        }
        "log" => match words.next().as_deref() {
            None => Dns::Log,
            Some("on") => Dns::SetLog(true),
            Some("off") => Dns::SetLog(false),
            Some(other) => return Err(unknown(other)),
        },
        "pause" => match words.next() {
            None => Dns::Pause(PAUSE),
            Some(word) => match word.parse() {
                Ok(minutes @ 1..=dns::MOST_PAUSE_MINUTES) => Dns::Pause(minutes),
                _ => return Err(tr!("cli-not-a-number", word = word)),
            },
        },
        "resume" => Dns::Pause(0),
        "flush" => Dns::Flush,
        other => return Err(unknown(other)),
    })
}

fn protocol(word: &str) -> Result<Protocol, String> {
    Protocol::ALL.into_iter().find(|protocol| protocol.id() == word).ok_or_else(|| {
        let all: Vec<&str> = Protocol::ALL.iter().map(|protocol| protocol.id()).collect();
        tr!("dns-cli-not-a-protocol", word = word, protocols = all.join(", "))
    })
}

/// `quad9`, `quad9/tls`, `nextdns/https/abc123` or the address of an own one.
fn choice(word: &str) -> Result<Choice, String> {
    let mut parts = word.splitn(3, '/');
    let name = parts.next().unwrap_or_default();
    let Some(provider) = provider(name) else {
        let choice = Choice::custom(word);
        return choice.resolve().map(|_| choice).map_err(|problem| format!("{problem:#}"));
    };
    let protocol = match parts.next() {
        Some(word) => protocol(word)?,
        None => provider.protocols()[0],
    };
    let id = parts.next().unwrap_or_default().to_owned();
    let choice = Choice { id, ..Choice::of(provider.id, protocol) };
    choice.resolve().map(|_| choice).map_err(|problem| format!("{problem:#}"))
}

fn ask(client: &mut Client, request: DnsRequest) -> Result<DnsReply> {
    match client.request(&Request::Dns(request))? {
        Reply::Dns(reply) => match *reply {
            DnsReply::Error(problem) => bail!(problem),
            reply => Ok(reply),
        },
        _ => bail!("the service has another version"),
    }
}

fn status(client: &mut Client) -> Result<DnsStatus> {
    match ask(client, DnsRequest::Status)? {
        DnsReply::Status(status) => Ok(*status),
        _ => bail!("the service has another version"),
    }
}

fn test(client: &mut Client, choice: &Choice) -> Result<DnsTest> {
    // For an own server the password may be needed.
    let request = Request::Dns(DnsRequest::Test(choice.clone()));
    let asks = std::io::stdin().is_terminal() && request.needs_password(&client.state()?);
    let _prompt = if asks { crate::password::Prompt::start() } else { None };
    match ask(client, DnsRequest::Test(choice.clone())) {
        Ok(DnsReply::Test(test)) => Ok(test),
        Ok(_) => bail!("the service has another version"),
        Err(problem) => Err(problem),
    }
}

pub fn run(client: &mut Client, command: &Dns, json: bool) -> Result<()> {
    let settings = client.state()?.dns;
    match command {
        Dns::Status => {
            let status = status(client)?;
            if json {
                return print_json(&serde_json::json!({ "settings": settings, "status": status }));
            }
            print(&status_text(&settings, &status))
        }
        Dns::Providers => print_providers(json),
        Dns::On(on) => {
            let mut new = DnsSettings { on: *on, ..settings };
            if *on && new.servers.is_empty() {
                new.servers = DnsSettings::suggested().servers;
            }
            let text = if *on { tr!("dns-cli-turned-on") } else { tr!("dns-cli-turned-off") };
            let manager = status(client)?.manager;
            change(client, &Request::Dns(DnsRequest::Set(new)), json)?;
            if json {
                return Ok(());
            }
            if *on {
                say(&i18n::text(manager.key()))?;
            }
            say(&text)
        }
        Dns::Set(servers, local) => {
            let local = local.clone().unwrap_or(settings.local);
            let new = DnsSettings { servers: servers.clone(), local, ..settings };
            let on = new.on;
            change(client, &Request::Dns(DnsRequest::Set(new)), json)?;
            if json {
                return Ok(());
            }
            say(&tr!("dns-cli-chosen", servers = names(servers)))?;
            if on { Ok(()) } else { say(&tr!("dns-cli-off-about")) }
        }
        Dns::Test(choice) => {
            let mut choices = choice.clone().map_or(settings.servers, |choice| vec![choice]);
            if choices.is_empty() {
                choices = DnsSettings::suggested().servers;
            }
            let tests: Result<Vec<DnsTest>> =
                choices.iter().map(|choice| test(client, choice)).collect();
            let tests = tests?;
            if json {
                print_json(&tests)?;
            } else {
                print(&tests_text(&choices, &tests))?;
            }
            let bad = tests.iter().find_map(|test| test.problem.clone());
            bad.map_or(Ok(()), |problem| bail!(problem))
        }
        Dns::Speed(protocol) => speed(client, *protocol, json),
        Dns::Log => {
            let DnsReply::Log(lines) = ask(client, DnsRequest::Log { after: 0 })? else {
                bail!("the service has another version");
            };
            if json {
                return print_json(&lines);
            }
            if status(client)?.log.is_none() {
                return say(&tr!("dns-log-off"));
            }
            print(&log_text(&settings, &lines))
        }
        Dns::SetLog(on) => {
            change(client, &Request::Dns(DnsRequest::SetLog(*on)), json)?;
            if *on && !json { say(&tr!("dns-cli-log-on")) } else { Ok(()) }
        }
        Dns::Pause(minutes) => {
            change(client, &Request::Dns(DnsRequest::Pause(*minutes)), json)?;
            if *minutes > 0 && !json { say(&tr!("problem-dns-paused")) } else { Ok(()) }
        }
        Dns::Flush => {
            change(client, &Request::Dns(DnsRequest::Flush), json)?;
            if json { Ok(()) } else { say(&tr!("dns-flushed")) }
        }
    }
}

fn names(servers: &[Choice]) -> String {
    let name = |choice: &Choice| format!("{} ({})", choice.title(), choice.protocol.name());
    servers.iter().map(name).collect::<Vec<_>>().join(", ")
}

/// One after the other, as they would slow each other down.
fn speed(client: &mut Client, protocol: Protocol, json: bool) -> Result<()> {
    let choices = dns::speed_choices(protocol);
    let mut results = Vec::new();
    let shows = std::io::stderr().is_terminal();
    for (done, choice) in choices.iter().enumerate() {
        if shows {
            let text = tr!("dns-speed-progress", done = done, count = choices.len());
            eprint!("\r\x1b[K{} {}", show::clean(&text), show::clean(&choice.title()));
            let _ = std::io::stderr().flush();
        }
        results.push((choice.clone(), test(client, choice)?));
    }
    if shows {
        eprint!("\r\x1b[K");
    }
    results.sort_by(|(_, a), (_, b)| {
        (a.problem.is_some(), a.warm).partial_cmp(&(b.problem.is_some(), b.warm)).expect("numbers")
    });
    let (choices, tests): (Vec<Choice>, Vec<DnsTest>) = results.into_iter().unzip();
    if json {
        let both = choices.iter().zip(&tests);
        let all = both.map(|(choice, test)| {
            serde_json::json!({ "provider": choice.provider, "protocol": choice.protocol,
                "cold": test.cold, "warm": test.warm, "problem": test.problem })
        });
        return print_json(&all.collect::<Vec<_>>());
    }
    print(&tests_text(&choices, &tests))
}

fn tests_text(choices: &[Choice], tests: &[DnsTest]) -> String {
    let mut rows = vec![vec![
        "ID".into(),
        tr!("dns-provider"),
        tr!("dns-protocol"),
        tr!("dns-warm"),
        tr!("dns-cold"),
    ]];
    rows.extend(choices.iter().zip(tests).map(|(choice, test)| {
        let mut row =
            vec![choice.provider.clone(), choice.title(), choice.protocol.name().to_owned()];
        match &test.problem {
            Some(problem) => row.push(problem.clone()),
            None => row.extend([milliseconds(test.warm), milliseconds(test.cold)]),
        }
        row
    }));
    show::table(&rows)
}

fn print_providers(json: bool) -> Result<()> {
    let protocols =
        |provider: &dns::Provider| provider.protocols().iter().map(|p| p.id()).collect::<Vec<_>>();
    if json {
        let all = PROVIDERS.iter().map(|provider| {
            serde_json::json!({ "id": provider.id, "name": provider.title(),
                "protocols": protocols(provider), "malware": provider.filters.malware,
                "ads": provider.filters.ads, "adult": provider.filters.adult,
                "website": provider.website })
        });
        return print_json(&all.collect::<Vec<_>>());
    }
    let mut rows = vec![vec![
        "ID".into(),
        tr!("dns-provider"),
        tr!("dns-cli-filters"),
        tr!("dns-cli-logs"),
        tr!("dns-protocol"),
    ]];
    rows.extend(PROVIDERS.iter().map(|provider| {
        vec![
            provider.id.into(),
            provider.title(),
            provider.filters.text(),
            i18n::text(provider.keeps.key()),
            protocols(provider).join(" "),
        ]
    }));
    print(&show::table(&rows))
}

fn percent(part: u64, whole: u64) -> String {
    if whole == 0 { "–".into() } else { format!("{:.0} %", 100.0 * part as f64 / whole as f64) }
}

fn status_text(settings: &DnsSettings, status: &DnsStatus) -> String {
    let now = show::now();
    let how = match (settings.on, status.running) {
        (false, _) => tr!("dns-cli-off"),
        (true, true) => tr!("dns-cli-on"),
        (true, false) => tr!("dns-cli-waits"),
    };
    let mut rows = vec![vec![tr!("dns-title"), how]];
    if !settings.on {
        rows.push(vec![tr!("dns-cli-change"), i18n::text(status.manager.key())]);
    }
    if settings.on && status.running {
        if !status.connected {
            rows.push(vec![tr!("cli-problem"), tr!("problem-dns-bypassed")]);
        }
        if let Some(until) = status.paused {
            let minutes = tr!("cli-minutes-left", count = (until - now + 59) / 60);
            rows.push(vec![tr!("cli-problem"), format!("{} {minutes}", tr!("problem-dns-paused"))]);
        }
        rows.push(vec![tr!("dns-average"), milliseconds(status.average)]);
        let memory = tr!("dns-from-memory-about", cached = status.cached, count = status.questions);
        let share = percent(status.cached, status.questions);
        rows.push(vec![tr!("dns-from-memory"), format!("{share}  {memory}")]);
        if !status.network.is_empty() {
            rows.push(vec![tr!("dns-network-servers"), status.network.join(", ")]);
        }
    }
    let mut text = show::table(&rows);
    if settings.servers.is_empty() {
        return text;
    }
    let mut rows = vec![vec![
        tr!("cli-server"),
        tr!("dns-protocol"),
        tr!("dns-status"),
        tr!("dns-average"),
        tr!("dns-answered"),
        tr!("dns-reused"),
        tr!("dns-last"),
    ]];
    for (at, choice) in settings.servers.iter().enumerate() {
        let mut row = vec![choice.title(), choice.protocol.name().into()];
        if let Some(server) = status.servers.get(at) {
            row.push(i18n::text(server.health.key()));
            if server.asked > 0 {
                let plain = server.protocol == Protocol::Udp;
                row.extend([
                    milliseconds(server.average),
                    percent(server.answered, server.asked),
                    if plain { "–".into() } else { percent(server.reused, server.asked) },
                    ago(now - server.last),
                ]);
            }
        }
        rows.push(row);
    }
    text.push('\n');
    text + &show::table(&rows)
}

fn log_text(settings: &DnsSettings, lines: &[DnsLogEntry]) -> String {
    let mut rows = vec![vec![
        tr!("dns-log-time"),
        tr!("dns-log-request"),
        tr!("dns-log-name"),
        tr!("dns-log-from"),
        tr!("dns-protocol"),
        tr!("dns-log-duration"),
        tr!("dns-log-result"),
        tr!("dns-log-message"),
    ]];
    rows.extend(lines.iter().map(|line| {
        vec![
            clock(line.time),
            if line.request == 0 { String::new() } else { line.request.to_string() },
            format!("{} {}", line.name, line.kind),
            line.by(settings),
            line.protocol.map(|protocol| protocol.name().into()).unwrap_or_default(),
            milliseconds(line.milliseconds),
            line.result.clone(),
            line.message.clone(),
        ]
    }));
    show::table(&rows)
}

/// Of the day here, from milliseconds since 1970.
fn clock(time: i64) -> String {
    let seconds = time / 1000;
    // SAFETY: both point to values of this function, and `localtime_r` keeps neither.
    let day = unsafe {
        let mut day = std::mem::zeroed();
        libc::localtime_r(&seconds, &mut day);
        day
    };
    format!("{:02}:{:02}:{:02}.{:03}", day.tm_hour, day.tm_min, day.tm_sec, time.rem_euclid(1000))
}
