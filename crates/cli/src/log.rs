//! `snitchctl log`: one line for each connection.

use crate::{args, print, print_json, show};
use anyhow::{Result, bail};
use serde::Serialize;
use snitch_core::client::Client;
use snitch_core::log::{Line, MOST};
use snitch_core::net::{Direction, Protocol};
use snitch_core::protocol::{Entry, Event, Reply, Request};
use snitch_core::tr;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

/// A line for programs, with what the entry knows.
#[derive(Serialize)]
struct Full<'a> {
    id: u64,
    time: i64,
    allowed: bool,
    count: u32,
    /// How many others had no place after this one.
    left_out: u32,
    app: &'a str,
    app_id: &'a str,
    via: Option<&'a str>,
    direction: Direction,
    server: String,
    address: IpAddr,
    port: u16,
    protocol: Protocol,
}

impl<'a> Full<'a> {
    fn new(line: &Line, entry: &'a Entry) -> Self {
        Self {
            id: line.id,
            time: line.time,
            allowed: line.allowed,
            count: line.count,
            left_out: line.left_out,
            app: &entry.app.name,
            app_id: &entry.app.id,
            via: entry.via.as_deref(),
            direction: entry.direction,
            server: entry.server(),
            address: entry.address,
            port: entry.port,
            protocol: entry.protocol,
        }
    }
}

fn fits(wanted: &args::Log, line: &Line, entry: &Entry) -> bool {
    let app = |text: &String| {
        entry.app.id == *text || entry.app.name.to_lowercase().contains(&text.to_lowercase())
    };
    !(wanted.denied && line.allowed) && wanted.app.as_ref().is_none_or(app)
}

/// `time` is already written. Nothing in the names may begin another line.
fn text(time: &str, line: &Line, entry: &Entry) -> String {
    let (allowed, denied) = (tr!("cli-allowed"), tr!("cli-denied"));
    let width = allowed.chars().count().max(denied.chars().count());
    let verdict = if line.allowed { allowed } else { denied };
    let (app, arrow) = (show::app(entry), show::arrow(entry.direction));
    let (server, port) = (entry.server(), show::port(entry));
    let mut text = format!("{time}  {verdict:<width$}  {app} {arrow} {server} {port}");
    if line.count > 1 {
        text += &format!("  ×{}", line.count);
    }
    if line.left_out > 0 {
        text += &format!("  ({})", tr!("log-left-out", count = line.left_out));
    }
    show::clean(&text).replace('\n', " ") + "\n"
}

/// In the time zone of the user.
fn written(time: i64) -> String {
    // SAFETY: all zeros are a time, which is then filled in, and nothing else is kept.
    let local = unsafe {
        let mut local: libc::tm = std::mem::zeroed();
        libc::localtime_r(&raw const time, &raw mut local);
        local
    };
    format!(
        "{}-{:02}-{:02} {:02}:{:02}:{:02}",
        local.tm_year + 1900,
        local.tm_mon + 1,
        local.tm_mday,
        local.tm_hour,
        local.tm_min,
        local.tm_sec
    )
}

fn lines(client: &mut Client) -> Result<Vec<Line>> {
    match client.request(&Request::Log) {
        Ok(Reply::Log(lines)) => Ok(lines),
        Ok(_) => bail!("the service has another version"),
        // It reads only what it knows.
        Err(problem) if problem.to_string().starts_with("not a request") => {
            bail!(tr!("log-too-old"))
        }
        Err(problem) => Err(problem),
    }
}

/// What was there before, and what its lines are about. The entries come later, so that
/// they have all of them.
fn before() -> Result<(Vec<Line>, HashMap<u64, Entry>)> {
    let mut client = Client::connect()?;
    let lines = lines(&mut client)?;
    let entries = crate::entries(&mut client)?;
    Ok((lines, entries.into_iter().map(|entry| (entry.id, entry)).collect()))
}

pub fn run(wanted: &args::Log, json: bool) -> Result<()> {
    crate::unlock(&mut Client::connect()?)?;
    if wanted.follow {
        return follow(wanted, json);
    }
    let (lines, entries) = before()?;
    let lines = lines.iter().filter_map(|line| Some((line, entries.get(&line.entry)?)));
    let lines = lines.filter(|(line, entry)| fits(wanted, line, entry));
    if json {
        return print_json(&lines.map(|(line, entry)| Full::new(line, entry)).collect::<Vec<_>>());
    }
    print(&lines.map(|(line, entry)| text(&written(line.time), line, entry)).collect::<String>())
}

/// The numbers that were shown for each line.
#[derive(Default)]
struct Shown(BTreeMap<u64, (u32, u32)>);

impl Shown {
    /// What of it is new.
    fn rest(&mut self, line: &Line) -> Option<Line> {
        let (count, left_out) =
            self.0.insert(line.id, (line.count, line.left_out)).unwrap_or((0, 0));
        // The service has no older ones either.
        while self.0.len() > MOST {
            self.0.pop_first();
        }
        let count = line.count.saturating_sub(count);
        let left_out = line.left_out.saturating_sub(left_out);
        (count + left_out > 0).then_some(Line { count, left_out, ..*line })
    }
}

fn follow(wanted: &args::Log, json: bool) -> Result<()> {
    let mut entries = HashMap::new();
    let mut shown = Shown::default();
    let mut result = Ok(());
    let mut first = true;
    Client::connect()?.watch_as(
        &Request::Watch { alerts: false, notices: false, log: true },
        |event| {
            let lines = match event {
                // It tells from now on, so nothing is missing between both.
                Event::State(_) if first => match before() {
                    Ok((lines, known)) => {
                        entries = known;
                        lines
                    }
                    Err(problem) => {
                        result = Err(problem);
                        return false;
                    }
                },
                Event::Tick { entries: new, .. } => {
                    entries.extend(new.into_iter().map(|entry| (entry.id, entry)));
                    return true;
                }
                Event::Forgotten(ids) => {
                    entries.retain(|id, _| !ids.contains(id));
                    return true;
                }
                Event::Log(lines) => lines,
                _ => return true,
            };
            result = lines.iter().try_for_each(|line| {
                let Some(rest) = shown.rest(line) else { return Ok(()) };
                let Some(entry) = entries.get(&line.entry) else { return Ok(()) };
                if !fits(wanted, line, entry) {
                    return Ok(());
                }
                if json {
                    return print(&(serde_json::to_string(&Full::new(line, entry))? + "\n"));
                }
                // More of a line that is above already happened now.
                let time = if rest.count == line.count { line.time } else { show::now() };
                print(&text(&written(time), &rest, entry))
            });
            first = false;
            result.is_ok()
        },
    )?;
    result?;
    bail!("the service stopped")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn entry(name: &str, host: &str) -> Entry {
        serde_json::from_value(json!({
            "id": 3, "app": {"id": "app:x", "name": name, "icon": null, "kind": "app"},
            "process": "", "path": "", "pid": 1, "user": 1000, "direction": "in",
            "protocol": "tcp", "port": 22, "host": host, "address": "192.0.2.1", "first": 0,
            "last": 0, "sent": 0, "received": 0, "up": 0, "down": 0, "allowed": 0, "denied": 1,
            "last_allowed": 0, "last_denied": 0, "unconfirmed": false
        }))
        .unwrap()
    }

    fn line(count: u32, left_out: u32) -> Line {
        Line { id: 1, time: 0, entry: 3, allowed: false, count, left_out }
    }

    #[test]
    fn names_cannot_write_lines() {
        let text = text("now", &line(3, 2), &entry("a\n\u{1b}[2Jb", "c\r\u{202e}d.net"));
        let expected = "now  denied   a \u{fffd}[2Jb ← c\u{fffd}\u{fffd}d.net 22/TCP  ×3  (and 2 more at once)\n";
        assert_eq!(text, expected);
    }

    #[test]
    fn what_is_wanted() {
        let fits = |denied, app: Option<&str>, allowed| {
            let wanted = args::Log { follow: false, denied, app: app.map(Into::into) };
            super::fits(&wanted, &Line { allowed, ..line(1, 0) }, &entry("Firefox", "a.net"))
        };
        assert!(fits(false, None, true) && fits(true, Some("FIRE"), false));
        assert!(fits(false, Some("app:x"), true));
        assert!(!fits(true, None, true) && !fits(false, Some("app:"), true));
    }

    #[test]
    fn only_what_is_new() {
        let mut shown = Shown::default();
        assert_eq!(shown.rest(&line(2, 0)), Some(line(2, 0)));
        assert_eq!(shown.rest(&line(2, 0)), None);
        assert_eq!(shown.rest(&line(5, 1)), Some(line(3, 1)));
    }
}
