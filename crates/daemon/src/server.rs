//! Talks to the clients, each on a thread of its own.

use crate::dns;
use crate::engine::{Command, Handle};
use crate::password::Peer;
use anyhow::{Context, Result};
use snitch_core::dns::DnsRequest;
use snitch_core::protocol::{Entry, Event, Reply, Request};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::sync_channel;
use std::time::Duration;

/// Who is in it may see and change everything here.
const GROUP: &str = "linux-snitch";
const MOST_CLIENTS: usize = 64;
/// The longest request: a backup, or a rule with a very long list.
const LONGEST: u64 = 4 * 1024 * 1024;

fn group() -> Option<u32> {
    let groups = std::fs::read_to_string("/etc/group").ok()?;
    groups.lines().find_map(|line| {
        let mut words = line.split(':');
        (words.next()? == GROUP).then(|| words.nth(1)?.parse().ok()).flatten()
    })
}

pub fn listen(path: &Path, engine: Handle) -> Result<()> {
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder)?;
    }
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path).with_context(|| path.display().to_string())?;
    let mode = if let Some(group) = group() {
        chown(path, None, Some(group))?;
        0o660
    } else {
        eprintln!("there is no group {GROUP}, so only root can use the service");
        0o600
    };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    std::thread::Builder::new().name("clients".into()).spawn(move || {
        let clients = Arc::new(());
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            };
            if Arc::strong_count(&clients) > MOST_CLIENTS {
                continue;
            }
            let (engine, client) = (engine.clone(), clients.clone());
            let _ = std::thread::Builder::new().name("client".into()).spawn(move || {
                let _ = serve(stream, &engine);
                drop(client);
            });
        }
    })?;
    Ok(())
}

fn send(stream: &mut UnixStream, value: &impl serde::Serialize) -> Result<()> {
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    Ok(stream.write_all(&line)?)
}

/// Leaves out what this client may not see. `None`: nothing stays.
fn shown(mut event: Event) -> Option<Event> {
    match &mut event {
        Event::State(state) => state.hide(),
        Event::Tick { entries, .. } => entries.iter_mut().for_each(Entry::hide),
        Event::Log(_) => return None,
        // Each is about one connection of now, and somebody has to see it to answer.
        Event::Alert(_)
        | Event::AlertOver(_)
        | Event::Limit(_)
        | Event::Forgotten(_)
        | Event::NewApp(_)
        | Event::Notice(_) => {}
    }
    Some(event)
}

/// For how many minutes the password counts, if it is needed to see servers.
fn private(engine: &Handle) -> Option<u32> {
    match engine.request(Request::State) {
        Reply::State(state) => state.settings.private.then_some(state.settings.private_minutes),
        // The service is about to end.
        _ => Some(0),
    }
}

/// An answer for this client.
fn answer(request: Request, peer: Option<&Peer>, engine: &Handle) -> Reply {
    let about_servers = matches!(
        request,
        Request::State | Request::Entries | Request::Log | Request::Dns(DnsRequest::Log { .. })
    );
    if let Request::Unlock = request {
        let Some(minutes) = private(engine) else { return Reply::Done };
        let result = peer.map_or(Err("problem-locked"), |peer| peer.unlock(minutes));
        return result.map_or_else(|problem| Reply::Error(problem.into()), |()| Reply::Done);
    }
    if !about_servers || peer.is_some_and(Peer::is_unlocked) || private(engine).is_none() {
        return confirmed(request, peer, engine);
    }
    if matches!(request, Request::Log | Request::Dns(_)) {
        return Reply::Error("problem-locked".into());
    }
    match engine.request(request) {
        Reply::State(mut state) => {
            state.hide();
            Reply::State(state)
        }
        Reply::Entries(mut entries) => {
            entries.iter_mut().for_each(Entry::hide);
            Reply::Entries(entries)
        }
        other => other,
    }
}

/// Asks the user first, if it has to. Here and not in the engine, which cannot wait.
fn confirmed(request: Request, peer: Option<&Peer>, engine: &Handle) -> Reply {
    if !matches!(
        request,
        Request::State
            | Request::Entries
            | Request::Traffic(_)
            | Request::Log
            | Request::GroupRules(_)
            | Request::Dns(DnsRequest::Status | DnsRequest::Log { .. })
    ) && let Reply::State(state) = engine.request(Request::State)
        && request.needs_password(&state)
    {
        let confirmed = peer.map_or(Err("problem-password-refused"), |peer| peer.confirm(&request));
        if let Err(problem) = confirmed {
            return Reply::Error(problem.into());
        }
    }
    match request {
        // The service itself only keeps what was chosen.
        Request::Dns(request) if !matches!(request, DnsRequest::Set(_)) => {
            let reply = dns::ask(&request);
            reply.map_or_else(|problem| Reply::Error(format!("{problem:#}")), Reply::Dns)
        }
        request => engine.request(request),
    }
}

fn serve(mut stream: UnixStream, engine: &Handle) -> Result<()> {
    let peer = Peer::of(&stream);
    let mut input = BufReader::new(stream.try_clone()?);
    loop {
        let mut line = Vec::new();
        if input.by_ref().take(LONGEST).read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        let request = match serde_json::from_slice(&line) {
            Ok(request) => request,
            Err(problem) => {
                send(&mut stream, &Reply::Error(format!("not a request: {problem}")))?;
                // The rest of a line that is too long is no request either.
                return Ok(());
            }
        };
        if let Request::Watch { alerts, notices, log } = request {
            let (events, queue) = sync_channel(256);
            engine.send(Command::Watch { alerts, notices, log, events });
            stream.set_write_timeout(Some(Duration::from_secs(30)))?;
            // The first event is the state, which says whether it is.
            let mut private = true;
            for event in queue {
                if let Event::State(state) = &event {
                    private = state.settings.private;
                }
                let all = !private || peer.as_ref().is_some_and(Peer::is_unlocked);
                if let Some(event) = if all { Some(event) } else { shown(event) } {
                    send(&mut stream, &event)?;
                }
            }
            return Ok(());
        }
        let reply = answer(request, peer.as_ref(), engine);
        send(&mut stream, &reply)?;
    }
}
