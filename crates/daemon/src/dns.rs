//! Starts and stops the resolver (`crates/dns`), which is a service of its own, and tells
//! it what the user chose. Nothing of this is on the thread that decides about packets.

use crate::engine::{Command, Handle};
use crate::store::write_file;
use anyhow::{Context, Result, bail};
use snitch_core::dns::{
    DnsReply, DnsRequest, DnsSettings, DnsStatus, Health, NAMES, SOCKET, system,
};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command as Program, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

const SERVICE: &str = "linux-snitch-dns.service";
const UNDO: &str = "linux-snitch-dns-undo.service";
/// While it is there, the resolver may start without being in use. See its unit.
const TEST: &str = "/run/linux-snitch/dns-test";
/// Between two looks at how it does.
const LOOK: Duration = Duration::from_secs(5);
/// Before something is called a problem: a restart is none.
const GRACE: u32 = 2;
/// Until it is started again after it failed for good.
const AGAIN: Duration = Duration::from_secs(300);
/// Another program took our place. Who writes last wins, so not forever.
const REPAIR: Duration = Duration::from_secs(30);
const MOST_REPAIRS: u32 = 5;
/// A test of a server that does not answer, and more.
const ANSWER: Duration = Duration::from_secs(40);

fn connect() -> Result<UnixStream> {
    let stream = UnixStream::connect(SOCKET).context("the resolver is not running")?;
    stream.set_read_timeout(Some(ANSWER))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    Ok(stream)
}

fn exchange(request: &DnsRequest) -> Result<DnsReply> {
    let mut stream = connect()?;
    let mut line = serde_json::to_vec(request)?;
    line.push(b'\n');
    stream.write_all(&line)?;
    let mut reply = String::new();
    BufReader::new(stream).read_line(&mut reply)?;
    serde_json::from_str(&reply).context("the resolver stopped")
}

fn systemctl(words: &[&str]) -> Result<()> {
    let status = Program::new("systemctl").args(words).stdin(Stdio::null()).status();
    let status = status.context("systemctl")?;
    if status.success() { Ok(()) } else { bail!("systemctl {} failed", words.join(" ")) }
}

/// For a client. Only a test starts the resolver if it does not run, which then ends by
/// itself: without being turned on it changes nothing in the system.
pub fn ask(request: &DnsRequest) -> Result<Box<DnsReply>> {
    if let DnsRequest::Status = request {
        return Ok(Box::new(exchange(request).unwrap_or_else(|_| {
            let (manager, connected) = (system::manager(), system::is_connected());
            let status = DnsStatus { manager, connected, ..DnsStatus::default() };
            DnsReply::Status(Box::new(status))
        })));
    }
    if matches!(request, DnsRequest::Test(_)) && connect().is_err() {
        let _ = systemctl(&["reset-failed", SERVICE]);
        std::fs::write(TEST, "").context(TEST)?;
        let started = systemctl(&["start", SERVICE]);
        let _ = std::fs::remove_file(TEST);
        started.context("the resolver did not start")?;
    }
    match exchange(request)? {
        DnsReply::Error(problem) => bail!(problem),
        reply => Ok(Box::new(reply)),
    }
}

pub fn start(folder: &Path, changes: Receiver<DnsSettings>, engine: Handle) -> Result<()> {
    let names = engine.clone();
    std::thread::Builder::new().name("dns-names".into()).spawn(move || {
        loop {
            let _ = follow_names(&names);
            std::thread::sleep(Duration::from_secs(1));
        }
    })?;
    let mut keeper = Keeper {
        folder: folder.to_owned(),
        settings: DnsSettings::default(),
        engine,
        problem: None,
        bad: 0,
        started: Instant::now(),
        repaired: None,
        repairs: 0,
    };
    // Before systemd is told that we are ready, as the resolver waits for that.
    std::thread::Builder::new().name("dns".into()).spawn(move || {
        if let Ok(settings) = changes.recv() {
            keeper.begin(settings);
        }
        loop {
            match changes.recv_timeout(LOOK) {
                Ok(settings) => keeper.change(settings),
                Err(RecvTimeoutError::Timeout) => keeper.look(),
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    })?;
    Ok(())
}

/// So that the connections to what was looked up have names.
fn follow_names(engine: &Handle) -> Result<()> {
    let mut stream = UnixStream::connect(SOCKET)?;
    writeln!(stream, "{NAMES}")?;
    for line in BufReader::new(stream).lines() {
        if let DnsReply::Names(name, addresses) = serde_json::from_str(&line?)? {
            let Some(name) = snitch_core::net::host_name(&name) else { continue };
            if !engine.send(Command::Resolved(name, addresses)) {
                break;
            }
        }
    }
    Ok(())
}

/// Keeps the resolver as the user wants it.
struct Keeper {
    /// With `dns.json`, its settings, and `dns.on`, which is there while it is in use:
    /// then systemd also starts it with the computer.
    folder: PathBuf,
    settings: DnsSettings,
    engine: Handle,
    problem: Option<&'static str>,
    /// How often in a row something was wrong.
    bad: u32,
    started: Instant,
    repaired: Option<Instant>,
    repairs: u32,
}

impl Keeper {
    fn write(&self) -> Result<()> {
        let (settings, on) = (self.folder.join("dns.json"), self.folder.join("dns.on"));
        write_file(&settings, &serde_json::to_vec_pretty(&self.settings)?)?;
        if self.settings.on {
            return write_file(&on, b"");
        }
        let gone = std::fs::remove_file(on);
        gone.or_else(|problem| match problem.kind() {
            std::io::ErrorKind::NotFound => Ok(()),
            _ => Err(problem.into()),
        })
    }

    fn say(&mut self, problem: Option<&'static str>) {
        if self.problem != problem {
            self.problem = problem;
            self.engine.send(Command::DnsProblem(problem));
        }
    }

    fn log(result: Result<()>) {
        if let Err(problem) = result {
            eprintln!("encrypted DNS: {problem:#}");
        }
    }

    /// When this service starts. The resolver went on without it, or did not run yet.
    fn begin(&mut self, settings: DnsSettings) {
        if settings.on {
            self.change(settings);
        } else {
            self.settings = settings;
            Self::log(self.write());
            if connect().is_ok() {
                Self::log(systemctl(&["stop", SERVICE]));
            }
            if system::is_changed() {
                Self::log(systemctl(&["start", "--no-block", UNDO]));
            }
        }
    }

    fn change(&mut self, settings: DnsSettings) {
        let was_on = std::mem::replace(&mut self.settings, settings).on;
        (self.bad, self.repairs, self.repaired) = (0, 0, None);
        self.say(None);
        Self::log(self.write());
        if !self.settings.on {
            // Also takes back what was changed in the system. See the unit.
            if was_on {
                Self::log(systemctl(&["stop", SERVICE]));
            }
            return;
        }
        self.start();
    }

    fn start(&mut self) {
        self.started = Instant::now();
        if matches!(exchange(&DnsRequest::Set(self.settings.clone())), Ok(DnsReply::Done)) {
            // It runs already, so only the system has to be told, if it was not.
            return Self::log(systemctl(&["reload", "--no-block", SERVICE]));
        }
        let _ = systemctl(&["reset-failed", SERVICE]);
        // Not to wait: while the computer starts, it waits for us.
        Self::log(systemctl(&["start", "--no-block", SERVICE]));
    }

    fn look(&mut self) {
        if !self.settings.on {
            return;
        }
        let problem = match exchange(&DnsRequest::Status) {
            Ok(DnsReply::Status(status)) => self.judge(&status),
            _ => {
                if self.started.elapsed() > AGAIN {
                    self.start();
                }
                Some("problem-dns-stopped")
            }
        };
        self.bad = if problem.is_some() { self.bad + 1 } else { 0 };
        if problem.is_none() || self.bad > GRACE {
            self.say(problem);
        }
    }

    fn judge(&mut self, status: &DnsStatus) -> Option<&'static str> {
        if !status.connected {
            let due = self.repaired.is_none_or(|last| last.elapsed() > REPAIR);
            if due && self.bad > 0 && self.repairs < MOST_REPAIRS {
                self.repairs += 1;
                self.repaired = Some(Instant::now());
                Self::log(systemctl(&["reload", "--no-block", SERVICE]));
            }
            return Some("problem-dns-bypassed");
        }
        if self.repaired.is_some_and(|last| last.elapsed() > AGAIN) {
            (self.repairs, self.repaired) = (0, None);
        }
        let down = |health| health == Health::Down;
        if status.paused.is_some() {
            Some("problem-dns-paused")
        } else if status.servers.iter().all(|server| down(server.health)) {
            Some("problem-dns-unreachable")
        } else {
            None
        }
    }
}
