//! The resolver of the demo. It asks nobody.

use super::hash;
use crate::dns::{
    DnsLogEntry, DnsReply, DnsRequest, DnsSettings, DnsStatus, DnsTest, Health, LOG_MINUTES,
    Manager, Protocol, ServerStatus,
};

const NAMES: &[(&str, &str, &str, f64)] = &[
    ("www.example.com", "A", "1", 21.4),
    ("www.example.com", "AAAA", "cache", 0.1),
    ("images.example.org", "A", "1", 24.9),
    ("printer.local", "A", "network", 2.3),
    ("updates.example.net", "HTTPS", "1", 48.2),
    ("images.example.org", "A", "cache", 0.1),
    ("mail.example.net", "A", "2", 31.7),
    ("nothing.example.com", "A", "1", 19.8),
];

#[derive(Default)]
pub struct Dns {
    log: Option<i64>,
    paused: Option<i64>,
}

impl Dns {
    /// With a log that is on, to have something to show.
    pub fn new(now: i64) -> Self {
        Self { log: Some(now + LOG_MINUTES * 60), paused: None }
    }

    pub fn answer(&mut self, request: DnsRequest, settings: &DnsSettings, now: i64) -> DnsReply {
        match request {
            DnsRequest::Status => DnsReply::Status(Box::new(self.status(settings, now))),
            // Kept with the other settings.
            DnsRequest::Set(_) | DnsRequest::Flush => DnsReply::Done,
            DnsRequest::Test(choice) => match choice.resolve() {
                Ok(server) => DnsReply::Test(test(&server.to_string(), server.protocol)),
                Err(problem) => DnsReply::Error(format!("{problem:#}")),
            },
            DnsRequest::Log { after } => {
                let on = self.log.is_some_and(|until| until > now);
                DnsReply::Log(if on { log(settings, after, now) } else { Vec::new() })
            }
            DnsRequest::SetLog(on) => {
                self.log = on.then_some(now + LOG_MINUTES * 60);
                DnsReply::Done
            }
            DnsRequest::Pause(minutes) => {
                self.paused = (minutes > 0).then_some(now + i64::from(minutes) * 60);
                DnsReply::Done
            }
        }
    }

    fn status(&self, settings: &DnsSettings, now: i64) -> DnsStatus {
        let manager = Manager::Resolved;
        if !settings.on {
            return DnsStatus { manager, ..DnsStatus::default() };
        }
        let servers = settings.servers.iter().enumerate().filter_map(|(at, choice)| {
            let server = choice.resolve().ok()?;
            let first = at == 0;
            let asked = if first { 1204 } else { 37 };
            Some(ServerStatus {
                address: server.addresses.first().map(ToString::to_string),
                protocol: server.protocol,
                health: if first { Health::Active } else { Health::Idle },
                asked,
                answered: asked - if first { 2 } else { 0 },
                reused: if server.protocol == Protocol::Udp { 0 } else { asked * 97 / 100 },
                average: test(&server.to_string(), server.protocol).warm,
                last: now - if first { 1 } else { 240 },
                server: server.to_string(),
                problem: None,
            })
        });
        DnsStatus {
            running: true,
            connected: true,
            manager,
            servers: servers.collect(),
            questions: 5316,
            cached: 4075,
            average: 5.6,
            kept: 812,
            paused: self.paused.filter(|until| *until > now),
            log: self.log.filter(|until| *until > now),
            network: vec!["192.0.2.1".into()],
        }
    }
}

/// The same for the same server, so that they can be compared.
fn test(server: &str, protocol: Protocol) -> DnsTest {
    let seed = server.bytes().fold(7, |sum, byte| hash(sum, i64::from(byte)));
    let warm = 9.0 + (seed % 400) as f64 / 10.0;
    let trips = if protocol.encrypted() { 2.6 } else { 1.1 };
    DnsTest { server: server.into(), warm, cold: warm * trips, problem: None }
}

fn log(settings: &DnsSettings, after: u64, now: i64) -> Vec<DnsLogEntry> {
    // One each second, and the last forty of them.
    let newest = now as u64;
    (after.max(newest - 40) + 1..=newest).map(|id| line(settings, id)).collect()
}

fn line(settings: &DnsSettings, id: u64) -> DnsLogEntry {
    let (name, kind, from, milliseconds) = NAMES[id as usize % NAMES.len()];
    let place = from.parse::<usize>().ok().map(|place| place.min(settings.servers.len()));
    let server = place.and_then(|place| settings.servers.get(place.checked_sub(1)?));
    DnsLogEntry {
        id,
        time: id as i64 * 1000 + (hash(id, 3) % 1000) as i64,
        request: id % 10_000,
        name: name.into(),
        kind: kind.into(),
        from: place.map_or_else(|| from.into(), |place| place.to_string()),
        protocol: server.map(|choice| choice.protocol),
        milliseconds,
        result: if name.starts_with("nothing") { "NXDOMAIN" } else { "NOERROR" }.into(),
        message: if id.is_multiple_of(9) && place.is_some() { "new connection" } else { "" }.into(),
    }
}
