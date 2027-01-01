//! A stand-in for the service, with invented programs and connections: for trying the
//! window without installing anything, for pictures and for tests. It speaks the whole
//! protocol, and requests change what it shows as they would change the real one.

mod dns;

use crate::backup::{Backup, Present};
use crate::blocklist::{Blocklist, Names};
use crate::dns::{DnsRequest, DnsSettings};
use crate::group::{self, ActiveGroup, Group};
use crate::identity::{App, Kind};
use crate::limits::{self, Every, Limit, Limits, Reached};
use crate::log::Log;
use crate::net::{Direction, Protocol, Zone, zone};
use crate::notice::{NewApp, Notice};
use crate::pause;
use crate::protocol::{
    Alert, Answer, Counts, Duration, Entry, Event, ListInfo, ListKind, Mode, Network, Period,
    Place, Profile, Reply, Request, Settings, State, Traffic,
};
use crate::rules::{
    Action, ActiveList, Connection, Lifetime, Origin, Remote, Rule, Source, evaluate,
};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration as Time, SystemTime, UNIX_EPOCH};

const DAY: i64 = 86400;
const HOME: (f64, f64) = (48.21, 16.37);
/// Of Vienna in winter.
const OFFSET: i64 = 3600;
/// More would only keep the window waiting.
const MOST_BARS: i64 = 20_000;
const ALERT_AFTER: i64 = 3;
const NEW_APP_AFTER: i64 = 3;

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_secs() as i64)
}

/// Serves it on this socket, until the process ends.
pub fn serve(path: &Path) -> std::io::Result<()> {
    if let Err(problem) = std::fs::remove_file(path)
        && problem.kind() != std::io::ErrorKind::NotFound
    {
        return Err(problem);
    }
    let listener = UnixListener::bind(path)?;
    let world = Arc::new(Mutex::new(World::new(now())));
    let ticking = Arc::clone(&world);
    thread::spawn(move || {
        loop {
            thread::sleep(Time::from_secs(1));
            lock(&ticking).tick(now());
        }
    });
    for stream in listener.incoming().flatten() {
        let world = Arc::clone(&world);
        // Whoever goes away in the middle is not a problem of the others.
        thread::spawn(move || drop(talk(stream, &world)));
    }
    Ok(())
}

fn lock(world: &Mutex<World>) -> MutexGuard<'_, World> {
    world.lock().unwrap_or_else(PoisonError::into_inner)
}

fn write_line(mut stream: &UnixStream, value: &impl serde::Serialize) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    stream.write_all(&line)
}

fn talk(stream: UnixStream, world: &Mutex<World>) -> std::io::Result<()> {
    for line in BufReader::new(&stream).lines() {
        let reply = match serde_json::from_str(&line?) {
            Ok(Request::Watch { alerts, notices, log }) => {
                let events = lock(world).watch(alerts, notices, log, now());
                for event in events {
                    write_line(&stream, &event)?;
                }
                return Ok(());
            }
            Ok(request) => lock(world).answer(request, now()),
            Err(problem) => Reply::Error(format!("not understood: {problem}")),
        };
        write_line(&stream, &reply)?;
    }
    Ok(())
}

struct Watcher {
    events: SyncSender<Event>,
    alerts: bool,
    notices: bool,
    log: bool,
}

struct World {
    state: State,
    entries: Vec<Entry>,
    /// Bytes per second that go up and down while an entry is busy, by the same index.
    speeds: Vec<(f64, f64)>,
    lists: Vec<(u64, Blocklist)>,
    groups: Vec<(u64, Group)>,
    limits: Limits,
    alerts: Vec<Alert>,
    /// When the next alert comes.
    alert_at: Option<i64>,
    alerted: bool,
    /// When an app connects for the first time. Nobody is asked about it, so not in the
    /// mode of the start.
    new_app_at: Option<i64>,
    /// It did.
    new_app: bool,
    watchers: Vec<Watcher>,
    log: Log,
    next: u64,
    dns: dns::Dns,
}

const fn app(
    id: &'static str,
    name: &'static str,
    icon: &'static str,
    kind: Kind,
    process: &'static str,
) -> (&'static str, &'static str, &'static str, Kind, &'static str) {
    (id, name, icon, kind, process)
}

const APPS: &[(&str, &str, &str, Kind, &str)] = &[
    app("app:firefox", "Firefox", "firefox", Kind::App, "/usr/lib/firefox/firefox"),
    app("app:spotify", "Spotify", "spotify-client", Kind::App, "/opt/spotify/spotify"),
    app("app:steam", "Steam", "steam", Kind::App, "/usr/lib/steam/steamwebhelper"),
    app(
        "app:thunderbird",
        "Thunderbird",
        "thunderbird",
        Kind::App,
        "/usr/lib/thunderbird/thunderbird",
    ),
    app("app:org.telegram.desktop", "Telegram", "telegram", Kind::App, "/usr/bin/telegram-desktop"),
    app("app:code", "Visual Studio Code", "visual-studio-code", Kind::App, "/opt/code/code"),
    app(
        "app:org.libreoffice.LibreOffice",
        "LibreOffice",
        "libreoffice-startcenter",
        Kind::App,
        "/usr/lib/libreoffice/program/soffice.bin",
    ),
    app(
        "app:org.gnome.Weather",
        "Weather",
        "org.gnome.Weather",
        Kind::App,
        "/usr/bin/gnome-weather",
    ),
    app("command:/usr/bin/curl", "curl", "", Kind::Command, "/usr/bin/curl"),
    app("command:/usr/bin/git", "git", "", Kind::Command, "/usr/bin/git"),
    app(
        "service:systemd-resolved",
        "systemd-resolved",
        "",
        Kind::Service,
        "/usr/lib/systemd/systemd-resolved",
    ),
    app(
        "service:systemd-timesyncd",
        "systemd-timesyncd",
        "",
        Kind::Service,
        "/usr/lib/systemd/systemd-timesyncd",
    ),
    app("packages:apt", "APT", "package-x-generic", Kind::App, "/usr/lib/apt/methods/https"),
    app("service:sshd", "sshd", "", Kind::Service, "/usr/bin/sshd"),
    app("container:nextcloud", "Nextcloud", "", Kind::Container, "/usr/sbin/apache2"),
];

fn code(country: &str) -> &'static str {
    match country {
        "Brazil" => "BR",
        "Bulgaria" => "BG",
        "Egypt" => "EG",
        "Finland" => "FI",
        "France" => "FR",
        "Germany" => "DE",
        "Ireland" => "IE",
        "Italy" => "IT",
        "Japan" => "JP",
        "Netherlands" => "NL",
        "Poland" => "PL",
        "Singapore" => "SG",
        "Spain" => "ES",
        "Sweden" => "SE",
        "Switzerland" => "CH",
        "United Kingdom" => "GB",
        "United States" => "US",
        _ => "",
    }
}

const PLACES: &[(&str, &str, f64, f64)] = &[
    ("Frankfurt", "Germany", 50.11, 8.68),
    ("Amsterdam", "Netherlands", 52.37, 4.90),
    ("London", "United Kingdom", 51.51, -0.13),
    ("Stockholm", "Sweden", 59.33, 18.07),
    ("Paris", "France", 48.86, 2.35),
    ("Dublin", "Ireland", 53.35, -6.26),
    ("Madrid", "Spain", 40.42, -3.70),
    ("Milan", "Italy", 45.46, 9.19),
    ("Warsaw", "Poland", 52.23, 21.01),
    ("Zurich", "Switzerland", 47.37, 8.54),
    ("Sofia", "Bulgaria", 42.70, 23.32),
    ("Helsinki", "Finland", 60.17, 24.94),
    ("Ashburn", "United States", 39.04, -77.49),
    ("San Francisco", "United States", 37.77, -122.42),
    ("Seattle", "United States", 47.61, -122.33),
    ("Tokyo", "Japan", 35.68, 139.69),
    ("Singapore", "Singapore", 1.35, 103.82),
    ("São Paulo", "Brazil", -23.55, -46.63),
    ("Cairo", "Egypt", 30.04, 31.24),
    ("Marseille", "France", 43.30, 5.37),
    ("Manchester", "United Kingdom", 53.48, -2.24),
    ("Berlin", "Germany", 52.52, 13.40),
];

const TCP: Protocol = Protocol::Tcp;
const UDP: Protocol = Protocol::Udp;

/// App, server, place, port, protocol, and KB/s up and down while it is busy.
const SERVERS: &[(usize, &str, usize, u16, Protocol, f64, f64)] = &[
    (0, "www.mozilla.org", 0, 443, TCP, 0.3, 9.0),
    (0, "en.wikipedia.org", 1, 443, TCP, 0.8, 22.0),
    (0, "upload.wikimedia.org", 1, 443, TCP, 0.5, 64.0),
    (0, "www.openstreetmap.org", 5, 443, TCP, 1.2, 18.0),
    (0, "tile.openstreetmap.org", 2, 443, UDP, 2.0, 90.0),
    (0, "github.com", 0, 443, TCP, 3.0, 24.0),
    (0, "www.orf.at", 0, 443, TCP, 0.4, 16.0),
    (0, "www.bbc.co.uk", 2, 443, TCP, 0.7, 31.0),
    (0, "www.lemonde.fr", 4, 443, TCP, 0.6, 14.0),
    (0, "elpais.com", 6, 443, TCP, 0.5, 12.0),
    (0, "www.corriere.it", 7, 443, TCP, 0.5, 9.0),
    (0, "www.nhk.or.jp", 15, 443, TCP, 0.2, 7.0),
    (0, "video.example.com", 9, 443, UDP, 6.0, 540.0),
    (0, "ads.example.net", 20, 443, TCP, 0.0, 0.0),
    (0, "pixel.tracker.example", 12, 443, TCP, 0.0, 0.0),
    (1, "audio-fa.scdn.co", 3, 443, TCP, 1.5, 120.0),
    (1, "i.scdn.co", 3, 443, TCP, 0.3, 15.0),
    (1, "api.spotify.com", 0, 443, TCP, 1.0, 4.0),
    (1, "ap-gew4.spotify.com", 1, 4070, TCP, 0.4, 0.6),
    (1, "log.spotify.com", 12, 443, TCP, 0.9, 0.1),
    (2, "cache1-fra2.steamcontent.com", 0, 443, TCP, 9.0, 1900.0),
    (2, "cache4-waw1.steamcontent.com", 8, 443, TCP, 6.0, 1100.0),
    (2, "store.steampowered.com", 14, 443, TCP, 1.0, 12.0),
    (2, "steamcommunity.com", 14, 443, TCP, 0.7, 8.0),
    (2, "cm1-vie1.cm.steampowered.com", 0, 27017, TCP, 0.3, 0.4),
    (3, "imap.example.org", 9, 993, TCP, 1.1, 14.0),
    (3, "smtp.example.org", 9, 587, TCP, 4.0, 0.2),
    (3, "imap.mail.example.com", 11, 993, TCP, 0.6, 9.0),
    (3, "thunderbird-settings.thunderbird.net", 13, 443, TCP, 0.1, 0.6),
    (4, "", 1, 443, TCP, 4.0, 17.0),
    (4, "web.telegram.org", 1, 443, TCP, 0.5, 2.0),
    (5, "update.code.visualstudio.com", 5, 443, TCP, 0.1, 3.0),
    (5, "marketplace.visualstudio.com", 12, 443, TCP, 0.3, 11.0),
    (5, "dc.services.visualstudio.com", 12, 443, TCP, 1.4, 0.1),
    (5, "github.com", 0, 443, TCP, 2.0, 6.0),
    (6, "update.libreoffice.org", 21, 443, TCP, 0.1, 0.3),
    (7, "api.met.no", 3, 443, TCP, 0.1, 1.4),
    (7, "nominatim.openstreetmap.org", 2, 443, TCP, 0.1, 0.3),
    (8, "speed.example.com", 19, 443, TCP, 1.0, 420.0),
    (8, "wttr.in", 0, 443, TCP, 0.1, 0.4),
    (9, "github.com", 0, 22, TCP, 7.0, 46.0),
    (9, "gitlab.gnome.org", 12, 443, TCP, 0.6, 30.0),
    (9, "codeberg.org", 21, 443, TCP, 0.5, 21.0),
    (10, "dns.quad9.net", 9, 853, TCP, 0.3, 0.6),
    (10, "one.one.one.one", 0, 853, TCP, 0.2, 0.5),
    (11, "0.pool.ntp.org", 9, 123, UDP, 0.01, 0.01),
    (11, "2.pool.ntp.org", 10, 123, UDP, 0.01, 0.01),
    (12, "mirror.netcologne.de", 0, 443, TCP, 2.0, 700.0),
    (12, "ftp.acc.umu.se", 3, 443, TCP, 1.0, 380.0),
    (12, "mirror.example.sg", 16, 443, TCP, 0.4, 60.0),
    (14, "apps.nextcloud.com", 0, 443, TCP, 0.2, 6.0),
    (14, "updates.nextcloud.com", 0, 443, TCP, 0.1, 0.5),
    (14, "push-notifications.nextcloud.com", 21, 443, TCP, 0.2, 0.1),
    (0, "cdn.example.com.br", 17, 443, TCP, 0.1, 5.0),
    (0, "www.ahram.org.eg", 18, 443, TCP, 0.3, 11.0),
    (2, "clientconfig.akamai.steamstatic.com", 19, 443, TCP, 0.1, 2.0),
    (1, "ads.example.net", 20, 443, TCP, 0.0, 0.0),
];

/// What is in each group of rules.
const GROUP: &str = r#"{
    "name": "Less telemetry",
    "rules": [
        {"process": "any", "action": "deny", "remote-hosts": "thunderbird-settings.thunderbird.net"},
        {"process": "any", "action": "deny", "remote-domains": ["stats.example.net", "metrics.example.net"],
         "ports": "443", "protocol": "tcp", "notes": "Counts how often programs start"},
        {"process": "any", "action": "allow", "remote-domains": "example.net"},
        {"process": "/Applications/Mail.app/Contents/MacOS/Mail", "action": "deny", "remote": "any"},
        {"process": "/Applications/Music.app/Contents/MacOS/Music", "action": "deny", "remote": "any"},
        {"process": "any", "action": "deny", "remote": "bonjour"}
    ],
    "denied-remote-domains": [
        "telemetry.example.com", "telemetry.example.org", "crashes.example.com", "usage.example.net",
        "beacon.example.org"
    ]
}"#;

/// Who comes in: app, place, port, KB/s up and down.
const VISITORS: &[(usize, usize, u16, f64, f64)] =
    &[(13, 17, 22, 0.1, 0.1), (13, 16, 22, 0.1, 0.1), (14, 21, 443, 38.0, 5.0)];

impl World {
    fn new(now: i64) -> Self {
        let list = |id, name: &str, url: &str, names, text, size| {
            let info = ListInfo {
                id,
                name: name.into(),
                url: url.into(),
                names,
                enabled: true,
                hours: 24,
                size,
                updated: now - 5 * 3600,
                ..ListInfo::default()
            };
            (info, (id, Blocklist::parse(text, names)))
        };
        let (mut infos, lists): (Vec<_>, _) = [
            list(
                1,
                "Ads",
                "https://lists.example.org/ads.txt",
                Names::Domains,
                "ads.example.net",
                84_213,
            ),
            list(
                2,
                "Trackers",
                "https://lists.example.org/trackers.txt",
                Names::Domains,
                "tracker.example",
                31_807,
            ),
        ]
        .into_iter()
        .unzip();
        let (group, rules_in_it) = invented_group(ListInfo {
            id: 3,
            url: "https://rules.example.org/telemetry.lsrules".into(),
            enabled: true,
            hours: 24,
            updated: now - 2 * 3600,
            kind: ListKind::Rules,
            ..ListInfo::default()
        });
        infos.push(group);
        let network = |id: &str, name: &str| Network { id: id.into(), name: name.into() };
        let home = network("02:00:5e:00:53:01", "Home (192.0.2.1)");
        let state = State {
            locked: false,
            version: env!("CARGO_PKG_VERSION").into(),
            mode: Mode::Alert,
            settings: Settings { mode: Mode::Alert, home: Some(HOME), ..Settings::default() },
            paused_until: None,
            profile: Some("Home".into()),
            profiles: vec![
                Profile { name: "Home".into(), mode: None, networks: vec![home.clone()] },
                Profile {
                    name: "Travel".into(),
                    mode: Some(Mode::SilentDeny),
                    networks: vec![network("02:00:5e:00:53:02", "Hotel (192.0.2.129)")],
                },
            ],
            network: Some(home),
            rules: rules(now),
            lists: infos,
            limits: Vec::new(),
            home: HOME,
            places: true,
            problems: Vec::new(),
            dns: DnsSettings { on: true, ..DnsSettings::suggested() },
        };
        let mut world = Self {
            state,
            entries: Vec::new(),
            speeds: Vec::new(),
            lists,
            groups: vec![(3, rules_in_it)],
            limits: Limits::default(),
            alerts: Vec::new(),
            alert_at: None,
            alerted: false,
            new_app_at: None,
            new_app: false,
            watchers: Vec::new(),
            log: Log::default(),
            next: 1000,
            dns: dns::Dns::new(now),
        };
        world.invent(now);
        world.invent_limits(now);
        world.decide();
        world.invent_log(now);
        world
    }

    fn invent(&mut self, now: i64) {
        for (at, &(app, host, place, port, protocol, up, down)) in SERVERS.iter().enumerate() {
            let mut entry = entry(at, app, place, port, protocol, now);
            entry.host = (!host.is_empty()).then(|| host.into());
            self.add(entry, up, down, now);
        }
        for &(app, place, port, up, down) in VISITORS {
            let mut entry = entry(self.entries.len(), app, place, port, TCP, now);
            entry.direction = Direction::In;
            self.add(entry, up, down, now);
        }
        // Another device at home, which is nowhere on the map.
        let mut printer = entry(self.entries.len(), 6, 0, 631, TCP, now);
        printer.address = [192, 168, 1, 40].into();
        printer.host = Some("printer.local".into());
        self.add(printer, 2.0, 0.1, now);
        // How often, and when last, fits to what the rules say.
        self.decide();
        for entry in &mut self.entries {
            let times = 3 + entry.sent.wrapping_add(entry.received) / 4_000_000 % 900;
            if matches!(entry.decision, Some((Action::Deny, _))) {
                (entry.denied, entry.last_denied) = (times, entry.last);
                (entry.sent, entry.received) = (0, 0);
            } else {
                (entry.allowed, entry.last_allowed) = (times, entry.last);
            }
        }
    }

    /// One of each kind: far from its end, near it, and reached.
    fn invent_limits(&mut self, now: i64) {
        let limit = |app: Option<usize>, bytes: u64, period, action| Limit {
            app: app.map(|app| APPS[app].0.into()),
            app_name: app.map(|app| APPS[app].1.into()),
            bytes: bytes * 1_000_000,
            period,
            action,
            ..Limit::default()
        };
        for (limit, used) in [
            (limit(None, 250_000, Every::Month, Reached::Warn), 142_700_000_000),
            (limit(Some(1), 2_000, Every::Week, Reached::Warn), 1_730_000_000),
            (limit(Some(12), 1_000, Every::Day, Reached::Block), 1_012_000_000),
        ] {
            let app = limit.app.clone().unwrap_or_default();
            if let Ok(id) = self.limits.save(limit, now, &offset) {
                let from = self.limits.incomplete().last().map_or(0, |(_, from, _)| *from);
                let used = (app.as_str(), [192, 0, 2, 1].into(), used);
                self.limits.complete(id, from, std::iter::once(used));
            }
        }
        // Nobody has to be told about these.
        self.limits.tick(now, &offset, true);
        self.state.limits = self.limits.usages();
    }

    /// A new limit counts from the start of its period.
    fn complete_limits(&mut self, now: i64) {
        for (id, from, _) in self.limits.incomplete() {
            let period = Period { from, to: now, step: 3600, entries: None };
            let Reply::Traffic(traffic) = self.period(&period, now) else { continue };
            let amounts = self.entries.iter().filter_map(|entry| {
                let (up, down) = traffic.totals.get(&entry.id)?;
                Some((entry.app.id.as_str(), entry.address, up + down))
            });
            self.limits.complete(id, from, amounts);
        }
    }

    /// Since yesterday.
    fn invent_log(&mut self, now: i64) {
        let mut time = now - 30 * 3600;
        for at in 0.. {
            let noise = hash(at, 0x6c);
            time += 5 + (noise % 170) as i64;
            if time >= now {
                break;
            }
            let mut first = (noise >> 16) as usize % self.entries.len();
            if noise.is_multiple_of(9) {
                first = SERVERS.len() + first % VISITORS.len();
            }
            let app = &self.entries[first].app.id;
            // Most programs need more than one server.
            let some = self.entries[first..].iter().take(1 + (noise >> 40) as usize % 4);
            for entry in some.filter(|entry| entry.app.id == *app && entry.first < time) {
                let denied = matches!(entry.decision, Some((Action::Deny, _)));
                let times = if denied { 1 + (noise >> 50) % 4 } else { 1 };
                for _ in 0..times {
                    self.log.add(time, entry.id, !denied);
                }
            }
        }
        // Only what comes from now on is new.
        self.log.changes();
    }

    fn add(&mut self, mut entry: Entry, up: f64, down: f64, now: i64) {
        if zone(entry.address) != Zone::Internet {
            entry.place = None;
        }
        self.speeds.push((up * 1000.0, down * 1000.0));
        let at = self.entries.len();
        let hours = (entry.first.div_euclid(3600)..=now.div_euclid(3600)).map(|hour| hour * 3600);
        let sums = hours.fold((0, 0), |sum, start| {
            let (up, down) = self.traffic(at, entry.first, start, 3600, now);
            (sum.0 + up, sum.1 + down)
        });
        (entry.sent, entry.received) = sums;
        self.entries.push(entry);
    }

    /// Bytes of an entry from `start` on. The same question always has the same answer.
    fn traffic(&self, at: usize, first: i64, start: i64, step: i64, now: i64) -> (u64, u64) {
        let end = (start + step).min(now);
        let start = start.max(first);
        if end <= start {
            return (0, 0);
        }
        let (up, down) = self.speeds[at];
        // The finer factors have a mean of one, so a closer look has about the same sum.
        let mut busy = hour_factor(at as u64, start.div_euclid(3600));
        if step < 3600 {
            busy *= factor(at as u64 ^ 0x6d, start.div_euclid(60), 1.0);
        }
        if step < 60 {
            busy *= factor(at as u64 ^ 0x73, start, 1.0);
        }
        let seconds = (end - start) as f64;
        ((up * busy * seconds) as u64, (down * busy * seconds) as u64)
    }

    fn day(&self, now: i64) -> Counts {
        let mut day = Counts { lookups: 10_444 + (now % 86_400) as u64 / 7, ..Counts::default() };
        for (at, entry) in self.entries.iter().enumerate() {
            match entry.decision {
                Some((Action::Deny, Source::Blocklist(_) | Source::Group(..))) => {
                    day.denied_by_lists += entry.denied;
                }
                Some((Action::Deny, _)) => day.denied_otherwise += entry.denied,
                _ => {
                    for hour in now / 3600 - 23..=now / 3600 {
                        let (up, down) = self.traffic(at, entry.first, hour * 3600, 3600, now);
                        day.sent += up;
                        day.received += down;
                    }
                }
            }
        }
        day
    }

    fn period(&self, period: &Period, now: i64) -> Reply {
        let length = period.to - period.from;
        if period.step < 1 || length < 0 || length / period.step > MOST_BARS {
            return Reply::Error("this is not a period that can be shown".into());
        }
        let mut result = Traffic::default();
        let bars = (length + period.step - 1) / period.step;
        result.bars = vec![(0, 0); bars as usize];
        // Of long bars, each hour counts.
        let part = if period.step > 3600 { 3600 } else { period.step };
        for (at, entry) in self.entries.iter().enumerate() {
            let wanted = period.entries.as_ref().is_none_or(|ids| ids.contains(&entry.id));
            if !wanted || matches!(entry.decision, Some((Action::Deny, _))) {
                continue;
            }
            let mut total = (0, 0);
            let mut start = period.from;
            while start < period.to {
                let (up, down) =
                    self.traffic(at, entry.first, start, part.min(period.to - start), now);
                let bar = &mut result.bars[((start - period.from) / period.step) as usize];
                *bar = (bar.0 + up, bar.1 + down);
                total = (total.0 + up, total.1 + down);
                start += part;
            }
            if total != (0, 0) {
                result.totals.insert(entry.id, total);
            }
        }
        Reply::Traffic(result)
    }

    /// What rules and lists say about each entry now.
    fn decide(&mut self) {
        let active = active(&self.state, &self.lists);
        let groups = active_groups(&self.state, &self.groups);
        let profile = self.state.profile.as_deref();
        for entry in &mut self.entries {
            let connection = connection(entry);
            let decision = self
                .limits
                .decide(&connection, &self.state.rules)
                .or_else(|| evaluate(&connection, &self.state.rules, &active, profile))
                .or_else(|| group::evaluate(&connection, &groups));
            entry.decision = decision;
            entry.unconfirmed = decision.is_none();
        }
    }

    /// Was it allowed only because of a pause?
    fn lifted(&self, entry: &Entry) -> bool {
        self.state.paused_until.is_some()
            && entry.direction == Direction::Out
            && match entry.decision {
                Some((action, _)) => action != Action::Allow,
                None => self.state.mode != Mode::SilentAllow,
            }
    }

    fn send(&mut self, event: &Event) {
        // One that does not listen any more, or is too slow.
        self.watchers.retain(|watcher| watcher.events.try_send(event.clone()).is_ok());
    }

    fn send_log(&mut self) {
        let lines = self.log.changes();
        if lines.is_empty() {
            return;
        }
        self.watchers.retain(|watcher| {
            !watcher.log || watcher.events.try_send(Event::Log(lines.clone())).is_ok()
        });
    }

    /// After each change of rules, lists, profiles or settings.
    fn changed(&mut self, now: i64) {
        let profile =
            self.state.profiles.iter().find(|p| Some(&p.name) == self.state.profile.as_ref());
        self.state.mode = profile.and_then(|p| p.mode).unwrap_or(self.state.settings.mode);
        self.state.limits = self.limits.usages();
        self.decide();
        // A new rule may be about what waits.
        let active = active(&self.state, &self.lists);
        let groups = active_groups(&self.state, &self.groups);
        let profile = self.state.profile.as_deref();
        let over: Vec<(u64, bool)> = self
            .alerts
            .iter()
            .filter_map(|alert| {
                let connection = connection(&alert.entry);
                let found = self
                    .limits
                    .decide(&connection, &self.state.rules)
                    .or_else(|| evaluate(&connection, &self.state.rules, &active, profile))
                    .or_else(|| group::evaluate(&connection, &groups));
                let action = match found {
                    _ if self.lifted(&alert.entry) => Action::Allow,
                    Some((action, _)) => action,
                    None if self.state.mode == Mode::SilentAllow => Action::Allow,
                    None if self.state.mode == Mode::SilentDeny => Action::Deny,
                    None => Action::Ask,
                };
                (action != Action::Ask).then_some((alert.id, action == Action::Allow))
            })
            .collect();
        for (alert, allow) in over {
            self.finish(alert, allow, now);
        }
        self.send(&Event::State(Box::new(self.state.clone())));
        let entries = self.entries.clone();
        let (day, limits) = (self.day(now), self.limits.used());
        self.send(&Event::Tick { up: 0, down: 0, entries, day, limits });
    }

    fn watch(&mut self, alerts: bool, notices: bool, log: bool, now: i64) -> Receiver<Event> {
        let (sender, events) = sync_channel(64);
        // The first ones always fit.
        let _ = sender.try_send(Event::State(Box::new(self.state.clone())));
        for alert in &self.alerts {
            let _ = sender.try_send(Event::Alert(Box::new(alert.clone())));
        }
        self.watchers.push(Watcher { events: sender, alerts, notices, log });
        if alerts && !self.alerted {
            self.alert_at.get_or_insert(now + ALERT_AFTER);
        }
        events
    }

    fn tick(&mut self, now: i64) {
        let mut sums = (0, 0);
        let mut changed = Vec::new();
        for at in 0..self.entries.len() {
            let lifted = self.lifted(&self.entries[at]);
            let denied = matches!(self.entries[at].decision, Some((Action::Deny, _))) && !lifted;
            let (mut up, mut down) = (0, 0);
            if !denied {
                (up, down) = self.traffic(at, self.entries[at].first, now - 1, 1, now);
            }
            let entry = &mut self.entries[at];
            let before = (entry.up, entry.down);
            (entry.up, entry.down) = (up, down);
            if (up, down) != (0, 0) {
                entry.last = now;
                entry.sent += up;
                entry.received += down;
            }
            // Denied programs try it again.
            if denied && hash(at as u64, now).is_multiple_of(23) {
                entry.denied += 1;
                (entry.last, entry.last_denied) = (now, now);
                self.log.add(now, entry.id, false);
            } else if !denied && up > 0 && hash(at as u64, now).is_multiple_of(40) {
                entry.allowed += 1;
                entry.last_allowed = now;
                if lifted {
                    entry.last_paused = now;
                }
                self.log.add(now, entry.id, true);
            } else if before == (up, down) {
                continue;
            }
            self.limits.add(Some(&entry.app.id), entry.address, up + down);
            sums = (sums.0 + up, sums.1 + down);
            changed.push(entry.clone());
        }
        let day = self.day(now);
        let limits = self.limits.used();
        self.send(&Event::Tick { up: sums.0, down: sums.1, entries: changed, day, limits });
        self.send_log();
        self.tick_limits(now);

        if self.state.paused_until.is_some_and(|end| end <= now) {
            self.state.paused_until = None;
            self.changed(now);
        }
        let rules = self.state.rules.len();
        self.state
            .rules
            .retain(|rule| !matches!(rule.lifetime, Lifetime::Until(end) if end <= now));
        if self.state.rules.len() != rules {
            self.changed(now);
        }
        let late = |alert: &&Alert| alert.expires <= now;
        let expired: Vec<u64> = self.alerts.iter().filter(late).map(|alert| alert.id).collect();
        for alert in expired {
            let allow = self.state.settings.alert_default == Action::Allow;
            self.finish(alert, allow, now);
        }
        // Only while someone could answer it.
        let asked = self.watchers.iter().any(|watcher| watcher.alerts);
        if self.alert_at.is_some_and(|time| time <= now)
            && asked
            && self.state.mode == Mode::Alert
            && self.state.paused_until.is_none()
        {
            self.alert_at = None;
            self.alerted = true;
            self.raise(now);
        }
        let wanted = self.state.settings.new_apps && self.state.mode == Mode::SilentAllow;
        if wanted && !self.new_app && !self.watchers.is_empty() {
            if *self.new_app_at.get_or_insert(now + NEW_APP_AFTER) <= now {
                self.new_app = true;
                self.connect_new(now);
            }
        } else {
            self.new_app_at = None;
        }
    }

    fn connect_new(&mut self, now: i64) {
        let mut entry = entry(210, 5, 11, 443, TCP, now);
        entry.app.id = "app:com.example.VideoCall".into();
        entry.app.name = "Video Call".into();
        entry.app.icon = Some("camera-web".into());
        entry.process = "/opt/video-call/video-call".into();
        entry.path = entry.process.clone();
        entry.host = Some("meet.videocall.example".into());
        self.next += 1;
        entry.id = self.next;
        (entry.first, entry.last, entry.allowed, entry.last_allowed) = (now, now, 1, now);
        let (app, server) = (entry.app.clone(), entry.server());
        let new = NewApp { app, server, entry: entry.id, time: now };
        self.entries.push(entry.clone());
        self.speeds.push((2600.0, 9400.0));
        self.decide();
        self.send(&Event::Tick {
            up: 0,
            down: 0,
            entries: vec![entry],
            day: self.day(now),
            limits: Vec::new(),
        });
        self.send(&Event::NewApp(Box::new(new.clone())));
        let notice = Notice { apps: vec![new], count: 1, summary: false };
        if let Some(watcher) = self.watchers.iter().rev().find(|watcher| watcher.notices) {
            let _ = watcher.events.try_send(Event::Notice(Box::new(notice)));
        }
    }

    fn tick_limits(&mut self, now: i64) {
        let shows = self.watchers.iter().find(|watcher| watcher.notices);
        let change = self.limits.tick(now, &offset, shows.is_some());
        for notice in change.notices {
            let _ = shows.map(|watcher| watcher.events.try_send(Event::Limit(Box::new(notice))));
        }
        if change.blocks || change.stored {
            self.changed(now);
        }
    }

    fn raise(&mut self, now: i64) {
        self.next += 1;
        let mut entry = entry(200, 5, 13, 443, TCP, now);
        entry.app.id = "app:com.example.PhotoStudio".into();
        entry.app.name = "Photo Studio".into();
        entry.app.icon = Some("applications-graphics".into());
        entry.process = "/opt/photo-studio/photo-studio".into();
        entry.path = entry.process.clone();
        entry.host = Some("stats.photostudio.example".into());
        entry.id = self.next;
        (entry.first, entry.last, entry.unconfirmed) = (now, now, true);
        self.next += 1;
        let expires = now + i64::from(self.state.settings.alert_seconds);
        let alert = Alert { id: self.next, entry, expires };
        self.alerts.push(alert.clone());
        self.send(&Event::Alert(Box::new(alert)));
    }

    /// The connection of an alert goes on, or not.
    fn finish(&mut self, id: u64, allow: bool, now: i64) {
        let Some(at) = self.alerts.iter().position(|alert| alert.id == id) else { return };
        let mut entry = self.alerts.remove(at).entry;
        entry.last = now;
        if allow {
            (entry.allowed, entry.last_allowed) = (1, now);
            if self.lifted(&entry) {
                entry.last_paused = now;
            }
        } else {
            (entry.denied, entry.last_denied) = (1, now);
        }
        self.log.add(now, entry.id, allow);
        self.entries.push(entry);
        self.speeds.push((900.0, 2600.0));
        self.decide();
        self.send(&Event::AlertOver(id));
        let entries = self.entries.last().cloned().into_iter().collect();
        let (day, limits) = (self.day(now), self.limits.used());
        self.send(&Event::Tick { up: 0, down: 0, entries, day, limits });
    }

    fn save_rule(&mut self, mut rule: Rule, now: i64) -> Result<u64, String> {
        if let Some(old) = self.state.rules.iter_mut().find(|old| old.id == rule.id && rule.id != 0)
        {
            if !old.editable() {
                let only = Rule { enabled: rule.enabled, ..old.clone() };
                if only != rule {
                    return Err("this rule can only be turned on and off".into());
                }
            }
            *old = rule;
            return Ok(old.id);
        }
        // The same again, with another answer.
        if rule.id == 0 {
            self.state.rules.retain(|old| !(old.editable() && old.same_scope(&rule)));
        }
        self.next += 1;
        (rule.id, rule.created) = (self.next, now);
        self.state.rules.push(rule);
        Ok(self.next)
    }

    fn reply_to(&mut self, answer: &Answer, now: i64) -> Result<(), String> {
        let found = self.alerts.iter().find(|alert| alert.id == answer.alert);
        let entry = found.ok_or("this alert is over")?.entry.clone();
        let lifetime = match answer.duration {
            Duration::Once => None,
            Duration::UntilQuit => Some(Lifetime::Process { pid: entry.pid, started: 0 }),
            Duration::UntilRestart => Some(Lifetime::Boot("demo".into())),
            Duration::OneHour => Some(Lifetime::Until(now + 3600)),
            Duration::Forever => Some(Lifetime::Forever),
        };
        if let Some(lifetime) = lifetime {
            let rule = Rule { lifetime, origin: Origin::Alert, ..answer.rule(&entry) };
            self.save_rule(rule, now)?;
        }
        self.finish(answer.alert, answer.allow, now);
        Ok(())
    }

    fn save_list(&mut self, mut info: ListInfo, now: i64) -> Result<(), String> {
        if !info.url.starts_with("https://") {
            return Err("a list needs an address that starts with https://".into());
        }
        if info.id == 0 {
            self.next += 1;
            info.id = self.next;
            if info.kind == ListKind::Rules {
                let (info, group) = invented_group(ListInfo { updated: now, ..info });
                self.groups.push((info.id, group));
                self.state.lists.push(info);
                return Ok(());
            }
            (info.size, info.updated) = (1000 + (hash(info.id, 0) % 50_000) as usize, now);
            self.lists.push((info.id, Blocklist::default()));
            self.state.lists.push(info);
            return Ok(());
        }
        let old = self.state.lists.iter_mut().find(|old| old.id == info.id);
        *old.ok_or("this list does not exist")? = info;
        Ok(())
    }

    fn save_profile(&mut self, old: Option<String>, profile: Profile) -> Result<(), String> {
        if profile.name.trim().is_empty() {
            return Err("a profile needs a name".into());
        }
        let taken = self.state.profiles.iter().any(|other| other.name == profile.name);
        if taken && old.as_ref() != Some(&profile.name) {
            return Err("there is a profile with this name already".into());
        }
        let Some(old) = old else {
            self.state.profiles.push(profile);
            return Ok(());
        };
        let known = self.state.profiles.iter_mut().find(|known| known.name == old);
        *known.ok_or("this profile does not exist")? = profile.clone();
        let names = self.state.rules.iter_mut().map(|rule| &mut rule.profile);
        for name in names.chain([&mut self.state.profile]).flatten() {
            if *name == old {
                name.clone_from(&profile.name);
            }
        }
        Ok(())
    }

    fn restore(&mut self, backup: Backup, replace: bool, now: i64) -> Result<Reply, String> {
        let before = Backup::of(&self.state, now);
        let state = self.state.clone();
        let (own, fixed): (Vec<Rule>, _) = state.rules.into_iter().partition(Rule::editable);
        let here = Present {
            rules: own,
            lists: state.lists,
            profiles: state.profiles,
            profile: state.profile,
            settings: state.settings,
            limits: state.limits.into_iter().map(|usage| usage.limit).collect(),
            dns: state.dns,
        };
        let new = backup.restore(here, replace, now, |_| false);
        let mut new = new.map_err(|problem| format!("{problem:#}"))?;
        for list in new.lists.iter_mut().filter(|list| list.size == 0) {
            (list.size, list.updated) = (1000 + (hash(list.id, 0) % 50_000) as usize, now);
            self.lists.push((list.id, Blocklist::default()));
        }
        self.lists.retain(|(id, _)| new.lists.iter().any(|list| list.id == *id));
        self.state.rules = fixed.into_iter().chain(new.rules).collect();
        (self.state.lists, self.state.profiles) = (new.lists, new.profiles);
        (self.state.settings, self.state.profile) = (new.settings, new.profile);
        self.state.dns = new.dns;
        self.state.home = self.state.settings.home.unwrap_or(HOME);
        self.limits.replace(new.limits, now, &offset);
        self.complete_limits(now);
        let ids = self.state.rules.iter().map(|rule| rule.id);
        self.next = ids.chain([self.next]).max().unwrap_or(self.next);
        Ok(Reply::Restored(Box::new(before)))
    }

    fn answer(&mut self, request: Request, now: i64) -> Reply {
        match self.change(request, now) {
            Ok(reply) => reply,
            Err(problem) => Reply::Error(problem),
        }
    }

    fn change(&mut self, request: Request, now: i64) -> Result<Reply, String> {
        let mut reply = Reply::Done;
        match request {
            Request::State => return Ok(Reply::State(Box::new(self.state.clone()))),
            Request::Entries => return Ok(Reply::Entries(self.entries.clone())),
            Request::Traffic(period) => return Ok(self.period(&period, now)),
            Request::Log => return Ok(Reply::Log(self.log.lines().copied().collect())),
            // Handled before it gets here.
            Request::Watch { .. } => return Err("already watching".into()),
            Request::Answer(answer) => self.reply_to(&answer, now)?,
            Request::SaveRule(rule) => reply = Reply::Rule(self.save_rule(*rule, now)?),
            Request::DeleteRule(id) => {
                let rules = &mut self.state.rules;
                let at = rules.iter().position(|rule| rule.id == id);
                let at = at.ok_or("this rule does not exist")?;
                if !rules[at].editable() {
                    return Err("this rule cannot be deleted, only turned off".into());
                }
                rules.remove(at);
            }
            Request::SetSettings(settings) => {
                self.state.home = settings.home.unwrap_or(HOME);
                self.state.settings = settings;
            }
            Request::SetMode(mode) => {
                self.state.settings.mode = mode;
                // That of the profile would hide it.
                let active = self.state.profile.as_ref();
                let profile = self.state.profiles.iter_mut().find(|p| Some(&p.name) == active);
                if let Some(own) = profile.and_then(|profile| profile.mode.as_mut()) {
                    *own = mode;
                }
            }
            Request::Pause(minutes) => {
                if !pause::possible(minutes) {
                    return Err("a pause takes from 1 to 1440 minutes".into());
                }
                self.state.paused_until = Some(now + i64::from(minutes) * 60);
            }
            Request::Resume => self.state.paused_until = None,
            // All of it is invented.
            Request::Unlock => {}
            Request::SetProfile(name) => {
                let known = |name: &String| self.state.profiles.iter().any(|p| p.name == *name);
                if !name.as_ref().is_none_or(known) {
                    return Err("this profile does not exist".into());
                }
                self.state.profile = name;
            }
            Request::SaveProfile { old, profile } => self.save_profile(old, profile)?,
            Request::DeleteProfile(name) => {
                self.state.profiles.retain(|profile| profile.name != name);
                self.state.rules.retain(|rule| rule.profile.as_ref() != Some(&name));
                self.state.profile = self.state.profile.take().filter(|active| *active != name);
            }
            Request::Restore { backup, replace } => reply = self.restore(*backup, replace, now)?,
            Request::SaveList(info) => self.save_list(info, now)?,
            Request::DeleteList(id) => {
                self.state.lists.retain(|list| list.id != id);
                self.lists.retain(|(list, _)| *list != id);
                self.groups.retain(|(list, _)| *list != id);
            }
            Request::UpdateList(id) => {
                let list = self.state.lists.iter_mut().find(|list| list.id == id);
                let list = list.ok_or("this list does not exist")?;
                (list.updated, list.problem) = (now, None);
                if list.kind == ListKind::Blocklist {
                    list.size += 17;
                }
            }
            Request::SaveLimit(limit) => {
                if limits::cannot_block(&limit, &self.state.rules) {
                    return Err("problem-limit-needed".into());
                }
                let saved = self.limits.save(limit, now, &offset);
                reply = Reply::Rule(saved.map_err(|problem| problem.to_string())?);
                self.complete_limits(now);
            }
            Request::DeleteLimit(id) => {
                self.limits.delete(id).map_err(|problem| problem.to_string())?;
            }
            Request::LiftLimit { id, lifted } => {
                self.limits.lift(id, lifted).map_err(|problem| problem.to_string())?;
            }
            Request::GroupRules(id) => {
                let group = self.groups.iter().find(|(group, _)| *group == id);
                let (_, group) = group.ok_or("this group does not exist")?;
                return Ok(Reply::Rules(group.rules().cloned().collect()));
            }
            Request::Dns(DnsRequest::Set(mut settings)) => {
                settings.check().map_err(|problem| format!("{problem:#}"))?;
                self.state.dns = settings;
            }
            Request::Dns(request) => {
                let reply = self.dns.answer(request, &self.state.dns, now);
                return Ok(Reply::Dns(Box::new(reply)));
            }
            Request::Forget(ids) => {
                for at in (0..self.entries.len()).rev() {
                    if ids.contains(&self.entries[at].id) {
                        self.entries.remove(at);
                        self.speeds.remove(at);
                    }
                }
                self.log.forget(&ids);
                self.send(&Event::Forgotten(ids));
                return Ok(reply);
            }
        }
        self.changed(now);
        Ok(reply)
    }
}

fn offset(_: i64) -> i64 {
    OFFSET
}

fn active<'a>(state: &State, lists: &'a [(u64, Blocklist)]) -> Vec<ActiveList<'a>> {
    let enabled = |id| state.lists.iter().any(|list| list.id == id && list.enabled);
    let used = lists.iter().filter(|(id, _)| enabled(*id));
    used.map(|(id, list)| ActiveList { id: *id, list }).collect()
}

fn active_groups<'a>(state: &State, groups: &'a [(u64, Group)]) -> Vec<ActiveGroup<'a>> {
    let find = |id| state.lists.iter().find(|list| list.id == id && list.enabled);
    let used = groups.iter().filter_map(|(id, group)| Some((find(*id)?, group)));
    used.map(|(info, group)| ActiveGroup { id: info.id, group, may_allow: info.may_allow })
        .collect()
}

fn invented_group(info: ListInfo) -> (ListInfo, Group) {
    let group = Group::parse(GROUP.as_bytes()).unwrap_or_default();
    (info.with_group(&group), group)
}

fn connection(entry: &Entry) -> Connection {
    Connection {
        app: entry.app.id.clone(),
        process: entry.process.clone(),
        pid: entry.pid,
        user: entry.user,
        direction: entry.direction,
        host: entry.host.clone(),
        address: entry.address,
        port: entry.port,
        protocol: entry.protocol,
    }
}

fn entry(at: usize, app: usize, place: usize, port: u16, protocol: Protocol, now: i64) -> Entry {
    let (id, name, icon, kind, process) = APPS[app];
    let (city, country, latitude, longitude) = PLACES[place];
    let noise = hash(at as u64, 7);
    // Addresses that are kept for examples.
    let block = [[192, 0, 2], [198, 51, 100], [203, 0, 113]][place % 3];
    let address = [block[0], block[1], block[2], 1 + (at * 4 % 250) as u8];
    Entry {
        hidden: false,
        id: at as u64 + 1,
        app: App {
            id: id.into(),
            name: name.into(),
            icon: (!icon.is_empty()).then(|| icon.into()),
            kind,
        },
        process: process.into(),
        path: process.into(),
        pid: 1200 + app as u32 * 137,
        user: if matches!(kind, Kind::App | Kind::Command) { 1000 } else { 0 },
        via: (kind == Kind::Command).then(|| "Ghostty".into()),
        direction: Direction::Out,
        protocol,
        port,
        host: None,
        address: address.into(),
        place: Some(Place {
            latitude,
            longitude,
            city: city.into(),
            country: country.into(),
            code: code(country).into(),
        }),
        first: now - DAY / 2 - (noise % 90) as i64 * DAY / 2,
        last: now - (noise % 40).pow(2) as i64 * 7,
        sent: 0,
        received: 0,
        up: 0,
        down: 0,
        allowed: 0,
        denied: 0,
        last_allowed: 0,
        last_denied: 0,
        last_paused: 0,
        decision: None,
        unconfirmed: false,
    }
}

fn rules(now: i64) -> Vec<Rule> {
    let allow = || Rule { action: Action::Allow, ..Rule::default() };
    let named = |rule: Rule, app: usize| Rule {
        app: Some(APPS[app].0.into()),
        app_name: Some(APPS[app].1.into()),
        ..rule
    };
    let domain = |name: &str| Remote::Domains(vec![name.into()]);
    let web = Some((443, 443));
    let mut rules = vec![
        named(Rule { origin: Origin::Factory, notes: "factory-names".into(), ..allow() }, 10),
        named(Rule { origin: Origin::Factory, notes: "factory-time".into(), ..allow() }, 11),
        Rule { remote: Remote::Multicast, origin: Origin::Factory, ..allow() },
        named(Rule { ports: web, protocol: Some(TCP), ..allow() }, 0),
        named(Rule { ports: web, protocol: Some(UDP), origin: Origin::Alert, ..allow() }, 0),
        named(allow(), 1),
        named(
            Rule {
                remote: domain("log.spotify.com"),
                notes: "Only statistics".into(),
                action: Action::Deny,
                ..allow()
            },
            1,
        ),
        named(Rule { remote: domain("steamcontent.com"), ..allow() }, 2),
        named(Rule { remote: domain("steampowered.com"), ..allow() }, 2),
        named(Rule { remote: domain("steamcommunity.com"), origin: Origin::Alert, ..allow() }, 2),
        named(Rule { ports: Some((587, 993)), ..allow() }, 3),
        named(
            Rule {
                remote: domain("dc.services.visualstudio.com"),
                action: Action::Deny,
                origin: Origin::Alert,
                ..allow()
            },
            5,
        ),
        named(Rule { remote: domain("github.com"), ..allow() }, 5),
        named(Rule { remote: domain("visualstudio.com"), ..allow() }, 5),
        named(Rule { action: Action::Deny, ..allow() }, 6),
        named(Rule { remote: Remote::LocalNetwork, ..allow() }, 6),
        named(allow(), 7),
        named(allow(), 9),
        named(allow(), 12),
        named(
            Rule {
                action: Action::Deny,
                direction: Some(Direction::In),
                origin: Origin::System,
                ..allow()
            },
            13,
        ),
        named(allow(), 14),
        named(allow(), 4),
        named(
            Rule {
                action: Action::Deny,
                profile: Some("Travel".into()),
                notes: "Too much for a mobile network".into(),
                ..allow()
            },
            12,
        ),
        // Two that could go: git may do that anyway, and this one is not used any more.
        named(Rule { ports: web, protocol: Some(TCP), ..allow() }, 9),
        named(Rule { remote: domain("steam-chat.com"), ..allow() }, 2),
    ];
    for (at, rule) in rules.iter_mut().enumerate() {
        rule.id = at as u64 + 1;
        rule.created = now - 30 * DAY + at as i64 * 7919;
        rule.last_used = now - (hash(rule.id, 1) % 90_000) as i64;
        rule.uses = hash(rule.id, 2) % 5000;
    }
    if let Some(old) = rules.last_mut() {
        (old.created, old.last_used) = (now - 300 * DAY, now - 200 * DAY);
    }
    rules
}

/// The same number for the same question, and no pattern (SplitMix64).
fn hash(seed: u64, time: i64) -> u64 {
    let mut value = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ (time as u64).wrapping_mul(0xd1b5_4a32_d192_ed03);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

/// Mostly quiet, sometimes a lot. The mean is `mean`.
fn factor(seed: u64, time: i64, mean: f64) -> f64 {
    let share = (hash(seed, time) >> 11) as f64 / (1_u64 << 53) as f64;
    share.powi(3) * 4.0 * mean
}

fn hour_factor(seed: u64, hour: i64) -> f64 {
    // Quieter at night, in the time zone of Vienna in winter.
    let awake = match (hour + 1).rem_euclid(24) {
        0..7 => 0.35,
        7..17 => 0.6,
        _ => 1.0,
    };
    if hash(seed ^ 0x68, hour).is_multiple_of(4) { 0.0 } else { factor(seed, hour, awake * 0.15) }
}

/// For tests of what is shown.
#[cfg(test)]
pub fn entries() -> Vec<Entry> {
    World::new(1_790_000_000).entries
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_790_000_000;

    fn state(world: &mut World) -> State {
        match world.answer(Request::State, NOW) {
            Reply::State(state) => *state,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn has_something_of_everything() {
        let world = World::new(NOW);
        let count = |test: fn(&&Entry) -> bool| world.entries.iter().filter(test).count();
        assert!(world.entries.len() >= 60);
        assert!(count(|e| e.denied > 0) >= 5);
        assert!((2..15).contains(&count(|e| e.unconfirmed)));
        assert!(count(|e| e.direction == Direction::In) >= 2);
        assert!(count(|e| e.place.is_none()) >= 1);
        let ids: std::collections::BTreeSet<u64> = world.entries.iter().map(|e| e.id).collect();
        assert_eq!(ids.len(), world.entries.len());
    }

    #[test]
    fn some_rules_could_go() {
        let found = crate::tidy::check(&World::new(NOW).state, NOW);
        let removable = |finding: &crate::tidy::Finding| finding.reason.removable();
        assert_eq!(found.iter().map(removable).collect::<Vec<_>>(), [true, false]);
    }

    #[test]
    fn history_is_the_same_each_time() {
        let world = World::new(NOW);
        let ask =
            |from, to, step| match world.period(&Period { from, to, step, entries: None }, NOW) {
                Reply::Traffic(traffic) => traffic,
                other => panic!("{other:?}"),
            };
        let year = ask(NOW - 365 * DAY, NOW, DAY);
        assert_eq!(year.bars.len(), 365);
        assert_eq!(year, ask(NOW - 365 * DAY, NOW, DAY));
        assert!(year.bars.iter().rev().take(20).all(|bar| bar.1 > 0));
        let sum: u64 = year.bars.iter().map(|bar| bar.1).sum();
        assert_eq!(sum, year.totals.values().map(|total| total.1).sum::<u64>());
        // Nothing comes from the future.
        assert!(ask(NOW, NOW + 600, 60).bars.iter().all(|bar| *bar == (0, 0)));
        let wrong = Period { from: 0, to: NOW, step: 1, entries: None };
        assert!(matches!(world.period(&wrong, NOW), Reply::Error(_)));
    }

    #[test]
    fn an_answer_becomes_a_rule() {
        let mut world = World::new(NOW);
        let events = world.watch(true, true, false, NOW);
        world.tick(NOW + 1);
        assert!(world.alerts.is_empty());
        world.tick(NOW + ALERT_AFTER);
        let alert = world.alerts[0].clone();
        let rules = state(&mut world).rules.len();
        let answer = Answer {
            alert: alert.id,
            allow: false,
            remote: Remote::Any,
            this_port: false,
            duration: Duration::Forever,
            profile: None,
        };
        let reply = world.answer(Request::Answer(answer.clone()), NOW);
        assert!(matches!(reply, Reply::Done), "{reply:?}");
        assert_eq!(state(&mut world).rules.len(), rules + 1);
        assert_eq!(world.entries.last().unwrap().decision.unwrap().0, Action::Deny);
        assert!(matches!(world.answer(Request::Answer(answer), NOW), Reply::Error(_)));
        let all: Vec<Event> = events.try_iter().collect();
        assert!(matches!(all[0], Event::State(_)));
        assert!(all.iter().any(|event| matches!(event, Event::Alert(_))));
        assert!(all.iter().any(|event| matches!(event, Event::AlertOver(id) if *id == alert.id)));
    }

    #[test]
    fn a_pause_answers_what_waits_and_ends() {
        let mut world = World::new(NOW);
        let _events = world.watch(true, false, false, NOW);
        world.tick(NOW + ALERT_AFTER);
        assert_eq!(world.alerts.len(), 1);
        assert!(matches!(world.answer(Request::Pause(0), NOW), Reply::Error(_)));
        world.answer(Request::Pause(5), NOW);
        assert!(world.alerts.is_empty());
        let asked = world.entries.last().unwrap();
        assert_eq!((asked.last_allowed, asked.last_paused, asked.unconfirmed), (NOW, NOW, true));
        // It is not in a backup, and restoring one leaves it alone.
        let backup = Box::new(Backup::of(&state(&mut world), NOW));
        world.answer(Request::Restore { backup, replace: true }, NOW);
        assert_eq!(state(&mut world).paused_until, Some(NOW + 300));
        assert_eq!(state(&mut world).mode, Mode::Alert);
        world.tick(NOW + 299);
        assert!(state(&mut world).paused_until.is_some());
        world.tick(NOW + 300);
        assert_eq!(state(&mut world).paused_until, None);
        world.answer(Request::Pause(5), NOW);
        world.answer(Request::Resume, NOW);
        assert_eq!(state(&mut world).paused_until, None);
    }

    #[test]
    fn one_client_shows_a_new_app() {
        let mut world = World::new(NOW);
        let watchers = [(true, true), (true, true), (false, false)];
        let watchers = watchers.map(|(alerts, notices)| world.watch(alerts, notices, false, NOW));
        let run = |world: &mut World| (0..9).for_each(|second| world.tick(NOW + second));
        run(&mut world);
        assert!(!world.new_app, "this is the mode that asks");
        world.answer(Request::SetMode(Mode::SilentAllow), NOW);
        run(&mut world);
        let count = |events: Receiver<Event>| {
            let all: Vec<Event> = events.try_iter().collect();
            let count = |test: fn(&&Event) -> bool| all.iter().filter(test).count();
            let new = count(|event| matches!(event, Event::NewApp(_)));
            (new, count(|event| matches!(event, Event::Notice(_))))
        };
        assert_eq!(watchers.map(count), [(1, 0), (1, 1), (1, 0)]);
    }

    #[test]
    fn a_log_that_goes_on() {
        let mut world = World::new(NOW);
        let lines = |world: &mut World| match world.answer(Request::Log, NOW) {
            Reply::Log(lines) => lines,
            other => panic!("{other:?}"),
        };
        let before = lines(&mut world);
        assert!(before.len() > 500 && before.iter().any(|line| line.count > 1));
        assert!(before.iter().any(|line| line.allowed) && before.iter().any(|line| !line.allowed));
        let (with, without) =
            (world.watch(false, false, true, NOW), world.watch(false, false, false, NOW));
        for second in 1..30 {
            world.tick(NOW + second);
        }
        let logs = |events: Receiver<Event>| {
            events.try_iter().filter(|event| matches!(event, Event::Log(_))).count()
        };
        assert!(logs(with) > 0);
        assert_eq!(logs(without), 0);
        let gone = before[0].entry;
        world.answer(Request::Forget(vec![gone]), NOW);
        assert!(lines(&mut world).iter().all(|line| line.entry != gone));
    }

    #[test]
    fn rules_profiles_and_lists_change() {
        let mut world = World::new(NOW);
        let fails = |world: &mut World, request| {
            assert!(matches!(world.answer(request, NOW), Reply::Error(_)));
        };
        fails(&mut world, Request::DeleteRule(1));
        fails(&mut world, Request::SetProfile(Some("Nowhere".into())));
        let http = ListInfo { url: "http://example.org".into(), ..ListInfo::default() };
        fails(&mut world, Request::SaveList(http));

        world.answer(Request::SetProfile(Some("Travel".into())), NOW);
        assert_eq!(state(&mut world).mode, Mode::SilentDeny);
        let profile = Profile { name: "Away".into(), ..Profile::default() };
        world.answer(Request::SaveProfile { old: Some("Travel".into()), profile }, NOW);
        let now = state(&mut world);
        assert_eq!((now.profile.as_deref(), now.mode), (Some("Away"), Mode::Alert));
        assert!(now.rules.iter().any(|rule| rule.profile.as_deref() == Some("Away")));

        let listed = |world: &World| {
            world.entries.iter().filter(|e| e.host.as_deref() == Some("ads.example.net")).all(|e| {
                matches!(e.decision, Some((Action::Deny, crate::rules::Source::Blocklist(1))))
            })
        };
        assert!(listed(&world));
        world.answer(Request::DeleteList(1), NOW);
        assert!(!listed(&world));
    }

    #[test]
    fn a_backup_is_restored_and_undone() {
        let mut world = World::new(NOW);
        let restore = |world: &mut World, backup: &Backup, replace| {
            let backup = Box::new(backup.clone());
            world.answer(Request::Restore { backup, replace }, NOW)
        };
        let before = state(&mut world);
        let built_in = before.rules.iter().filter(|rule| !rule.editable()).count();
        let text = br#"{"linux-snitch-backup": 1, "rules": [{"action": "deny"}], "lists": []}"#;
        let small = Backup::read(text, NOW).unwrap();
        let Reply::Restored(old) = restore(&mut world, &small, true) else { panic!() };
        let now = state(&mut world);
        assert_eq!((now.rules.len(), now.lists.len()), (built_in + 1, 0));
        assert_eq!(now.profiles, before.profiles);
        assert!(matches!(restore(&mut world, &old, true), Reply::Restored(_)));
        let after = state(&mut world);
        assert_eq!(
            (after.rules.len(), after.lists.len()),
            (before.rules.len(), before.lists.len())
        );
        let mut wrong = small;
        wrong.version = 99;
        assert!(matches!(restore(&mut world, &wrong, true), Reply::Error(_)));
        assert_eq!(state(&mut world), after);
    }

    #[test]
    fn a_limit_blocks_until_it_is_lifted() {
        let mut world = World::new(NOW);
        let blocked = |world: &World| {
            let by = |e: &&Entry| matches!(e.decision, Some((Action::Deny, Source::Limit(_))));
            world.entries.iter().filter(by).count()
        };
        // That of the package manager is reached from the start.
        assert_eq!((state(&mut world).limits.len(), blocked(&world)), (3, 3));
        world.answer(Request::LiftLimit { id: 3, lifted: true }, NOW);
        assert_eq!(blocked(&world), 0);

        let events = world.watch(true, true, false, NOW);
        let limit = Limit { bytes: 1, action: Reached::Block, ..Limit::default() };
        let Reply::Rule(id) = world.answer(Request::SaveLimit(limit), NOW) else { panic!() };
        // It counts from the start of the month.
        assert!(state(&mut world).limits.iter().find(|one| one.limit.id == id).unwrap().used > 9);
        world.tick(NOW + 1);
        assert!(blocked(&world) > 40);
        let names = |e: &&Entry| e.app.id == "service:systemd-resolved";
        assert!(world.entries.iter().filter(names).all(|e| e.decision.unwrap().0 == Action::Allow));
        let notices = events.try_iter().filter(|event| matches!(event, Event::Limit(_)));
        assert_eq!(notices.count(), 1);
        world.answer(Request::DeleteLimit(id), NOW);
        assert_eq!(blocked(&world), 0);
        let needed = Limit {
            app: Some("service:systemd-resolved".into()),
            bytes: 1,
            action: Reached::Block,
            ..Limit::default()
        };
        assert!(matches!(world.answer(Request::SaveLimit(needed), NOW), Reply::Error(_)));
    }

    #[test]
    fn a_group_denies_until_it_is_off() {
        let mut world = World::new(NOW);
        let by_group = |world: &World| {
            let by = |e: &&Entry| matches!(e.decision, Some((Action::Deny, Source::Group(3, _))));
            world.entries.iter().filter(by).count()
        };
        assert!(by_group(&world) > 0);
        let group = state(&mut world).lists.into_iter().find(|list| list.id == 3).unwrap();
        assert_eq!((group.size, group.allowing, group.skipped.len()), (8, 1, 2));
        world.answer(Request::SaveList(ListInfo { enabled: false, ..group }), NOW);
        assert_eq!(by_group(&world), 0);
        assert!(matches!(world.answer(Request::GroupRules(3), NOW), Reply::Rules(_)));
    }
}
