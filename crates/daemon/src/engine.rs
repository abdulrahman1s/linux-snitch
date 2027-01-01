//! Decides about connections. One thread does it, and nothing that could take long
//! happens on it: while it waits, so does every new connection of this computer.

mod limits;
mod notices;

use crate::firewall::{self, REFUSED};
use crate::kernel::{Flow, Kernel, Seen};
use crate::lists::{self, Content};
use crate::names::Names;
use crate::network;
use crate::packet::{Packet, TCP};
use crate::pause::{Pause, uptime};
use crate::places::Places;
use crate::process::{self, Process, Processes};
use crate::sockets;
use crate::store::{self, Adding, History, Saved, Sums, System, Task};
use anyhow::{Context, Result, bail, ensure};
use nfq::{Message, Queue, Verdict};
use snitch_core::backup::{Backup, Present};
use snitch_core::blocklist::Blocklist;
use snitch_core::dns::{DnsRequest, DnsSettings};
use snitch_core::group::{self, ActiveGroup, Group};
use snitch_core::identity::{App, Identity};
use snitch_core::listed;
use snitch_core::log::Log;
use snitch_core::net::{Direction, Protocol, Zone, zone};
use snitch_core::notice::Apps;
use snitch_core::pause::{LONGEST, possible};
use snitch_core::protocol::{
    Alert, Answer, Counts, Duration as Lasts, Entry, Event, ListInfo, ListKind, Mode, Network,
    Period, Profile, Reply, Request, State,
};
use snitch_core::rules::{
    self, Action, ActiveList, Connection, Lifetime, Origin, Remote, Rule, Source,
};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, SyncSender, channel};
use std::time::{Duration, Instant, SystemTime};

pub enum Command {
    Request(Request, Sender<Reply>),
    Watch {
        alerts: bool,
        notices: bool,
        log: bool,
        events: SyncSender<Event>,
    },
    Names(String, Vec<IpAddr>),
    /// The same from our own resolver. Whoever asked it is counted elsewhere.
    Resolved(String, Vec<IpAddr>),
    /// What does not work with encrypted DNS, as a key in `locales/`.
    DnsProblem(Option<&'static str>),
    /// What was downloaded for this list, as it was then.
    List(Box<ListInfo>, Result<Option<Content>, String>),
    /// What each entry used before the limit was made, in its period from `from` on.
    Used {
        limit: u64,
        from: i64,
        totals: BTreeMap<u64, (u64, u64)>,
    },
}

/// For other threads, to tell the engine something.
#[derive(Clone)]
pub struct Handle {
    commands: Sender<Command>,
    wake: Arc<OwnedFd>,
}

impl Handle {
    /// `false` if the engine has ended.
    pub fn send(&self, command: Command) -> bool {
        let sent = self.commands.send(command).is_ok();
        let one = 1u64.to_ne_bytes();
        // SAFETY: the buffer is as long as said.
        unsafe { libc::write(self.wake.as_raw_fd(), one.as_ptr().cast(), one.len()) };
        sent
    }

    pub fn request(&self, request: Request) -> Reply {
        let (reply, answer) = channel();
        self.send(Command::Request(request, reply));
        answer.recv().unwrap_or_else(|_| Reply::Error("the service is stopping".into()))
    }
}

/// How long a connection to an address without a name waits for one. The answer of the
/// name server came before, but maybe over another way.
const NAME_WAIT: Duration = Duration::from_millis(30);
const QUIET: Duration = Duration::from_secs(300);
/// So long TCP may send the first packet of a connection again.
const AGAIN: Duration = Duration::from_secs(60);
/// Seconds of which the traffic is known exactly.
const EXACT: usize = 600;
const FIRST_OWN_RULE: u64 = 1000;
const MOST_ENTRIES: usize = 50_000;
const MOST_WAITING: usize = 64;

/// A connection that exists, or did a moment ago.
struct Active {
    entry: Option<u64>,
    connection: Option<Connection>,
    sent: u64,
    received: u64,
    moved: Instant,
    /// Was it allowed, and under which version of the rules?
    decided: Option<(bool, u64)>,
    /// The answer was only for this one.
    once: bool,
    /// Only a pause allowed it.
    lifted: bool,
}

/// What happens to a connection without a pause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fate {
    Allow,
    Deny,
    Ask,
}

/// A packet in the hands of the service.
struct Held {
    message: Message,
    flow: Flow,
    connection: Connection,
    entry: u64,
}

struct Pending {
    alert: Alert,
    process: Process,
    held: Vec<Held>,
}

struct Watcher {
    alerts: bool,
    notices: bool,
    log: bool,
    events: SyncSender<Event>,
}

/// A time, and what each entry sent and received in it.
type Second = (i64, Vec<(u64, u64, u64)>);

/// What entries are told apart by: app, program, direction, protocol, port and server.
type Key = (String, String, Direction, Protocol, u16, String);

fn key(entry: &Entry) -> Key {
    (
        entry.app.id.clone(),
        entry.process.clone(),
        entry.direction,
        entry.protocol,
        entry.port,
        entry.server(),
    )
}

pub struct Engine {
    commands: Receiver<Command>,
    handle: Handle,
    folder: PathBuf,
    saved: Saved,
    fixed: Vec<Rule>,
    system: System,
    lists: HashMap<u64, Blocklist>,
    /// What they said lately.
    listed: RefCell<listed::Memory>,
    groups: HashMap<u64, Arc<Group>>,
    updating: HashSet<u64>,
    kernel: Option<Kernel>,
    queue: Option<Queue>,
    processes: Processes,
    names: Names,
    nameless: HashMap<IpAddr, Instant>,
    places: Places,
    entries: HashMap<u64, Entry>,
    keys: HashMap<Key, u64>,
    next_entry: u64,
    /// To tell which are new.
    apps: Apps,
    flows: HashMap<Flow, Active>,
    /// Connections that a rule ended.
    severed: HashMap<Flow, Instant>,
    delayed: VecDeque<(Instant, Message)>,
    pending: HashMap<u64, Pending>,
    next_alert: u64,
    watchers: Vec<Watcher>,
    /// Does systemd-resolved tell what it looks up? Then its packets are not counted again.
    resolved: bool,
    /// Changed since the last tick.
    changed: HashSet<u64>,
    unsaved: HashSet<u64>,
    /// Entries with traffic in the last second.
    moving: HashSet<u64>,
    generation: u64,
    /// Was there a pause in the last second? If it is over now, something has to be done.
    pausing: bool,
    /// The end of it that clients know, in seconds since 1970.
    told_end: i64,
    exact: VecDeque<Second>,
    log: Log,
    minutes: Sums,
    history: Sender<Task>,
    saved_at: i64,
    cleaned_at: i64,
    network: Option<Network>,
    boot: String,
    home: (f64, f64),
    problems: Vec<String>,
    /// Tells the resolver what the user chose. See `dns.rs`.
    dns: Option<Sender<DnsSettings>>,
}

fn now() -> i64 {
    let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    since.map_or(0, |since| since.as_secs() as i64)
}

/// What a computer needs to be in a network at all. Without these, the first alert
/// would be about the program that looks up names for all others.
fn factory() -> Vec<Rule> {
    let allow = |id, notes: &str| Rule {
        id,
        action: Action::Allow,
        origin: Origin::Factory,
        notes: format!("factory-{notes}"),
        ..Rule::default()
    };
    let mut rules = vec![
        Rule {
            app: Some("kernel".into()),
            app_name: Some("Linux kernel".into()),
            ..allow(1, "kernel")
        },
        Rule { protocol: Some(Protocol::Icmp), ..allow(2, "icmp") },
        Rule { remote: Remote::Multicast, ..allow(3, "multicast") },
        Rule { remote: Remote::Broadcast, ..allow(4, "broadcast") },
    ];
    let services = [
        ("systemd-resolved", "names"),
        ("dnsproxy", "names"),
        ("dnsmasq", "names"),
        ("unbound", "names"),
        ("nscd", "names"),
        ("NetworkManager", "network"),
        ("systemd-networkd", "network"),
        ("dhcpcd", "network"),
        ("iwd", "network"),
        ("wpa_supplicant", "network"),
        ("systemd-timesyncd", "time"),
        ("chronyd", "time"),
        ("ntpd", "time"),
        ("linux-snitch", "self"),
        // The window, where this starts it in the background.
        ("linux-snitch-alerts", "self"),
        ("linux-snitch-dns", "dns"),
    ];
    // It gets the icons of sites and asks an AI, and would ask about itself.
    rules.push(Rule {
        app: Some("app:io.github.abdulrahman1s.LinuxSnitch".into()),
        app_name: Some("Linux Snitch".into()),
        direction: Some(Direction::Out),
        ..allow(5, "self")
    });
    rules.extend(services.iter().zip(10..).map(|((name, notes), id)| Rule {
        app: Some(format!("service:{name}")),
        app_name: Some((*name).into()),
        // Block lists name such servers, against programs that go around them. Here it
        // would leave everyone without names.
        priority: *notes == "dns",
        ..allow(id, notes)
    }));
    rules
}

impl Engine {
    pub fn new(
        folder: PathBuf,
        mut system: System,
        saved: Option<Saved>,
        places: Places,
        history: History,
    ) -> Result<Self> {
        let (sender, commands) = channel();
        // SAFETY: a new descriptor, which nobody else has.
        let wake = unsafe {
            let descriptor = libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK);
            ensure!(descriptor >= 0, "eventfd: {}", std::io::Error::last_os_error());
            OwnedFd::from_raw_fd(descriptor)
        };
        let handle = Handle { commands: sender, wake: Arc::new(wake) };
        let mut saved = saved.unwrap_or_else(|| {
            let mut new = Saved::default();
            new.settings.mode = system.mode.unwrap_or_default();
            new
        });
        if let Err(problem) = system.dns.check() {
            eprintln!("encrypted DNS stays off: {problem:#}");
            system.dns = DnsSettings::default();
        }
        if saved.dns.as_ref().is_some_and(|(_, usual)| *usual != system.dns) {
            // The configuration of the system changed since, so that counts.
            saved.dns = None;
        }
        let mut fixed = factory();
        for (rule, id) in system.rules.iter().zip(100..FIRST_OWN_RULE) {
            fixed.push(Rule { id, origin: Origin::System, ..rule.clone() });
        }
        for rule in &mut fixed {
            rule.enabled &= !saved.disabled.contains(&rule.id);
        }
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default();
        let entries: HashMap<u64, Entry> = history.entries.into_iter().map(|e| (e.id, e)).collect();
        let mut engine = Self {
            commands,
            handle,
            home: network::home(),
            folder,
            fixed,
            system,
            lists: HashMap::new(),
            listed: RefCell::default(),
            groups: HashMap::new(),
            updating: HashSet::new(),
            kernel: None,
            queue: None,
            processes: Processes::new(),
            names: Names::default(),
            nameless: HashMap::new(),
            places,
            keys: entries.values().map(|entry| (key(entry), entry.id)).collect(),
            next_entry: entries.keys().max().map_or(1, |last| last + 1),
            entries,
            apps: Apps::default(),
            flows: HashMap::new(),
            severed: HashMap::new(),
            delayed: VecDeque::new(),
            pending: HashMap::new(),
            next_alert: 1,
            watchers: Vec::new(),
            resolved: false,
            changed: HashSet::new(),
            unsaved: HashSet::new(),
            moving: HashSet::new(),
            generation: 1,
            pausing: false,
            told_end: 0,
            exact: VecDeque::new(),
            log: Log::default(),
            minutes: Sums::new(),
            history: history.tasks,
            saved_at: now(),
            cleaned_at: 0,
            network: saved.network.clone(),
            boot: boot.trim().to_owned(),
            problems: Vec::new(),
            dns: None,
            saved,
        };
        engine.take_system_lists();
        let boot = engine.boot.clone();
        engine.saved.rules.retain(|rule| match &rule.lifetime {
            Lifetime::Boot(id) => *id == boot,
            Lifetime::Process { pid, started } => process::started(*pid) == Some(*started),
            _ => true,
        });
        let pause = engine.saved.pause.take();
        engine.saved.pause = pause.and_then(|pause| pause.load(&boot, uptime()));
        engine.pausing = engine.paused();
        for info in engine.saved.lists.clone() {
            if let Some(content) = lists::read(&engine.folder, &info) {
                engine.take_list(info.id, content);
            }
        }
        for entry in engine.entries.values_mut() {
            (entry.up, entry.down) = (0, 0);
        }
        engine.saved.limits.restart();
        engine.complete_limits();
        engine.decide_entries();
        engine.load_apps();
        Ok(engine)
    }

    /// Those of the configuration, next to the user's own. An address is enough to
    /// tell them apart.
    fn take_system_lists(&mut self) {
        for list in self.system.lists.clone() {
            if !self.saved.lists.iter().any(|known| known.url == list.url) {
                let id = self.saved.lists.iter().map(|list| list.id).max().unwrap_or(0) + 1;
                let hours = if list.hours == 0 { 24 } else { list.hours };
                self.saved.lists.push(ListInfo { id, hours, enabled: true, ..list });
            }
        }
    }

    pub fn handle(&self) -> Handle {
        self.handle.clone()
    }

    /// From now on it hears of each change. First of what is now.
    pub fn follow_dns(&mut self, changes: Sender<DnsSettings>) {
        let _ = changes.send(self.dns_settings());
        self.dns = Some(changes);
    }

    fn dns_settings(&self) -> DnsSettings {
        self.saved.dns.as_ref().map_or_else(|| self.system.dns.clone(), |(own, _)| own.clone())
    }

    fn set_dns(&mut self, settings: DnsSettings) {
        if settings == self.dns_settings() {
            return;
        }
        self.saved.dns = Some((settings.clone(), self.system.dns.clone()));
        if let Some(changes) = &self.dns {
            let _ = changes.send(settings);
        }
    }

    /// Watches what it can. What it cannot is shown to the user.
    pub fn start(&mut self) {
        match Kernel::load() {
            Ok(kernel) => self.kernel = Some(kernel),
            Err(problem) => {
                eprintln!("eBPF: {problem:#}");
                self.problems.push("problem-ebpf".into());
            }
        }
        match open_queue().and_then(|queue| firewall::start().map(|()| queue)) {
            Ok(queue) => self.queue = Some(queue),
            Err(problem) => {
                eprintln!("queue: {problem:#}");
                self.problems.push("problem-queue".into());
            }
        }
    }

    /// Until the descriptor `stop` can be read.
    pub fn run(&mut self, stop: i32, mut alive: impl FnMut()) {
        let second = Duration::from_secs(1);
        let mut next = Instant::now() + second;
        loop {
            let mut wait = next.saturating_duration_since(Instant::now());
            if let Some((due, _)) = self.delayed.front() {
                wait = wait.min(due.saturating_duration_since(Instant::now()));
            }
            let queue = self.queue.as_ref().map_or(-1, AsRawFd::as_raw_fd);
            let packets = self.kernel.as_ref().map_or(-1, Kernel::descriptor);
            let mut files = [stop, self.handle.wake.as_raw_fd(), queue, packets].map(|fd| {
                // A negative one is skipped.
                libc::pollfd { fd, events: libc::POLLIN, revents: 0 }
            });
            let wait = i32::try_from(wait.as_micros().div_ceil(1000)).unwrap_or(1000);
            // SAFETY: the array is as long as said.
            unsafe { libc::poll(files.as_mut_ptr(), files.len() as u64, wait) };
            if files[0].revents != 0 {
                break;
            }
            if files[1].revents != 0 {
                let mut count = [0u8; 8];
                // SAFETY: as above.
                unsafe { libc::read(files[1].fd, count.as_mut_ptr().cast(), count.len()) };
            }
            // Names first: the packets may be to them.
            self.read_packets();
            while let Ok(command) = self.commands.try_recv() {
                self.command(command);
            }
            // Not all at once, if something floods it: clients wait, too.
            for _ in 0..256 {
                let Some(message) = self.queue.as_mut().and_then(|queue| queue.recv().ok()) else {
                    break;
                };
                self.packet(message, false);
            }
            while self.delayed.front().is_some_and(|(due, _)| *due <= Instant::now()) {
                if let Some((_, message)) = self.delayed.pop_front() {
                    self.packet(message, true);
                }
            }
            if Instant::now() >= next {
                self.tick();
                alive();
                // After a sleep of the computer, not once for each second of it.
                next = (next + second).max(Instant::now());
            }
        }
        self.stop();
    }

    fn stop(&mut self) {
        // Without the queue, the packets in it are dropped, and sent again by TCP.
        firewall::stop();
        for (_, message) in std::mem::take(&mut self.delayed) {
            self.send_back(message, Verdict::Accept);
        }
        for pending in std::mem::take(&mut self.pending).into_values() {
            let allow = self.silent();
            for held in pending.held {
                self.settle(held, allow, false);
            }
        }
        self.save_history();
        self.save();
        let (done, wait) = channel();
        let _ = self.history.send(Task::Stop(done));
        let _ = wait.recv_timeout(Duration::from_secs(10));
    }

    fn read_packets(&mut self) {
        let Some(kernel) = &self.kernel else { return };
        for seen in kernel.seen() {
            match seen {
                Seen::Names(name, addresses) => {
                    if !self.resolved {
                        self.saved.count(now(), Counts { lookups: 1, ..Counts::default() });
                    }
                    self.learn(&name, &addresses);
                }
                Seen::Server(flow, name) => self.rename(flow, &name),
            }
        }
    }

    fn learn(&mut self, name: &str, addresses: &[IpAddr]) {
        for address in addresses {
            self.nameless.remove(address);
        }
        self.names.learn(name, addresses);
    }

    /// The program said itself whom it talks to. Only for what had no name so far: the
    /// connection was decided about without it.
    fn rename(&mut self, flow: Flow, name: &str) {
        if self.names.of(flow.remote).is_some() {
            return;
        }
        self.learn(name, &[flow.remote]);
        let Some(id) = self.flows.get(&flow).and_then(|active| active.entry) else { return };
        let Some(entry) = self.entries.get(&id).filter(|entry| entry.host.is_none()) else {
            return;
        };
        let mut named = entry.clone();
        named.host = Some(name.to_owned());
        let to = match self.keys.get(&key(&named)) {
            Some(to) => *to,
            None => {
                // The whole entry, if the address has no other names.
                self.keys.remove(&key(entry));
                self.keys.insert(key(&named), id);
                self.entries.insert(id, named);
                self.decide_entry(id);
                self.touch(id);
                id
            }
        };
        if let Some(active) = self.flows.get_mut(&flow) {
            active.entry = Some(to);
            if let Some(connection) = &mut active.connection {
                connection.host = Some(name.to_owned());
            }
        }
        if to != id {
            self.touch(to);
        }
    }

    // ── Packets ──────────────────────────────────────────────

    fn send_back(&mut self, mut message: Message, verdict: Verdict) {
        message.set_verdict(verdict);
        if let Some(queue) = &mut self.queue
            && let Err(problem) = queue.verdict(message)
        {
            eprintln!("verdict: {problem}");
        }
    }

    fn refuse(&mut self, mut message: Message, direction: Direction) {
        if direction == Direction::In {
            // Whoever knocks does not need to know that someone is there.
            return self.send_back(message, Verdict::Drop);
        }
        message.set_nfmark(message.get_nfmark() | REFUSED);
        self.send_back(message, Verdict::Repeat);
    }

    fn packet(&mut self, message: Message, waited: bool) {
        let Some(packet) = Packet::parse(message.get_payload()) else {
            return self.send_back(message, Verdict::Accept);
        };
        // The numbers of the hooks of netfilter.
        let (direction, host) = match message.get_hook() {
            1 => (Direction::In, true),
            3 => (Direction::Out, true),
            _ if zone(packet.target) == Zone::Internet => (Direction::Out, false),
            _ if zone(packet.source) == Zone::Internet => (Direction::In, false),
            // From one container to another.
            _ => return self.send_back(message, Verdict::Accept),
        };
        let (remote, local_port, remote_port) = match direction {
            Direction::Out => (packet.target, packet.source_port, packet.target_port),
            Direction::In => (packet.source, packet.target_port, packet.source_port),
        };
        let flow = Flow { remote, local_port, remote_port, protocol: packet.protocol, host };
        if !packet.opens {
            // In the middle of a connection that the kernel does not know, such as one from
            // before this service. Only a new one is a question.
            let lifted = direction == Direction::Out && self.paused();
            return if self.severed.contains_key(&flow) && !lifted {
                self.refuse(message, direction)
            } else {
                self.send_back(message, Verdict::Accept)
            };
        }
        // More of the same, before the other side answered.
        if let Some(active) = self.flows.get(&flow)
            && let Some((allowed, generation)) = active.decided
            && (active.once || (generation == self.generation && flow.protocol != TCP))
            && self.same_owner(&flow, active)
        {
            return if allowed {
                self.send_back(message, Verdict::Accept)
            } else {
                self.refuse(message, direction)
            };
        }
        if let Some(id) = self.waiting_flow(&flow) {
            return self.wait_more(id, &flow, message);
        }
        let Some(process) = self.process(&flow, direction, &message) else {
            // Nobody listens, so the kernel refuses it.
            return self.send_back(message, Verdict::Accept);
        };
        let host = self.names.of(flow.remote).map(str::to_owned);
        if host.is_none() && !waited && self.name_matters(&flow, direction) {
            self.delayed.push_back((Instant::now() + NAME_WAIT, message));
            return;
        }
        if host.is_none() && waited {
            self.nameless.insert(flow.remote, Instant::now());
        }
        let connection = connection(&process, &flow, direction, host);
        let entry = self.entry(&process, &connection);
        let held = Held { message, flow, connection, entry };
        self.decide(held, process);
    }

    /// Another program may have got the same port since.
    fn same_owner(&self, flow: &Flow, active: &Active) -> bool {
        let owner = self.kernel.as_ref().and_then(|kernel| kernel.owner(flow));
        let before = active.connection.as_ref().map(|connection| connection.pid);
        owner.is_none_or(|owner| Some(owner.pid) == before)
    }

    fn name_matters(&self, flow: &Flow, direction: Direction) -> bool {
        direction == Direction::Out
            && zone(flow.remote) == Zone::Internet
            && !self.nameless.contains_key(&flow.remote)
            && (self.mode() == Mode::Alert
                || self.lists.values().any(|list| !list.is_empty())
                || self.groups.values().any(|group| group.has_names())
                || self.rules().any(|rule| {
                    rule.enabled && matches!(rule.remote, Remote::Hosts(_) | Remote::Domains(_))
                }))
    }

    /// Whose connection it is. `None`: nobody here waits for it.
    fn process(&mut self, flow: &Flow, direction: Direction, message: &Message) -> Option<Process> {
        let ports = matches!(Protocol::from_number(flow.protocol), Protocol::Tcp | Protocol::Udp);
        if direction == Direction::In {
            if !flow.host {
                return Some(container(&interface(message.get_outdev())));
            }
            if !ports {
                return Some(kernel_process());
            }
            let found = self.processes.socket(flow.protocol, flow.local_port)?;
            return Some(match found.owner {
                Some(owner) => self.processes.get(&owner, || None),
                None => kernel_process(),
            });
        }
        if let Some(process) = self.owner(flow) {
            return Some(process);
        }
        if !flow.host {
            return Some(container(&interface(message.get_indev())));
        }
        let found = ports.then(|| self.processes.socket(flow.protocol, flow.local_port)).flatten();
        Some(match found {
            Some(found) => match found.owner {
                Some(owner) => self.processes.get(&owner, || None),
                None => kernel_process(),
            },
            // Packets of a program have the user of its socket.
            None if message.get_uid().is_none() || !ports => kernel_process(),
            None => plain(App::unknown(), message.get_uid().unwrap_or(0)),
        })
    }

    fn owner(&mut self, flow: &Flow) -> Option<Process> {
        let kernel = self.kernel.as_ref()?;
        let owner = kernel.owner(flow)?;
        Some(self.processes.get(&owner, || kernel.program(owner.pid)))
    }

    fn rules(&self) -> impl Iterator<Item = &Rule> {
        self.fixed.iter().chain(&self.saved.rules)
    }

    fn active_lists(&self) -> Vec<ActiveList<'_>> {
        let enabled = self.saved.lists.iter().filter(|info| info.enabled);
        enabled
            .filter_map(|info| Some(ActiveList { id: info.id, list: self.lists.get(&info.id)? }))
            .collect()
    }

    fn active_groups(&self) -> Vec<ActiveGroup<'_>> {
        let enabled = self.saved.lists.iter().filter(|info| info.enabled);
        enabled
            .filter_map(|info| {
                let group = self.groups.get(&info.id)?;
                Some(ActiveGroup { id: info.id, group, may_allow: info.may_allow })
            })
            .collect()
    }

    fn evaluate(&self, connection: &Connection) -> Option<(Action, Source)> {
        self.saved
            .limits
            .decide(connection, &self.fixed)
            .or_else(|| {
                let (host, lists) = (connection.host.as_deref(), self.active_lists());
                let listed = self.listed.borrow_mut().find(&lists, host, connection.address);
                let profile = self.saved.profile.as_deref();
                rules::decide(connection, self.rules(), listed, profile)
            })
            .or_else(|| group::evaluate(connection, &self.active_groups()))
    }

    fn mode(&self) -> Mode {
        let profile = self.saved.profile.as_ref();
        let profile = self.saved.profiles.iter().find(|one| Some(&one.name) == profile);
        profile.and_then(|profile| profile.mode).unwrap_or(self.saved.settings.mode)
    }

    /// Without someone to ask.
    fn silent(&self) -> bool {
        match self.mode() {
            Mode::SilentAllow => true,
            Mode::SilentDeny => false,
            Mode::Alert => self.saved.settings.alert_default != Action::Deny,
        }
    }

    fn fate(&self, connection: &Connection, found: Option<(Action, Source)>) -> Fate {
        let incoming = connection.direction == Direction::In;
        match (found, self.mode()) {
            (Some((Action::Allow, _)), _) | (None, Mode::SilentAllow) => Fate::Allow,
            (Some((Action::Deny, _)), _) | (None, Mode::SilentDeny) => Fate::Deny,
            (None, Mode::Alert) if incoming && !self.saved.settings.ask_incoming => Fate::Allow,
            (Some((Action::Ask, _)) | None, _) => Fate::Ask,
        }
    }

    fn decide(&mut self, held: Held, process: Process) {
        let found = self.evaluate(&held.connection);
        let fate = self.fate(&held.connection, found);
        if fate != Fate::Allow && self.lets_out(&held.connection) {
            return self.settle(held, true, false);
        }
        if let Some((_, Source::Rule(id))) = found {
            let (fixed, own) = (self.fixed.iter_mut(), self.saved.rules.iter_mut());
            if let Some(rule) = fixed.chain(own).find(|rule| rule.id == id) {
                rule.uses += 1;
                rule.last_used = now();
            }
        }
        let incoming = held.connection.direction == Direction::In;
        if fate == Fate::Ask && self.watchers.iter().any(|watcher| watcher.alerts) {
            return self.wait(held, process);
        }
        let allow = match fate {
            Fate::Allow => true,
            Fate::Deny => false,
            Fate::Ask => (incoming && found.is_none()) || self.silent(),
        };
        self.settle(held, allow, false);
    }

    fn settle(&mut self, held: Held, allow: bool, once: bool) {
        let Held { message, flow, connection, entry } = held;
        let time = now();
        let lifted = allow
            && self.lets_out(&connection)
            && self.fate(&connection, self.evaluate(&connection)) != Fate::Allow;
        if let Some(entry) = self.entries.get_mut(&entry) {
            if allow {
                entry.allowed += 1;
                entry.last_allowed = time;
                if lifted {
                    entry.last_paused = time;
                }
            } else {
                entry.denied += 1;
                entry.last_denied = time;
                let by_list =
                    matches!(entry.decision, Some((_, Source::Blocklist(_) | Source::Group(..))));
                self.saved.count(
                    time,
                    Counts {
                        denied_by_lists: by_list.into(),
                        denied_otherwise: (!by_list).into(),
                        ..Counts::default()
                    },
                );
            }
            entry.unconfirmed = entry.decision.is_none() && !once;
            entry.last = time;
        }
        self.touch(entry);
        if allow {
            self.connected(entry, false);
        }
        let direction = connection.direction;
        let before = self.flows.get(&flow);
        let again = before.is_some_and(|active| {
            active.decided.is_some_and(|(was, _)| was == allow) && active.moved.elapsed() < AGAIN
        });
        if !again {
            self.log.add(time, entry, allow);
        }
        let active = Active {
            entry: Some(entry),
            connection: Some(connection),
            sent: before.map_or(0, |active| active.sent),
            received: before.map_or(0, |active| active.received),
            moved: Instant::now(),
            decided: Some((allow, self.generation)),
            once,
            lifted,
        };
        self.flows.insert(flow, active);
        self.severed.remove(&flow);
        if allow {
            self.send_back(message, Verdict::Accept);
        } else {
            self.refuse(message, direction);
        }
    }

    // ── Alerts ───────────────────────────────────────────────

    fn waiting_flow(&self, flow: &Flow) -> Option<u64> {
        let mut pending = self.pending.iter();
        pending.find(|(_, one)| one.held.iter().any(|held| held.flow == *flow)).map(|(id, _)| *id)
    }

    fn wait_more(&mut self, id: u64, flow: &Flow, message: Message) {
        let Some(pending) = self.pending.get_mut(&id) else { return };
        let same = pending.held.iter().find(|held| held.flow == *flow);
        let Some(same) = same.filter(|_| pending.held.len() < MOST_WAITING) else {
            return self.send_back(message, Verdict::Drop);
        };
        let (connection, entry) = (same.connection.clone(), same.entry);
        pending.held.push(Held { message, flow: *flow, connection, entry });
    }

    fn wait(&mut self, held: Held, process: Process) {
        let same = self.pending.values_mut().find(|one| one.alert.entry.id == held.entry);
        if let Some(pending) = same {
            if pending.held.len() < MOST_WAITING {
                pending.held.push(held);
            } else {
                self.send_back(held.message, Verdict::Drop);
            }
            return;
        }
        let Some(entry) = self.entries.get(&held.entry).cloned() else { return };
        let id = self.next_alert;
        self.next_alert += 1;
        let expires = now() + i64::from(self.saved.settings.alert_seconds.clamp(5, 110));
        let alert = Alert { id, entry, expires };
        self.pending.insert(id, Pending { alert: alert.clone(), process, held: vec![held] });
        self.tell(&Event::Alert(Box::new(alert)));
    }

    fn end_alert(&mut self, id: u64, allow: bool, once: bool) {
        let Some(pending) = self.pending.remove(&id) else { return };
        if allow {
            self.connected(pending.alert.entry.id, true);
        }
        for held in pending.held {
            self.settle(held, allow, once);
        }
        self.tell(&Event::AlertOver(id));
    }

    fn answer(&mut self, answer: &Answer) -> Result<Reply> {
        let pending = self.pending.get(&answer.alert).context("nobody waits for this any more")?;
        if answer.duration == Lasts::Once {
            self.end_alert(answer.alert, answer.allow, true);
            return Ok(Reply::Done);
        }
        let mut rule = answer.rule(&pending.alert.entry);
        rule.origin = Origin::Alert;
        rule.lifetime = match answer.duration {
            Lasts::UntilQuit => {
                Lifetime::Process { pid: pending.process.pid, started: pending.process.started }
            }
            Lasts::UntilRestart => Lifetime::Boot(self.boot.clone()),
            Lasts::OneHour => Lifetime::Until(now() + 3600),
            Lasts::Forever | Lasts::Once => Lifetime::Forever,
        };
        let id = self.save_rule(rule)?;
        // The new rule answers this one, and maybe others. If a stronger one says something
        // else, the answer still counts for what waits.
        self.end_alert(answer.alert, answer.allow, false);
        Ok(Reply::Rule(id))
    }

    // ── Entries ──────────────────────────────────────────────

    fn touch(&mut self, entry: u64) {
        self.changed.insert(entry);
        self.unsaved.insert(entry);
    }

    fn entry(&mut self, process: &Process, connection: &Connection) -> u64 {
        let Identity { app, process: program, via } = &process.identity;
        let time = now();
        let mut entry = Entry {
            hidden: false,
            id: self.next_entry,
            app: app.clone(),
            process: program.clone(),
            path: process.path.clone(),
            pid: process.pid,
            user: process.user,
            via: via.clone(),
            direction: connection.direction,
            protocol: connection.protocol,
            port: connection.port,
            host: connection.host.clone(),
            address: connection.address,
            place: None,
            first: time,
            last: time,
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
        };
        let key = key(&entry);
        if let Some(id) = self.keys.get(&key).copied()
            && let Some(known) = self.entries.get_mut(&id)
        {
            if known.address != entry.address || known.place.is_none() {
                known.place = self.places.of(entry.address);
            }
            known.address = entry.address;
            known.pid = entry.pid;
            known.path = entry.path;
            known.app = entry.app;
            known.via = entry.via;
            known.last = time;
            known.decision = None;
            self.decide_entry(id);
            return id;
        }
        entry.place = self.places.of(entry.address);
        let id = entry.id;
        self.next_entry += 1;
        self.entries.insert(id, entry);
        self.keys.insert(key, id);
        self.decide_entry(id);
        id
    }

    fn decide_entry(&mut self, id: u64) {
        let Some(entry) = self.entries.get(&id) else { return };
        let decision = self.evaluate(&entry_connection(entry));
        if let Some(entry) = self.entries.get_mut(&id)
            && entry.decision != decision
        {
            entry.decision = decision;
            entry.unconfirmed &= decision.is_none();
            self.touch(id);
        }
    }

    fn decide_entries(&mut self) {
        let (lists, groups) = (self.active_lists(), self.active_groups());
        let rules: Vec<&Rule> = self.rules().filter(|rule| rule.enabled).collect();
        let profile = self.saved.profile.as_deref();
        let mut memory = self.listed.borrow_mut();
        let new: Vec<_> = self
            .entries
            .values()
            .filter_map(|entry| {
                let connection = entry_connection(entry);
                let found = self
                    .saved
                    .limits
                    .decide(&connection, &self.fixed)
                    .or_else(|| {
                        let host = connection.host.as_deref();
                        let listed = memory.find(&lists, host, connection.address);
                        rules::decide(&connection, rules.iter().copied(), listed, profile)
                    })
                    .or_else(|| group::evaluate(&connection, &groups));
                (found != entry.decision).then_some((entry.id, found))
            })
            .collect();
        drop(memory);
        for (id, decision) in new {
            if let Some(entry) = self.entries.get_mut(&id) {
                entry.decision = decision;
                entry.unconfirmed &= decision.is_none();
            }
            self.touch(id);
        }
    }

    /// The rules, lists or the profile are others now.
    fn rules_changed(&mut self) {
        self.generation += 1;
        self.decide_entries();
        // Connections that are open, but would not be allowed now.
        let mut over = Vec::new();
        for (flow, active) in &self.flows {
            let Some(connection) = &active.connection else { continue };
            let allowed = active.decided.is_none_or(|(allowed, _)| allowed);
            if allowed
                && self.has_to_end(connection, active.lifted)
                && active.moved.elapsed() < QUIET
            {
                over.push((*flow, connection.direction));
            }
        }
        self.sever(over);
        let waiting: Vec<(u64, bool)> = self
            .pending
            .iter()
            .filter_map(|(id, one)| {
                let connection = &one.held.first()?.connection;
                let allow = match self.evaluate(connection) {
                    _ if self.lets_out(connection) => true,
                    Some((Action::Ask, _)) => return None,
                    Some((action, _)) => action == Action::Allow,
                    None if self.mode() == Mode::Alert => return None,
                    None => self.silent(),
                };
                Some((*id, allow))
            })
            .collect();
        for (id, allow) in waiting {
            self.end_alert(id, allow, false);
        }
        self.save();
        self.tell_state();
    }

    /// The kernel forgets these connections, and what comes of them is refused.
    fn sever(&mut self, over: Vec<(Flow, Direction)>) {
        for (flow, _) in &over {
            self.severed.insert(*flow, Instant::now());
            if let Some(active) = self.flows.get_mut(flow) {
                active.decided = None;
                active.once = false;
            }
        }
        if !over.is_empty() && self.queue.is_some() {
            std::thread::spawn(move || {
                for (flow, direction) in over {
                    // First, so that the other side still hears of it.
                    if flow.protocol == TCP
                        && flow.host
                        && let Err(problem) = sockets::end(&flow)
                    {
                        eprintln!("{problem:#}");
                    }
                    firewall::cut(&flow, direction);
                }
            });
        }
    }

    // ── The pause ────────────────────────────────────────────

    fn paused(&self) -> bool {
        self.saved.pause.as_ref().is_some_and(|pause| pause.left(uptime()) > 0)
    }

    /// In seconds since 1970, for clients. Only they use that clock.
    fn paused_until(&self) -> Option<i64> {
        let left = self.saved.pause.as_ref()?.left(uptime());
        (left > 0).then(|| now() + left)
    }

    /// Does a pause allow it? What comes in is decided as always.
    fn lets_out(&self, connection: &Connection) -> bool {
        connection.direction == Direction::Out && self.paused()
    }

    /// May an open connection not go on? As after other changes, the mode says nothing
    /// about those, except for what only a pause allowed.
    fn has_to_end(&self, connection: &Connection, lifted: bool) -> bool {
        !self.lets_out(connection)
            && match self.evaluate(connection) {
                Some((action, _)) => action == Action::Deny,
                None => lifted && self.mode() == Mode::SilentDeny,
            }
    }

    fn pause(&mut self, minutes: u32) -> Result<()> {
        ensure!(possible(minutes), "a pause takes from 1 to {LONGEST} minutes");
        self.saved.pause = Some(Pause::new(&self.boot, uptime(), minutes));
        self.pausing = true;
        self.told_end = self.paused_until().unwrap_or(0);
        for active in self.flows.values_mut() {
            // Denied once, which would go on for more of the same.
            active.once &= active.decided.is_some_and(|(allowed, _)| allowed);
        }
        self.rules_changed();
        Ok(())
    }

    fn resume(&mut self) {
        if !self.pausing {
            return;
        }
        self.pausing = false;
        if let Some(pause) = &mut self.saved.pause {
            pause.stop(uptime());
        }
        self.rules_changed();
        // From now on they are like all others.
        for active in self.flows.values_mut() {
            active.lifted = false;
        }
    }

    fn check_pause(&mut self) {
        if self.pausing {
            let Some(end) = self.paused_until() else { return self.resume() };
            // The clock of the day was set, so clients would count to another time.
            if end.abs_diff(self.told_end) > 2 {
                self.told_end = end;
                self.tell_state();
            }
        } else if self.saved.pause.as_ref().is_some_and(|pause| !pause.matters(uptime())) {
            self.saved.pause = None;
        }
    }

    /// Was it quiet when the pause ended, or did the service not run then?
    fn outlived_pause(&self, active: &Active) -> bool {
        active.connection.as_ref().is_some_and(|connection| {
            connection.direction == Direction::Out
                && self.saved.pause.is_some()
                && self.has_to_end(connection, active.lifted)
        })
    }

    // ── Clients ──────────────────────────────────────────────

    /// A client that does not keep up is left alone. It can connect again.
    fn tell(&mut self, event: &Event) {
        self.watchers.retain(|watcher| watcher.events.try_send(event.clone()).is_ok());
    }

    fn tell_state(&mut self) {
        let state = Event::State(Box::new(self.state()));
        self.tell(&state);
    }

    fn state(&self) -> State {
        State {
            locked: false,
            version: env!("CARGO_PKG_VERSION").into(),
            mode: self.mode(),
            settings: self.saved.settings.clone(),
            paused_until: self.paused_until(),
            profile: self.saved.profile.clone(),
            profiles: self.saved.profiles.clone(),
            network: self.network.clone(),
            rules: self.rules().cloned().collect(),
            lists: self.saved.lists.clone(),
            limits: self.saved.limits.usages(),
            home: self.saved.settings.home.or(self.system.home).unwrap_or(self.home),
            places: self.places.known(),
            problems: self.problems.clone(),
            dns: self.dns_settings(),
        }
    }

    fn command(&mut self, command: Command) {
        match command {
            Command::Names(name, addresses) => {
                self.resolved = true;
                self.saved.count(now(), Counts { lookups: 1, ..Counts::default() });
                self.learn(&name, &addresses);
            }
            Command::Resolved(name, addresses) => self.learn(&name, &addresses),
            Command::DnsProblem(problem) => {
                self.problems.retain(|key| !key.starts_with("problem-dns-"));
                self.problems.extend(problem.map(Into::into));
                self.tell_state();
            }
            Command::Watch { alerts, notices, log, events } => {
                let first = std::iter::once(Event::State(Box::new(self.state())));
                let waiting = self.pending.values().map(|one| one.alert.clone());
                let waiting = waiting.map(|alert| Event::Alert(Box::new(alert)));
                if first.chain(waiting).all(|event| events.try_send(event).is_ok()) {
                    self.watchers.push(Watcher { alerts, notices, log, events });
                }
            }
            Command::List(info, result) => self.list_loaded(&info, result),
            Command::Used { limit, from, totals } => self.limit_completed(limit, from, &totals),
            Command::Request(Request::Traffic(period), reply) => self.traffic(period, reply),
            Command::Request(Request::GroupRules(id), reply) => self.group_rules(id, reply),
            Command::Request(request, reply) => {
                let answer = self.request(request);
                let _ = reply
                    .send(answer.unwrap_or_else(|problem| Reply::Error(format!("{problem:#}"))));
            }
        }
    }

    fn request(&mut self, request: Request) -> Result<Reply> {
        match request {
            Request::State => return Ok(Reply::State(Box::new(self.state()))),
            Request::Entries => {
                return Ok(Reply::Entries(self.entries.values().cloned().collect()));
            }
            Request::Log => return Ok(Reply::Log(self.log.lines().copied().collect())),
            Request::Watch { .. } | Request::Traffic(_) | Request::GroupRules(_) => {
                bail!("not here")
            }
            Request::Dns(DnsRequest::Set(mut settings)) => {
                settings.check()?;
                self.set_dns(settings);
                self.save();
                self.tell_state();
            }
            // Only the resolver knows more.
            Request::Dns(_) => bail!("not here"),
            Request::Answer(answer) => return self.answer(&answer),
            Request::SaveRule(rule) => return self.save_rule(*rule).map(Reply::Rule),
            Request::DeleteRule(id) => {
                let before = self.saved.rules.len();
                self.saved.rules.retain(|rule| rule.id != id);
                ensure!(self.saved.rules.len() < before, "there is no rule {id} to delete");
                self.rules_changed();
            }
            Request::SetSettings(settings) => {
                self.saved.settings = settings;
                self.rules_changed();
            }
            Request::SetMode(mode) => {
                self.saved.settings.mode = mode;
                // A profile with a mode of its own would hide the change.
                let name = self.saved.profile.clone();
                for profile in &mut self.saved.profiles {
                    if Some(&profile.name) == name.as_ref() && profile.mode.is_some() {
                        profile.mode = Some(mode);
                    }
                }
                self.rules_changed();
            }
            Request::Pause(minutes) => self.pause(minutes)?,
            Request::Resume => self.resume(),
            // The threads of the clients know who may see what.
            Request::Unlock => {}
            Request::SetProfile(name) => {
                let known = |name: &String| self.saved.profiles.iter().any(|p| p.name == *name);
                ensure!(name.as_ref().is_none_or(known), "there is no such profile");
                self.saved.profile = name;
                self.rules_changed();
            }
            Request::SaveProfile { old, profile } => self.save_profile(old, profile)?,
            Request::DeleteProfile(name) => {
                self.saved.profiles.retain(|profile| profile.name != name);
                self.saved.rules.retain(|rule| rule.profile.as_ref() != Some(&name));
                if self.saved.profile.as_ref() == Some(&name) {
                    self.saved.profile = None;
                }
                self.rules_changed();
            }
            Request::SaveList(info) => self.save_list(info)?,
            Request::DeleteList(id) => {
                self.saved.lists.retain(|list| list.id != id);
                self.lists.remove(&id);
                self.groups.remove(&id);
                lists::remove(&self.folder, id);
                self.rules_changed();
            }
            Request::UpdateList(id) => self.update_list(id),
            Request::SaveLimit(limit) => return self.save_limit(limit).map(Reply::Rule),
            Request::DeleteLimit(id) => {
                self.saved.limits.delete(id)?;
                self.rules_changed();
            }
            Request::LiftLimit { id, lifted } => {
                self.saved.limits.lift(id, lifted)?;
                self.rules_changed();
            }
            Request::Forget(ids) => self.forget(&ids),
            Request::Restore { backup, replace } => return self.restore(*backup, replace),
        }
        Ok(Reply::Done)
    }

    fn save_rule(&mut self, mut rule: Rule) -> Result<u64> {
        if let Some(fixed) = self.fixed.iter_mut().find(|one| one.id == rule.id) {
            ensure!(fixed.origin == Origin::Factory, "this rule is part of the configuration");
            fixed.enabled = rule.enabled;
            if rule.enabled {
                self.saved.disabled.remove(&rule.id);
            } else {
                self.saved.disabled.insert(rule.id);
            }
            self.rules_changed();
            return Ok(rule.id);
        }
        rule.check()?;
        if let Some(profile) = &rule.profile {
            let known = self.saved.profiles.iter().any(|one| one.name == *profile);
            ensure!(known, "there is no profile “{profile}”");
        }
        if !matches!(rule.origin, Origin::User | Origin::Alert) {
            rule.origin = Origin::User;
        }
        // A second rule about the same would only make one of them useless.
        let same =
            self.saved.rules.iter().position(|one| {
                if rule.id == 0 { one.same_scope(&rule) } else { one.id == rule.id }
            });
        let highest = self.saved.rules.iter().map(|rule| rule.id).max();
        let id = match same {
            Some(at) => self.saved.rules[at].id,
            None => highest.map_or(FIRST_OWN_RULE, |id| (id + 1).max(FIRST_OWN_RULE)),
        };
        rule.id = id;
        if rule.created == 0 {
            rule.created = now();
        }
        match same {
            Some(at) => self.saved.rules[at] = rule,
            None => self.saved.rules.push(rule),
        }
        self.rules_changed();
        Ok(id)
    }

    fn save_profile(&mut self, old: Option<String>, mut profile: Profile) -> Result<()> {
        profile.name = profile.name.trim().to_owned();
        ensure!(!profile.name.is_empty(), "the profile needs a name");
        let taken = self.saved.profiles.iter().any(|one| one.name == profile.name);
        ensure!(!taken || old.as_ref() == Some(&profile.name), "there is already such a profile");
        // A network belongs to one profile.
        for other in &mut self.saved.profiles {
            other.networks.retain(|one| !profile.networks.iter().any(|new| new.id == one.id));
        }
        let place = old.and_then(|old| {
            let place = self.saved.profiles.iter().position(|one| one.name == old)?;
            for rule in &mut self.saved.rules {
                if rule.profile.as_ref() == Some(&old) {
                    rule.profile = Some(profile.name.clone());
                }
            }
            if self.saved.profile.as_ref() == Some(&old) {
                self.saved.profile = Some(profile.name.clone());
            }
            Some(place)
        });
        match place {
            Some(place) => self.saved.profiles[place] = profile,
            None => self.saved.profiles.push(profile),
        }
        self.rules_changed();
        Ok(())
    }

    fn restore(&mut self, backup: Backup, replace: bool) -> Result<Reply> {
        let before = Backup::of(&self.state(), now());
        let here = Present {
            rules: self.saved.rules.clone(),
            lists: self.saved.lists.clone(),
            profiles: self.saved.profiles.clone(),
            profile: self.saved.profile.clone(),
            settings: self.saved.settings.clone(),
            limits: self.saved.limits.usages().into_iter().map(|usage| usage.limit).collect(),
            dns: self.dns_settings(),
        };
        let fixed = |list: &ListInfo| self.system.lists.iter().any(|one| one.url == list.url);
        let new = backup.restore(here, replace, now(), fixed)?;
        // Nothing can fail from here on.
        let old = std::mem::replace(&mut self.saved.lists, new.lists);
        self.saved.rules = new.rules;
        self.saved.profiles = new.profiles;
        self.saved.profile = new.profile;
        self.saved.settings = new.settings;
        self.set_dns(new.dns);
        for list in &old {
            if !self.saved.lists.iter().any(|one| one.id == list.id) {
                self.lists.remove(&list.id);
                self.groups.remove(&list.id);
                lists::remove(&self.folder, list.id);
            }
        }
        let loaded =
            |list: &ListInfo| old.iter().any(|one| one.id == list.id && one.names == list.names);
        let missing = self.saved.lists.iter().filter(|list| !loaded(list)).map(|list| list.id);
        self.update_all(missing.collect());
        self.saved.limits.replace(new.limits, now(), &limits::offset);
        self.limits_changed();
        Ok(Reply::Restored(Box::new(before)))
    }

    fn save_list(&mut self, mut info: ListInfo) -> Result<()> {
        lists::check_url(&info.url)?;
        info.hours = info.hours.min(24 * 30);
        let known = self.saved.lists.iter_mut().find(|one| one.id == info.id && info.id != 0);
        let id = if let Some(known) = known {
            let other = known.url != info.url;
            // Only what the user can change.
            *known = ListInfo {
                size: known.size,
                updated: known.updated,
                problem: known.problem.clone(),
                kind: known.kind,
                allowing: known.allowing,
                skipped: known.skipped.clone(),
                ..info
            };
            let (id, names) = (known.id, known.names);
            if let Some(list) = self.lists.get_mut(&id) {
                list.set_names(names);
            }
            if !other {
                self.rules_changed();
                return Ok(());
            }
            id
        } else {
            let twice = self.saved.lists.iter().any(|one| one.url == info.url);
            ensure!(!twice, "this list is there already");
            info.id = self.saved.lists.iter().map(|list| list.id).max().unwrap_or(0) + 1;
            (info.size, info.updated, info.problem) = (0, 0, None);
            (info.allowing, info.skipped) = (0, BTreeMap::new());
            let id = info.id;
            self.saved.lists.push(info);
            id
        };
        self.update_list(id);
        self.rules_changed();
        Ok(())
    }

    fn update_list(&mut self, id: u64) {
        self.update_all(vec![id]);
    }

    /// One after the other.
    fn update_all(&mut self, mut ids: Vec<u64>) {
        ids.retain(|id| !self.updating.contains(id));
        let infos = self.saved.lists.iter().filter(|list| ids.contains(&list.id));
        let infos: Vec<ListInfo> = infos.cloned().collect();
        if infos.is_empty() {
            return;
        }
        self.updating.extend(infos.iter().map(|list| list.id));
        let (folder, handle) = (self.folder.clone(), self.handle());
        std::thread::spawn(move || {
            for info in infos {
                let result =
                    lists::download(&folder, &info).map_err(|problem| format!("{problem:#}"));
                handle.send(Command::List(Box::new(info), result));
            }
        });
    }

    fn list_loaded(&mut self, then: &ListInfo, result: Result<Option<Content>, String>) {
        let id = then.id;
        self.updating.remove(&id);
        let Some(info) = self.saved.lists.iter_mut().find(|one| one.id == id) else {
            // Deleted in the meantime.
            return lists::remove(&self.folder, id);
        };
        if (&info.url, info.kind) != (&then.url, then.kind) {
            // Another one has its number or its address is another, so this is not for it.
            lists::remove(&self.folder, id);
            return self.update_list(id);
        }
        info.updated = now();
        match result {
            Ok(content) => {
                info.problem = None;
                if let Some(content) = content {
                    self.take_list(id, content);
                    self.rules_changed();
                } else {
                    self.save();
                    self.tell_state();
                }
            }
            Err(problem) => {
                info.problem = Some(problem);
                self.save();
                self.tell_state();
            }
        }
    }

    fn take_list(&mut self, id: u64, content: Content) {
        let Some(info) = self.saved.lists.iter_mut().find(|one| one.id == id) else { return };
        match content {
            Content::Blocklist(mut list) => {
                // They may have changed while it was downloaded.
                list.set_names(info.names);
                info.size = list.len();
                self.lists.insert(id, list);
            }
            Content::Rules(group) => {
                *info = info.clone().with_group(&group);
                self.groups.insert(id, Arc::new(group));
            }
        }
    }

    /// On a thread of its own, as there can be very many.
    fn group_rules(&self, id: u64, reply: Sender<Reply>) {
        let known = self.saved.lists.iter().any(|one| one.id == id && one.kind == ListKind::Rules);
        let group = self.groups.get(&id).cloned();
        std::thread::spawn(move || {
            let rules = || group.map_or_else(Vec::new, |group| group.rules().cloned().collect());
            let _ = reply.send(if known {
                Reply::Rules(rules())
            } else {
                Reply::Error(format!("there is no group {id}"))
            });
        });
    }

    fn forget(&mut self, ids: &[u64]) {
        for id in ids {
            if let Some(entry) = self.entries.remove(id) {
                self.keys.remove(&key(&entry));
            }
            self.changed.remove(id);
            self.unsaved.remove(id);
            self.moving.remove(id);
        }
        let gone: HashSet<u64> = ids.iter().copied().collect();
        self.minutes.retain(|(_, id), _| !gone.contains(id));
        for active in self.flows.values_mut() {
            if active.entry.is_some_and(|id| gone.contains(&id)) {
                active.entry = None;
            }
        }
        self.log.forget(ids);
        let _ = self.history.send(Task::Forget(ids.to_vec()));
        self.tell(&Event::Forgotten(ids.to_vec()));
    }

    fn traffic(&self, period: Period, reply: Sender<Reply>) {
        let exact = self.exact.front().is_none_or(|(first, _)| period.from >= *first)
            || period.from >= now() - EXACT as i64;
        if period.step < 60 && exact {
            let mut adding = Adding::new(&period);
            for (time, entries) in &self.exact {
                for (entry, sent, received) in entries {
                    adding.add(*time, *entry, *sent, *received);
                }
            }
            let _ = reply.send(Reply::Traffic(adding.done()));
            return;
        }
        let recent = self.minutes.clone();
        let _ = self.history.send(Task::Traffic { period, recent, reply });
    }

    // ── Every second ─────────────────────────────────────────

    fn tick(&mut self) {
        self.check_pause();
        let time = now();
        let (up, down) = self.count(time);
        self.saved.count(time, Counts { sent: up, received: down, ..Counts::default() });
        let mut entries: Vec<Entry> = Vec::new();
        for id in std::mem::take(&mut self.changed) {
            entries.extend(self.entries.get(&id).cloned());
        }
        if !self.watchers.is_empty() {
            let limits = self.saved.limits.used();
            self.tell(&Event::Tick { up, down, entries, day: self.saved.day(), limits });
        }
        let lines = self.log.changes();
        if !lines.is_empty() {
            self.watchers.retain(|watcher| {
                !watcher.log || watcher.events.try_send(Event::Log(lines.clone())).is_ok()
            });
        }
        self.tick_limits(time);
        let over: Vec<u64> = self
            .pending
            .values()
            .filter(|one| one.alert.expires <= time)
            .map(|one| one.alert.id)
            .collect();
        // Nobody is left to answer them?
        let alone = !self.watchers.iter().any(|watcher| watcher.alerts);
        let over = if alone { self.pending.keys().copied().collect() } else { over };
        for id in over {
            self.end_alert(id, self.saved.settings.alert_default != Action::Deny, false);
        }
        self.end_rules(time);
        self.tell_notice(time);
        if time % 5 == 0 {
            self.check_network();
            self.nameless.retain(|_, since| since.elapsed() < Duration::from_secs(600));
            self.severed.retain(|_, since| since.elapsed() < Duration::from_secs(3600));
        }
        if time - self.saved_at >= 60 || time < self.saved_at {
            self.save_history();
            self.save();
            self.update_lists(time);
        }
    }

    fn end_rules(&mut self, time: i64) {
        let before = self.saved.rules.len();
        self.saved.rules.retain(|rule| match &rule.lifetime {
            Lifetime::Until(end) => *end > time,
            Lifetime::Process { pid, started } => process::started(*pid) == Some(*started),
            _ => true,
        });
        if self.saved.rules.len() != before {
            self.rules_changed();
        }
    }

    fn update_lists(&mut self, time: i64) {
        let due = |info: &&ListInfo| {
            // After a failure, such as without a network, sooner.
            let hours = if info.problem.is_some() { 1 } else { i64::from(info.hours) };
            // 0: never by itself.
            info.enabled && info.hours > 0 && time - info.updated >= hours * 3600
        };
        let due: Vec<u64> = self.saved.lists.iter().filter(due).map(|info| info.id).collect();
        for id in due {
            self.update_list(id);
        }
    }

    fn check_network(&mut self) {
        let Some(network) = network::current() else { return };
        if self.network.as_ref() == Some(&network) {
            return;
        }
        let moved = self.network.as_ref().is_none_or(|before| before.id != network.id);
        self.network = Some(network.clone());
        self.saved.network = Some(network.clone());
        if moved {
            let mut profiles = self.saved.profiles.iter();
            let profile = profiles.find(|one| one.networks.iter().any(|n| n.id == network.id));
            if let Some(profile) = profile.map(|profile| profile.name.clone()) {
                self.saved.profile = Some(profile);
                return self.rules_changed();
            }
        }
        self.tell_state();
    }

    /// Traffic since the last second. Returns the sums.
    fn count(&mut self, time: i64) -> (u64, u64) {
        let counted = self.kernel.as_ref().map(Kernel::traffic).unwrap_or_default();
        let mut moved: HashMap<u64, (u64, u64)> = HashMap::new();
        let mut over = Vec::new();
        for (flow, sent, received) in counted {
            if !self.flows.contains_key(&flow) {
                let Some(active) = self.stranger(&flow) else { continue };
                if self.outlived_pause(&active) {
                    over.push((flow, Direction::Out));
                }
                self.flows.insert(flow, active);
            }
            let Some(active) = self.flows.get_mut(&flow) else { continue };
            // Less than before: the kernel had forgotten it.
            let since = |now: u64, before: u64| if now < before { now } else { now - before };
            let (up, down) = (since(sent, active.sent), since(received, active.received));
            (active.sent, active.received) = (sent, received);
            if up == 0 && down == 0 {
                continue;
            }
            active.moved = Instant::now();
            // Also what nobody is known for, and after its history was deleted.
            let app = active.connection.as_ref().map(|connection| connection.app.as_str());
            self.saved.limits.add(app, flow.remote, up + down);
            if let Some(entry) = active.entry {
                let sum = moved.entry(entry).or_default();
                sum.0 += up;
                sum.1 += down;
            }
        }
        if !over.is_empty() {
            self.sever(over);
        }
        let kernel = self.kernel.as_ref();
        self.flows.retain(|flow, active| {
            let keep = active.moved.elapsed() < QUIET;
            if !keep && let Some(kernel) = kernel {
                kernel.forget(flow);
            }
            keep
        });
        let quiet: Vec<u64> =
            self.moving.iter().filter(|id| !moved.contains_key(id)).copied().collect();
        for id in quiet {
            if let Some(entry) = self.entries.get_mut(&id) {
                (entry.up, entry.down) = (0, 0);
            }
            self.changed.insert(id);
        }
        let mut sum = (0, 0);
        let mut exact = Vec::with_capacity(moved.len());
        for (id, (up, down)) in &moved {
            let Some(entry) = self.entries.get_mut(id) else { continue };
            (entry.up, entry.down) = (*up, *down);
            entry.sent += up;
            entry.received += down;
            entry.last = time;
            sum = (sum.0 + up, sum.1 + down);
            exact.push((*id, *up, *down));
            let minute = self.minutes.entry((time / 60 * 60, *id)).or_default();
            minute.0 += up;
            minute.1 += down;
            self.changed.insert(*id);
            self.unsaved.insert(*id);
        }
        self.moving = moved.into_keys().collect();
        self.exact.push_back((time, exact));
        while self.exact.len() > EXACT {
            self.exact.pop_front();
        }
        sum
    }

    /// A connection from before this service, or one that was quiet for long.
    fn stranger(&mut self, flow: &Flow) -> Option<Active> {
        // Others are counted when they go through the queue. What stays inside of a
        // container, or comes out of it again in another form, would count twice.
        if !flow.host || zone(flow.remote) == Zone::Loopback {
            return None;
        }
        let mut active = Active {
            entry: None,
            connection: None,
            sent: 0,
            received: 0,
            moved: Instant::now(),
            decided: None,
            once: false,
            lifted: false,
        };
        let (process, direction) = if let Some(process) = self.owner(flow) {
            (process, Direction::Out)
        } else {
            let Some(found) = self.processes.socket(flow.protocol, flow.local_port) else {
                return Some(active);
            };
            let direction = if found.listens { Direction::In } else { Direction::Out };
            let process = match found.owner {
                Some(owner) => self.processes.get(&owner, || None),
                None => kernel_process(),
            };
            (process, direction)
        };
        let host = self.names.of(flow.remote).map(str::to_owned);
        let connection = connection(&process, flow, direction, host);
        let id = self.entry(&process, &connection);
        active.entry = Some(id);
        active.lifted = self
            .entries
            .get(&id)
            .is_some_and(|entry| entry.last_paused > 0 && entry.last_paused == entry.last_allowed);
        active.connection = Some(connection);
        Some(active)
    }

    fn save(&self) {
        let result = serde_json::to_vec_pretty(&self.saved)
            .map_err(Into::into)
            .and_then(|text| store::write_file(&store::file(&self.folder), &text));
        if let Err(problem) = result {
            eprintln!("save: {problem:#}");
        }
    }

    fn save_history(&mut self) {
        let time = now();
        self.saved_at = time;
        let unsaved = std::mem::take(&mut self.unsaved);
        let entries = unsaved.iter().filter_map(|id| self.entries.get(id).cloned()).collect();
        let minutes = std::mem::take(&mut self.minutes);
        let _ = self.history.send(Task::Save { entries, minutes });
        self.save_apps();
        if time - self.cleaned_at >= 3600 || time < self.cleaned_at {
            self.cleaned_at = time;
            let keep_days = self.saved.settings.keep_days.max(1);
            let _ = self.history.send(Task::Clean { now: time, keep_days });
            self.forget_oldest(time - i64::from(keep_days) * 86400);
        }
    }

    fn forget_oldest(&mut self, oldest: i64) {
        let mut times: Vec<(i64, u64)> =
            self.entries.values().map(|entry| (entry.last, entry.id)).collect();
        times.sort_unstable();
        let most = times.len().saturating_sub(MOST_ENTRIES);
        let old: Vec<u64> = times
            .iter()
            .enumerate()
            .filter(|(at, (last, _))| *at < most || *last < oldest)
            .map(|(_, (_, id))| *id)
            .collect();
        if !old.is_empty() {
            self.forget(&old);
        }
    }
}

fn open_queue() -> Result<Queue> {
    let mut queue = Queue::open().context("open the netfilter queue")?;
    queue.bind(firewall::QUEUE).context("bind the netfilter queue")?;
    queue.set_recv_uid_gid(firewall::QUEUE, true)?;
    queue.set_recv_gso(firewall::QUEUE, true)?;
    // If there are too many, they go through without a question.
    queue.set_fail_open(firewall::QUEUE, true)?;
    queue.set_queue_max_len(firewall::QUEUE, 4096)?;
    // Enough for the headers.
    queue.set_copy_range(firewall::QUEUE, 256)?;
    queue.set_nonblocking(true);
    Ok(queue)
}

fn plain(app: App, user: u32) -> Process {
    let identity = Identity { app, process: String::new(), via: None };
    Process { pid: 0, user, path: String::new(), started: 0, identity }
}

fn kernel_process() -> Process {
    plain(App::kernel(), 0)
}

fn container(interface: &str) -> Process {
    // `waydroid0`, `docker0`, `virbr0`: the names of bridges say what is behind them.
    let name = match interface.trim_end_matches(|c: char| c.is_ascii_digit()) {
        "virbr" | "vnet" => "virtual-machines",
        "" => "unknown",
        name if !name.contains('-') => name,
        _ => interface,
    };
    plain(App::container(name), 0)
}

fn interface(index: u32) -> String {
    let mut name = [0u8; libc::IF_NAMESIZE];
    // SAFETY: the buffer has the size that the function asks for.
    let found = unsafe { libc::if_indextoname(index, name.as_mut_ptr().cast()) };
    if found.is_null() {
        return String::new();
    }
    name.iter().take_while(|byte| **byte != 0).map(|byte| char::from(*byte)).collect()
}

fn connection(
    process: &Process,
    flow: &Flow,
    direction: Direction,
    host: Option<String>,
) -> Connection {
    Connection {
        app: process.identity.app.id.clone(),
        process: process.identity.process.clone(),
        pid: process.pid,
        user: process.user,
        direction,
        host,
        address: flow.remote,
        port: if direction == Direction::Out { flow.remote_port } else { flow.local_port },
        protocol: Protocol::from_number(flow.protocol),
    }
}

fn entry_connection(entry: &Entry) -> Connection {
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

#[cfg(test)]
mod pause_tests;
