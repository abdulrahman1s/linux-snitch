//! Finds answers: in the memory, at the first server, at the second, or in the network.

use crate::cache::{self, Cache, Found, Key};
use crate::log::{From, Log};
use crate::network::{self, Network};
use crate::tls::Tls;
use crate::upstream::Upstream;
use crate::wire::{self, Answer, NOERROR, NXDOMAIN, Query, REFUSED, SERVFAIL};
use anyhow::{Context, Result};
use snitch_core::dns::{Choice, DnsSettings, DnsStatus, DnsTest, system};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::{broadcast, mpsc, watch};
use tokio::time::timeout;

/// How long the first server has before the second is asked, too. The faster answer counts.
const PATIENCE: Duration = Duration::from_secs(1);
/// How long a program waits before it gets an old answer, as RFC 8767 suggests.
const STALE_AFTER: Duration = Duration::from_millis(1800);
/// The same while no server works anyway.
const STALE_DOWN: Duration = Duration::from_millis(200);

/// An answer, or the code of a failure.
type Outcome = Result<(Arc<Answer>, From), u16>;
type Waiting = watch::Receiver<Option<Outcome>>;
pub type Names = (String, Vec<IpAddr>);

struct State {
    settings: DnsSettings,
    servers: Vec<Arc<Upstream>>,
    tls: Arc<Tls>,
    cache: Cache,
    /// Questions that are on their way.
    running: HashMap<Key, Waiting>,
    network: Network,
    /// In seconds since 1970.
    paused: Option<i64>,
    questions: u64,
    cached: u64,
    /// What programs waited together.
    waited: Duration,
    /// Answers from before a change are not kept.
    generation: u64,
}

pub struct Resolver {
    state: Mutex<State>,
    pub log: Arc<Log>,
    pub names: broadcast::Sender<Names>,
}

fn now() -> i64 {
    let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    since.map_or(0, |since| since.as_secs() as i64)
}

fn upstreams(settings: &DnsSettings, tls: &Arc<Tls>, log: &Arc<Log>) -> Vec<Arc<Upstream>> {
    let servers = settings.servers.iter().filter_map(|choice| choice.resolve().ok()).zip(1..);
    servers
        .map(|(server, place)| Arc::new(Upstream::new(server, place, tls.clone(), log.clone())))
        .collect()
}

/// Takes the question off the list, also if its task did not come to an end.
struct Running {
    resolver: Arc<Resolver>,
    key: Key,
    own: Waiting,
}

impl Drop for Running {
    fn drop(&mut self) {
        let running = &mut self.resolver.state().running;
        // After a change it can be that of a newer question.
        if running.get(&self.key).is_some_and(|other| other.same_channel(&self.own)) {
            running.remove(&self.key);
        }
    }
}

impl Resolver {
    pub fn new(mut settings: DnsSettings) -> Result<Arc<Self>> {
        settings.check()?;
        let (tls, log) = (Arc::new(Tls::new()?), Arc::new(Log::new()));
        let state = State {
            servers: upstreams(&settings, &tls, &log),
            settings,
            tls,
            cache: Cache::default(),
            running: HashMap::new(),
            network: Network::now(),
            paused: None,
            questions: 0,
            cached: 0,
            waited: Duration::ZERO,
            generation: 0,
        };
        Ok(Arc::new(Self { state: Mutex::new(state), log, names: broadcast::channel(1024).0 }))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn is_on(&self) -> bool {
        self.state().settings.on
    }

    /// Other servers, at once and without losing a question.
    pub fn set(self: &Arc<Self>, mut settings: DnsSettings) -> Result<()> {
        settings.check()?;
        let mut state = self.state();
        if state.settings.servers != settings.servers {
            // The system may trust others since.
            state.tls = Arc::new(Tls::new()?);
            state.servers = upstreams(&settings, &state.tls, &self.log);
            // Another provider may filter other names.
            state.forget();
        } else if state.settings.local != settings.local {
            state.forget();
        }
        state.settings = settings;
        drop(state);
        self.warm();
        Ok(())
    }

    pub fn flush(&self) {
        self.state().forget();
    }

    /// Asks only the network for some minutes. 0 ends it.
    pub fn pause(&self, minutes: u32) {
        let mut state = self.state();
        state.paused = (minutes > 0).then(|| now() + i64::from(minutes) * 60);
        // A login page answers with its own address for everything.
        state.forget();
    }

    /// Another network, or another address in it.
    pub async fn moved(self: &Arc<Self>) {
        let network = Network::now();
        let servers = {
            let mut state = self.state();
            if state.network != network {
                state.network = network;
                // The printer may be someone else's now.
                state.forget();
            }
            state.servers.clone()
        };
        for server in servers {
            server.reset().await;
        }
        self.warm();
    }

    /// Looks at the files again: some are written a while after the network changed.
    pub fn refresh_network(&self) -> Network {
        let network = Network::now();
        let mut state = self.state();
        if state.network != network {
            state.network = network.clone();
            state.forget();
        }
        network
    }

    /// The first server should be ready when the next question comes.
    pub fn warm(self: &Arc<Self>) {
        // Nobody hears of us before someone wants that, also not during a test.
        if !self.is_on() {
            return;
        }
        let server = self.state().servers.iter().find(|server| !server.is_down()).cloned();
        if let Some(server) = server.filter(|server| !server.is_warm()) {
            tokio::spawn(async move { server.warm().await });
        }
    }

    pub fn status(&self) -> DnsStatus {
        let mut state = self.state();
        DnsStatus {
            running: true,
            connected: system::is_connected(),
            manager: system::manager(),
            servers: state.servers.iter().map(|server| server.status()).collect(),
            questions: state.questions,
            cached: state.cached,
            average: state.waited.as_secs_f64() * 1000.0 / state.questions.max(1) as f64,
            kept: state.cache.len(),
            paused: state.is_paused().then_some(state.paused).flatten(),
            log: self.log.until(),
            network: state.network.servers.iter().map(ToString::to_string).collect(),
        }
    }

    /// A reply at once, if that needs no server.
    pub fn quick(self: &Arc<Self>, query: &Query, room: usize) -> Option<Vec<u8>> {
        let started = Instant::now();
        if let Some((code, addresses)) = own_answer(query) {
            let took = started.elapsed();
            self.count(took, false);
            self.log.answered(&query.question, From::Local, took, wire::code_text(code));
            return Some(query.say(code, &addresses));
        }
        let key = Key::of(query);
        let mut state = self.state();
        let Found::Fresh { answer, age, renew } = state.cache.get(&key, cache::now()) else {
            return None;
        };
        drop(state);
        if renew {
            self.start(&key);
        } else {
            self.warm();
        }
        let reply = query.reply(&answer, age, false, room);
        self.tell(&key, &answer);
        let (result, took) = (wire::code_text(answer.code), started.elapsed());
        self.count(took, true);
        self.log.answered(&query.question, From::Cache, took, result);
        Some(reply)
    }

    pub async fn answer(self: &Arc<Self>, query: &Query, room: usize) -> Vec<u8> {
        if let Some(reply) = self.quick(query, room) {
            return reply;
        }
        let started = Instant::now();
        let key = Key::of(query);
        let (stale, down) = {
            let mut state = self.state();
            let found = state.cache.get(&key, cache::now());
            let down = state.servers.iter().all(|server| server.is_down());
            (if let Found::Stale(answer) = found { Some(answer) } else { None }, down)
        };
        let mut waiting = self.start(&key);
        let ready = waiting.wait_for(Option::is_some);
        let outcome = if stale.is_some() {
            timeout(if down { STALE_DOWN } else { STALE_AFTER }, ready).await.ok()
        } else {
            Some(ready.await)
        };
        let outcome = match outcome {
            // `Err`: its task has ended without one.
            Some(result) => {
                result.ok().and_then(|outcome| outcome.clone()).unwrap_or(Err(SERVFAIL))
            }
            None => Err(SERVFAIL),
        };
        let (reply, from, result) = match (outcome, stale) {
            (Ok((answer, from)), _) => {
                let result = wire::code_text(answer.code);
                (query.reply(&answer, 0, false, room), from, result)
            }
            (Err(SERVFAIL), Some(answer)) => {
                self.tell(&key, &answer);
                let result = format!("{} (old)", wire::code_text(answer.code));
                (query.reply(&answer, 0, true, room), From::Stale, result)
            }
            (Err(code), _) => {
                let explain = (code == SERVFAIL).then_some(wire::EXPLAIN_UNREACHABLE);
                (query.fail(code, explain), From::Local, wire::code_text(code))
            }
        };
        let took = started.elapsed();
        self.count(took, from == From::Stale);
        self.log.answered(&query.question, from, took, result);
        reply
    }

    fn count(&self, took: Duration, cached: bool) {
        let mut state = self.state();
        state.questions += 1;
        state.cached += u64::from(cached);
        state.waited += took;
    }

    /// Before the program knows the address, so that its connection has a name from the start.
    fn tell(&self, key: &Key, answer: &Answer) {
        if !answer.addresses.is_empty() {
            let _ = self.names.send((key.question.text(), answer.addresses.clone()));
        }
    }

    /// Asks, or joins whoever asks the same already.
    fn start(self: &Arc<Self>, key: &Key) -> Waiting {
        let mut state = self.state();
        if let Some(waiting) = state.running.get(key) {
            return waiting.clone();
        }
        let (done, waiting) = watch::channel(None);
        state.running.insert(key.clone(), waiting.clone());
        let generation = state.generation;
        drop(state);
        let running = Running { resolver: self.clone(), key: key.clone(), own: waiting.clone() };
        tokio::spawn(async move {
            let Running { resolver, key, .. } = &running;
            let outcome = resolver.look_up(key).await;
            if let Ok((answer, _)) = &outcome {
                resolver.tell(key, answer);
                let mut state = resolver.state();
                if state.generation == generation {
                    state.cache.put(key.clone(), answer.clone(), cache::now());
                }
            }
            drop(running);
            let _ = done.send(Some(outcome));
        });
        waiting
    }

    async fn look_up(&self, key: &Key) -> Outcome {
        let (servers, network) = {
            let mut state = self.state();
            let network = if state.is_paused() {
                Some(state.network.all())
            } else {
                state.network.of(&key.question, &state.settings.local)
            };
            (state.servers.clone(), network)
        };
        if let Some(network) = network {
            return match network::ask(&network, &key.question, key.signatures).await {
                Ok(answer) => Ok((Arc::new(answer), From::Network)),
                // Only the network could have known it.
                Err(_) if network.is_empty() => Err(NXDOMAIN),
                Err(_) => Err(SERVFAIL),
            };
        }
        // One that does not work only if all do not.
        let (down, mut order): (Vec<_>, Vec<_>) =
            servers.into_iter().partition(|server| server.is_down());
        order.extend(down);
        let (send, mut answers) = mpsc::unbounded_channel();
        let mut order = order.into_iter().peekable();
        let mut open = 0;
        let mut refused = None;
        loop {
            if let Some(server) = order.next() {
                let (send, key) = (send.clone(), key.clone());
                open += 1;
                // Goes on if the other is faster: then it is known whether it works.
                tokio::spawn(async move {
                    let pad = server.server.protocol.encrypted();
                    let query = wire::question(&key.question, key.signatures, key.unchecked, pad);
                    let result = server.ask(&query, &key.question).await;
                    let from = From::Server(server.place, server.server.protocol);
                    let _ = send.send(result.map(|answer| (Arc::new(answer), from)));
                });
            } else if open == 0 {
                return refused.ok_or(SERVFAIL);
            }
            loop {
                let next = answers.recv();
                let result = if order.peek().is_some() {
                    let Ok(result) = timeout(PATIENCE, next).await else { break };
                    result
                } else {
                    next.await
                };
                match result {
                    // It does not want this name, which says nothing about others: the
                    // next one may.
                    Some(Ok(found)) if found.0.code == REFUSED => {
                        refused = Some(found);
                        open -= 1;
                    }
                    Some(Ok(found)) => return Ok(found),
                    _ => open -= 1,
                }
                if open == 0 || order.peek().is_some() {
                    break;
                }
            }
        }
    }

    /// Asks a server that is maybe not in use, with a connection of its own.
    pub async fn test(&self, choice: &Choice) -> DnsTest {
        let mut test = DnsTest::default();
        let server = match choice.resolve() {
            Ok(server) => server,
            Err(problem) => {
                test.problem = Some(format!("{problem:#}"));
                return test;
            }
        };
        test.server = server.to_string();
        let result = async {
            let question = wire::Question::new("example.com", wire::A).context("no name")?;
            let query = wire::question(&question, false, false, server.protocol.encrypted());
            // New settings remember no connection from before.
            let tls = Arc::new(Tls::new()?);
            let upstream = Arc::new(Upstream::new(server, 0, tls, Arc::new(Log::default())));
            let mut times = [0.0; 6];
            for time in &mut times {
                let started = Instant::now();
                let answer = upstream.ask(&query, &question).await?;
                anyhow::ensure!(
                    answer.code == NOERROR && !answer.addresses.is_empty(),
                    "it does not know example.com ({})",
                    wire::code_text(answer.code)
                );
                *time = started.elapsed().as_secs_f64() * 1000.0;
            }
            let [cold, warm @ ..] = &mut times;
            test.cold = *cold;
            // The one in the middle, as a single slow one says little.
            warm.sort_by(f64::total_cmp);
            test.warm = warm[warm.len() / 2];
            anyhow::Ok(())
        };
        if let Err(problem) = result.await {
            test.problem = Some(format!("{problem:#}"));
        }
        test
    }
}

impl State {
    fn is_paused(&mut self) -> bool {
        if self.paused.is_some_and(|end| end <= now()) {
            self.paused = None;
            self.forget();
        }
        self.paused.is_some()
    }

    fn forget(&mut self) {
        self.cache.clear();
        self.generation += 1;
        // Who waits for one of these still gets it, but nobody joins it any more.
        self.running.clear();
    }
}

impl Key {
    pub fn of(query: &Query) -> Self {
        Self {
            question: query.question.clone(),
            signatures: query.signatures,
            unchecked: query.unchecked(),
        }
    }
}

/// Names with a fixed meaning, which no server has to hear of (RFC 6761 and 7686).
fn own_answer(query: &Query) -> Option<(u16, Vec<IpAddr>)> {
    let last = query.question.labels().last()?;
    match last {
        b"localhost" => {
            Some((NOERROR, vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()]))
        }
        b"onion" | b"invalid" => Some((NXDOMAIN, Vec::new())),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{A, Question, tests as make};
    use snitch_core::dns::Health;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use tokio::net::UdpSocket;

    /// A server of this test, which answers each name with its own number.
    struct Fake {
        address: SocketAddr,
        asked: Arc<AtomicU32>,
        silent: Arc<AtomicBool>,
    }

    impl Fake {
        async fn start(number: u8, ttl: u32, slow: u64) -> Self {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let fake = Self {
                address: socket.local_addr().unwrap(),
                asked: Arc::default(),
                silent: Arc::default(),
            };
            let (asked, silent) = (fake.asked.clone(), fake.silent.clone());
            tokio::spawn(async move {
                let mut buffer = [0; 2000];
                while let Ok((length, sender)) = socket.recv_from(&mut buffer).await {
                    asked.fetch_add(1, Ordering::SeqCst);
                    if !silent.load(Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(slow)).await;
                        let record = make::record(A, ttl, &[10, 0, 0, number]);
                        // 0 wants nobody.
                        let answer = match number {
                            0 => make::answer(&buffer[..length], REFUSED, [&[], &[], &[]]),
                            _ => make::answer(&buffer[..length], 0, [&[record], &[], &[]]),
                        };
                        socket.send_to(&answer, sender).await.unwrap();
                    }
                }
            });
            fake
        }
        fn asked(&self) -> u32 {
            self.asked.load(Ordering::SeqCst)
        }
        fn silence(&self, silent: bool) {
            self.silent.store(silent, Ordering::SeqCst);
        }
    }

    fn settings(servers: &[&Fake]) -> DnsSettings {
        let server = |fake: &&Fake| Choice::custom(&format!("udp://{}", fake.address));
        DnsSettings {
            on: true,
            servers: servers.iter().map(server).collect(),
            local: vec!["home.example".into()],
        }
    }

    fn resolver(servers: &[&Fake]) -> Arc<Resolver> {
        Resolver::new(settings(servers)).unwrap()
    }

    /// The number of the server that answered, or the code.
    async fn ask(resolver: &Arc<Resolver>, name: &str) -> Result<u8, u16> {
        let question = Question::new(name, A).unwrap();
        let query = Query::read(&wire::question(&question, false, false, false)).unwrap();
        let reply = resolver.answer(&query, 4096).await;
        let answer = Answer::read(&reply, &question).unwrap();
        match answer.addresses.first() {
            Some(IpAddr::V4(address)) => Ok(address.octets()[3]),
            _ => Err(answer.code),
        }
    }

    #[tokio::test]
    async fn the_second_helps_until_the_first_is_back() {
        let (first, second) = (Fake::start(1, 60, 0).await, Fake::start(2, 60, 0).await);
        let resolver = resolver(&[&first, &second]);
        assert_eq!(ask(&resolver, "a.example").await, Ok(1));
        assert_eq!((first.asked(), second.asked()), (1, 0));
        first.silence(true);
        let started = Instant::now();
        assert_eq!(ask(&resolver, "b.example").await, Ok(2));
        assert!(started.elapsed() < Duration::from_millis(1500));
        // The first fails for good a moment later. Then nobody waits for it any more.
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(resolver.status().servers[0].health, Health::Down);
        let started = Instant::now();
        assert_eq!(ask(&resolver, "c.example").await, Ok(2));
        assert!(started.elapsed() < Duration::from_millis(500));
        first.silence(false);
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert_eq!(ask(&resolver, "d.example").await, Ok(1));
        assert_eq!(resolver.status().servers[0].health, Health::Active);
    }

    #[tokio::test]
    async fn refusing_a_name_is_an_answer() {
        let (first, second) = (Fake::start(0, 60, 0).await, Fake::start(2, 60, 0).await);
        let both = resolver(&[&first, &second]);
        for name in ["a.example", "b.example", "c.example"] {
            assert_eq!(ask(&both, name).await, Ok(2));
        }
        assert_eq!(both.status().servers[0].health, Health::Active);
        assert_eq!(ask(&resolver(&[&first]), "a.example").await, Err(REFUSED));
    }

    #[tokio::test]
    async fn equal_questions_are_one() {
        let server = Fake::start(1, 60, 50).await;
        let resolver = resolver(&[&server]);
        let all = (0..50).map(|_| ask(&resolver, "Example.com"));
        let mut tasks = Vec::new();
        for task in all {
            tasks.push(Box::pin(task));
        }
        for answer in join(tasks).await {
            assert_eq!(answer, Ok(1));
        }
        assert_eq!(server.asked(), 1);
        assert_eq!(ask(&resolver, "example.COM").await, Ok(1));
        let status = resolver.status();
        assert_eq!((server.asked(), status.questions, status.cached), (1, 51, 1));
    }

    async fn join<F: Future<Output = T> + Unpin, T>(mut tasks: Vec<F>) -> Vec<T> {
        let mut done: Vec<Option<T>> = tasks.iter().map(|_| None).collect();
        std::future::poll_fn(|context| {
            for (task, done) in tasks.iter_mut().zip(&mut done).filter(|(_, done)| done.is_none()) {
                if let std::task::Poll::Ready(value) = std::pin::Pin::new(task).poll(context) {
                    *done = Some(value);
                }
            }
            if done.iter().all(Option::is_some) {
                std::task::Poll::Ready(())
            } else {
                std::task::Poll::Pending
            }
        })
        .await;
        done.into_iter().flatten().collect()
    }

    #[tokio::test]
    async fn an_old_answer_is_better_than_none() {
        let server = Fake::start(1, 1, 0).await;
        let resolver = resolver(&[&server]);
        assert_eq!(ask(&resolver, "a.example").await, Ok(1));
        server.silence(true);
        tokio::time::sleep(Duration::from_millis(2100)).await;
        let started = Instant::now();
        assert_eq!(ask(&resolver, "a.example").await, Ok(1));
        assert!(started.elapsed() > Duration::from_secs(1));
        // Of this one nobody knows anything, and it is not asked anywhere else.
        assert_eq!(ask(&resolver, "new.example").await, Err(SERVFAIL));
    }

    #[tokio::test]
    async fn names_that_are_not_asked_outside() {
        let server = Fake::start(1, 60, 0).await;
        let resolver = resolver(&[&server]);
        // This network has no server.
        resolver.state().network = Network::default();
        assert_eq!(ask(&resolver, "a.localhost").await, Ok(1));
        assert_eq!(ask(&resolver, "a.onion").await, Err(NXDOMAIN));
        assert_eq!(ask(&resolver, "printer.local").await, Err(NXDOMAIN));
        assert_eq!(ask(&resolver, "pc.home.example").await, Err(NXDOMAIN));
        resolver.pause(5);
        assert!(resolver.status().paused.is_some());
        assert_eq!(ask(&resolver, "example.com").await, Err(NXDOMAIN));
        resolver.pause(0);
        assert_eq!(server.asked(), 0);
        assert_eq!(ask(&resolver, "example.com").await, Ok(1));
    }

    #[tokio::test]
    async fn another_server_at_once() {
        let (one, two) = (Fake::start(1, 60, 200).await, Fake::start(2, 60, 0).await);
        let resolver = resolver(&[&one]);
        // On its way while the server changes: answered, but not kept.
        let before = tokio::spawn({
            let resolver = resolver.clone();
            async move { ask(&resolver, "a.example").await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        resolver.set(settings(&[&two])).unwrap();
        assert_eq!(ask(&resolver, "a.example").await, Ok(2));
        assert_eq!(before.await.unwrap(), Ok(1));
        assert_eq!(ask(&resolver, "a.example").await, Ok(2));
        assert_eq!((one.asked(), two.asked()), (1, 1));
        let wrong = DnsSettings { servers: vec![Choice::custom("nonsense")], ..settings(&[&two]) };
        assert!(resolver.set(wrong).is_err());
        assert_eq!(ask(&resolver, "a.example").await, Ok(2));
    }
}
