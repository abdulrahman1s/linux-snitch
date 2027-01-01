//! One server: its connection, whether it works, and how well.

use crate::link::{self, Link};
use crate::log::{Log, milliseconds};
use crate::network;
use crate::tls::Tls;
use crate::wire::{self, Answer, Question};
use anyhow::{Result, bail};
use snitch_core::dns::{Health, Server, ServerStatus};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::time::timeout;

const CONNECT: Duration = Duration::from_secs(4);
const ANSWER: Duration = Duration::from_secs(4);
/// Shorter for a connection from before: it may have died without a word, as after a
/// sleep of the computer.
const OLD_ANSWER: Duration = Duration::from_millis(2500);
/// Seconds after an answer in which the server counts as active.
const ACTIVE: i64 = 30;
/// Times between tries to reach it again, in seconds.
const TRIES: [u64; 5] = [3, 5, 10, 20, 30];

#[derive(Default)]
struct Numbers {
    asked: u64,
    answered: u64,
    reused: u64,
    milliseconds: f64,
    last: i64,
    problem: Option<String>,
    /// In a row.
    failures: u32,
    down: bool,
    /// Someone tries whether it is back.
    watched: bool,
    address: Option<SocketAddr>,
}

pub struct Upstream {
    pub server: Server,
    /// From 1.
    pub place: usize,
    tls: Arc<Tls>,
    log: Arc<Log>,
    /// Who needs a new connection waits for the one that somebody else opens.
    link: tokio::sync::Mutex<Option<Link>>,
    numbers: Mutex<Numbers>,
}

fn short(problem: &anyhow::Error) -> String {
    format!("{problem:#}").chars().take(300).collect()
}

impl Upstream {
    pub fn new(server: Server, place: usize, tls: Arc<Tls>, log: Arc<Log>) -> Self {
        let (link, numbers) = Default::default();
        Self { server, place, tls, log, link, numbers }
    }

    fn numbers(&self) -> MutexGuard<'_, Numbers> {
        self.numbers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn is_down(&self) -> bool {
        self.numbers().down
    }

    pub fn status(&self) -> ServerStatus {
        let numbers = self.numbers();
        let health = match milliseconds() / 1000 - numbers.last {
            _ if numbers.down => Health::Down,
            _ if numbers.answered == 0 => Health::Unknown,
            ..=ACTIVE => Health::Active,
            _ => Health::Idle,
        };
        ServerStatus {
            server: self.server.to_string(),
            address: numbers.address.map(|address| address.ip().to_string()),
            protocol: self.server.protocol,
            health,
            asked: numbers.asked,
            answered: numbers.answered,
            reused: numbers.reused,
            average: numbers.milliseconds / numbers.answered.max(1) as f64,
            last: numbers.last,
            problem: numbers.problem.clone(),
        }
    }

    /// The network is another one: what was open is dead, and what was dead may work.
    pub async fn reset(&self) {
        *self.link.lock().await = None;
        let mut numbers = self.numbers();
        (numbers.failures, numbers.down) = (0, false);
    }

    /// A connection, and whether it was there already.
    async fn connection(&self) -> Result<(Link, bool)> {
        let mut place = self.link.lock().await;
        if let Some(link) = place.as_ref().filter(|link| link.is_open()) {
            return Ok((link.clone(), link.lasts()));
        }
        *place = None;
        let started = Instant::now();
        let connect = async {
            let mut server = self.server.clone();
            if server.addresses.is_empty() {
                // Of an own server without one. That others could forge the answer does not
                // matter, as the server has to show its certificate.
                server.addresses = network::addresses(&server.host, server.port).await?;
            }
            link::connect(&server, &self.tls).await
        };
        let Ok(found) = timeout(CONNECT, connect).await else {
            bail!("no connection after {} seconds", CONNECT.as_secs())
        };
        let (link, address) = found?;
        self.numbers().address = Some(address);
        if link.lasts() {
            let (took, protocol) = (started.elapsed(), self.server.protocol);
            self.log.say(self.place, protocol, took, format!("connected to {address}"));
            *place = Some(link.clone());
        }
        Ok((link, false))
    }

    /// Opens a connection if there is none, so that the next question does not wait for it.
    pub async fn warm(&self) {
        if self.server.protocol.encrypted() && !self.is_down() {
            let _ = self.connection().await;
        }
    }

    /// No need to wait for a connection?
    pub fn is_warm(&self) -> bool {
        self.link.try_lock().is_ok_and(|link| link.as_ref().is_some_and(Link::is_open))
    }

    /// And whether it is the connection that failed.
    async fn try_ask(&self, query: &[u8], question: &Question) -> Result<(Answer, bool)> {
        loop {
            let (link, old) = self.connection().await?;
            let limit = if old { OLD_ANSWER } else { ANSWER };
            let result = match timeout(limit, link.ask(query.to_vec())).await {
                Ok(result) => result,
                Err(_) => {
                    Err(anyhow::anyhow!("no answer after {:.1} seconds", limit.as_secs_f32()))
                }
            };
            match result {
                Ok(bytes) => {
                    let answer = Answer::read(&bytes, question).map_err(anyhow::Error::msg)?;
                    return Ok((answer, old));
                }
                Err(problem) => {
                    *self.link.lock().await = None;
                    if !old {
                        return Err(problem);
                    }
                    let (took, protocol) = (Duration::ZERO, self.server.protocol);
                    let message = format!("the old connection failed: {}", short(&problem));
                    self.log.say(self.place, protocol, took, message);
                }
            }
        }
    }

    pub async fn ask(self: &Arc<Self>, query: &[u8], question: &Question) -> Result<Answer> {
        let started = Instant::now();
        let result = self.try_ask(query, question).await;
        let took = started.elapsed();
        let mut numbers = self.numbers();
        numbers.asked += 1;
        numbers.last = milliseconds() / 1000;
        match result {
            Ok((answer, old)) => {
                numbers.answered += 1;
                numbers.reused += u64::from(old);
                numbers.milliseconds += took.as_secs_f64() * 1000.0;
                numbers.problem = None;
                numbers.failures = 0;
                if std::mem::take(&mut numbers.down) {
                    drop(numbers);
                    let message = "the server answers again".into();
                    self.log.say(self.place, self.server.protocol, took, message);
                }
                Ok(answer)
            }
            Err(problem) => {
                numbers.failures += 1;
                numbers.problem = Some(short(&problem));
                // One question without an answer may be because of its name.
                let down = numbers.failures >= 2 || !self.is_warm();
                let new = down && !numbers.down;
                numbers.down |= down;
                let watch = new && !std::mem::replace(&mut numbers.watched, true);
                drop(numbers);
                self.log.say(self.place, self.server.protocol, took, short(&problem));
                if new {
                    self.log.say(
                        self.place,
                        self.server.protocol,
                        took,
                        "the server is down".into(),
                    );
                }
                if watch {
                    come_back(Arc::downgrade(self));
                }
                Err(problem)
            }
        }
    }
}

/// Tries it until it works, or nobody needs it any more.
fn come_back(upstream: std::sync::Weak<Upstream>) {
    // About the root, which says nothing about anyone.
    let Some(question) = Question::new("", 2) else { return };
    tokio::spawn(async move {
        for seconds in TRIES.into_iter().chain(std::iter::repeat(TRIES[TRIES.len() - 1])) {
            tokio::time::sleep(Duration::from_secs(seconds)).await;
            let Some(upstream) = upstream.upgrade() else { return };
            if upstream.is_down() {
                let pad = upstream.server.protocol.encrypted();
                let query = wire::question(&question, false, false, pad);
                let _ = upstream.ask(&query, &question).await;
            }
            let mut numbers = upstream.numbers();
            if !numbers.down {
                numbers.watched = false;
                return;
            }
        }
    });
}
