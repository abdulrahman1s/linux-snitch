//! `snitch-dns`: looks up names for all programs of this computer, over encrypted
//! connections. A process of its own, as it reads what strangers send: it has few rights,
//! and when it fails the rest of linux-snitch goes on.

mod cache;
mod connect;
mod control;
mod dnscrypt;
mod link;
mod log;
mod network;
mod resolver;
mod serve;
mod tls;
mod upstream;
mod wire;

use anyhow::{Context, Result, bail};
use resolver::Resolver;
use snitch_core::dns::{Choice, LISTEN, PROVIDERS, SOCKET, system};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::signal::unix::{SignalKind, signal};

/// What the service wrote for us. systemd gives a copy of it to the resolver.
const SETTINGS: &str = "/var/lib/linux-snitch/dns.json";
/// Without being in use, it was only started for a test.
const UNUSED: i64 = 60;

fn settings() -> PathBuf {
    let given = std::env::var_os("LINUX_SNITCH_DNS_SETTINGS").map(PathBuf::from);
    let copy = std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from);
    given.or(copy.map(|folder| folder.join("dns.json"))).unwrap_or_else(|| SETTINGS.into())
}

/// For what runs as root. The copy is from when the resolver started.
fn newest() -> PathBuf {
    std::env::var_os("LINUX_SNITCH_DNS_SETTINGS").map_or(SETTINGS.into(), PathBuf::from)
}

/// Tells systemd how it goes, if that started it.
fn notify(message: &str) {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else { return };
    if let Ok(socket) = std::os::unix::net::UnixDatagram::unbound() {
        let _ = socket.send_to(message.as_bytes(), path);
    }
}

async fn run() -> Result<()> {
    let listen = match std::env::var("LINUX_SNITCH_DNS_LISTEN") {
        Ok(address) => address.parse().context("LINUX_SNITCH_DNS_LISTEN")?,
        Err(_) => LISTEN,
    };
    let socket = std::env::var_os("LINUX_SNITCH_DNS_SOCKET").map_or(SOCKET.into(), PathBuf::from);
    let resolver = Resolver::new(connect::read(&settings())?)?;
    let sockets = serve::Sockets::open(listen).await?;
    let control = control::open(&socket)?;
    let mut ends = [signal(SignalKind::terminate())?, signal(SignalKind::interrupt())?];
    let asked = control::Asked::default();
    tokio::spawn(sockets.serve(resolver.clone()));
    tokio::spawn(control::serve(control, resolver.clone(), asked.clone()));
    tokio::spawn(follow_network(resolver.clone()));
    resolver.warm();
    notify("READY=1");
    let [terminate, interrupt] = &mut ends;
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            _ = terminate.recv() => return Ok(()),
            _ = interrupt.recv() => return Ok(()),
            _ = tick.tick() => {
                notify("WATCHDOG=1");
                if !resolver.is_on() && asked.seconds_ago() > UNUSED {
                    return Ok(());
                }
                write_resolv_conf(&resolver.refresh_network());
            }
        }
    }
}

/// Only if it is in use, and only if something changed.
fn write_resolv_conf(network: &network::Network) {
    let text = network::resolv_conf(network);
    let path = Path::new(system::OWN_RESOLV_CONF);
    if std::fs::read_to_string(path).is_ok_and(|old| old != text) {
        let _ = std::fs::write(path, text);
    }
}

async fn follow_network(resolver: Arc<Resolver>) {
    let (send, mut changes) = tokio::sync::mpsc::channel(1);
    tokio::spawn(async move {
        while changes.recv().await.is_some() {
            resolver.moved().await;
        }
    });
    let followed = network::follow(move || {
        let _ = send.try_send(());
    })
    .await;
    if let Err(problem) = followed {
        eprintln!("changes of the network are not noticed: {problem:#}");
    }
}

/// Asks all providers over all protocols that they have here, for whoever changes the list.
async fn check(only: &[String]) -> Result<()> {
    let resolver = Resolver::new(snitch_core::dns::DnsSettings::default())?;
    let mut failed = 0;
    for provider in PROVIDERS {
        if !only.is_empty() && !only.iter().any(|id| id == provider.id) {
            continue;
        }
        for protocol in provider.protocols() {
            let mut choice = Choice::of(provider.id, protocol);
            if provider.needs_id {
                // Nobody has this one. It answers anyway.
                choice.id = "abcdef".into();
            }
            let test = resolver.test(&choice).await;
            failed += u32::from(test.problem.is_some());
            let result = test
                .problem
                .unwrap_or_else(|| format!("{:6.1} ms, then {:5.1} ms", test.cold, test.warm));
            println!("{:24}{:10}{result}", provider.id, protocol.name());
        }
    }
    if failed > 0 { bail!("{failed} do not work") } else { Ok(()) }
}

fn start(task: impl Future<Output = Result<()>>) -> Result<()> {
    tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(task)
}

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let result = match words.first().map(String::as_str) {
        None => start(run()),
        Some("apply") => connect::read(&newest()).and_then(|settings| connect::apply(&settings)),
        Some("undo") if words.get(1).is_some_and(|word| word == "--unless-it-comes-back") => {
            if connect::comes_back() {
                Ok(())
            } else {
                connect::undo()
            }
        }
        Some("undo") => connect::undo(),
        Some("check") => start(check(&words[1..])),
        Some("test") => start(async {
            let resolver = Resolver::new(snitch_core::dns::DnsSettings::default())?;
            let test = resolver.test(&Choice::custom(&words[1..].join(" "))).await;
            println!("{}", serde_json::to_string(&test)?);
            Ok(())
        }),
        Some("--version") => {
            println!("snitch-dns {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some(other) => Err(anyhow::anyhow!("“{other}” is not known. Use snitchctl dns instead")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(problem) => {
            eprintln!("snitch-dns: {problem:#}");
            ExitCode::FAILURE
        }
    }
}
