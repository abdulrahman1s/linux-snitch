//! The service of linux-snitch. See `engine.rs` for what it does.

mod dns;
mod engine;
mod firewall;
mod kernel;
mod lists;
mod names;
mod network;
mod packet;
mod password;
mod pause;
mod places;
mod process;
mod server;
mod sockets;
mod store;

use anyhow::{Context, Result, ensure};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};

const CONFIG: &str = "/etc/linux-snitch/config.json";

/// Tells systemd how it goes, if that started it.
fn notify(message: &str) {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else { return };
    let Ok(socket) = UnixDatagram::unbound() else { return };
    let path = path.to_string_lossy();
    let _ = match path.strip_prefix('@') {
        Some(name) => {
            use std::os::linux::net::SocketAddrExt;
            std::os::unix::net::SocketAddr::from_abstract_name(name)
                .and_then(|address| socket.send_to_addr(message.as_bytes(), &address))
        }
        None => socket.send_to(message.as_bytes(), &*path),
    };
}

/// Readable when someone wants the service to end. Before any thread starts, as those
/// take over what is blocked.
fn stop_signals() -> Result<i32> {
    // SAFETY: the set is made by the first call, and lives until the last one.
    let descriptor = unsafe {
        let mut set = std::mem::zeroed();
        libc::sigemptyset(&raw mut set);
        libc::sigaddset(&raw mut set, libc::SIGTERM);
        libc::sigaddset(&raw mut set, libc::SIGINT);
        libc::sigprocmask(libc::SIG_BLOCK, &raw const set, std::ptr::null_mut());
        libc::signalfd(-1, &raw const set, libc::SFD_CLOEXEC)
    };
    ensure!(descriptor >= 0, "signalfd: {}", std::io::Error::last_os_error());
    Ok(descriptor)
}

fn run() -> Result<()> {
    let stop = stop_signals()?;
    let folder = std::env::var_os("STATE_DIRECTORY")
        .map_or_else(|| PathBuf::from("/var/lib/linux-snitch"), PathBuf::from);
    std::fs::create_dir_all(&folder).with_context(|| folder.display().to_string())?;
    let system = store::read_json(Path::new(CONFIG))?.unwrap_or_default();
    let file = store::file(&folder);
    let saved = store::read_json(&file).unwrap_or_else(|problem| {
        // Without it no rule is known, but no network would be worse.
        eprintln!("{problem:#}. It is kept as state.broken");
        let _ = std::fs::rename(&file, file.with_extension("broken"));
        None
    });
    let places = std::env::var_os("LINUX_SNITCH_GEO")
        .map_or_else(|| folder.join("places.mmdb"), PathBuf::from);
    let history = store::History::open(&folder)?;
    let places = places::Places::open(&places);
    let dns_folder = folder.clone();
    let mut engine = engine::Engine::new(folder, system, saved, places, history)?;
    engine.start();
    let (changes, dns_changes) = std::sync::mpsc::channel();
    dns::start(&dns_folder, dns_changes, engine.handle())?;
    engine.follow_dns(changes);
    server::listen(&snitch_core::client::socket(), engine.handle())?;
    let handle = engine.handle();
    std::thread::Builder::new().name("names".into()).spawn(move || {
        names::follow_resolved(|name, addresses| {
            handle.send(engine::Command::Names(name, addresses));
        });
    })?;
    notify("READY=1");
    engine.run(stop, || notify("WATCHDOG=1"));
    Ok(())
}

fn main() -> std::process::ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("snitchd {}", env!("CARGO_PKG_VERSION"));
        return std::process::ExitCode::SUCCESS;
    }
    // SAFETY: always succeeds.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("snitchd is the service of linux-snitch, and has to run as root");
        return std::process::ExitCode::FAILURE;
    }
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(problem) => {
            eprintln!("{problem:#}");
            std::process::ExitCode::FAILURE
        }
    }
}
