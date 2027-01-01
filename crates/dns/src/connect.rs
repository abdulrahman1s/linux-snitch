//! Makes the programs of this computer ask us, and takes that back. Runs as root, before
//! and after the resolver, which has no rights for it.
//!
//! Nothing of it is in the configuration of the system: for systemd-resolved and
//! resolvconf everything is in `/run`, and gone when the computer restarts. Only where
//! nobody manages `/etc/resolv.conf` it changes places with ours, in one step.

use crate::network::{self, Network};
use anyhow::{Context, Result, bail, ensure};
use snitch_core::dns::system::{self, BEFORE, DROP_IN, OWN_RESOLV_CONF, RESOLV_CONF, ResolvConf};
use snitch_core::dns::{DnsSettings, LISTEN, Manager};
use std::ffi::CString;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::{Command, Stdio};

/// Where the file of before waits, next to the real one: both have to be on one disk.
const KEPT: &str = "/etc/resolv.conf.before-linux-snitch";
const MANAGED: &str = "/run/NetworkManager/resolv.conf";
/// Sorted before all others, as it is about the loopback device.
const KEY: &str = "lo.linux-snitch";

pub fn apply(settings: &DnsSettings) -> Result<()> {
    if !settings.on {
        return undo();
    }
    let text = network::resolv_conf(&Network::now());
    if system::is_connected() && !is_outdated(&text) {
        return Ok(());
    }
    let before = std::fs::read(RESOLV_CONF).unwrap_or_default();
    let others = ResolvConf::parse(&String::from_utf8_lossy(&before)).servers;
    if !others.iter().any(|one| system::is_ours(*one)) {
        std::fs::write(BEFORE, &before).with_context(|| BEFORE.to_owned())?;
    }
    match system::manager() {
        Manager::Resolved => resolved(Some(&drop_in()))?,
        Manager::Resolvconf => resolvconf(Some(&text))?,
        Manager::File => file(&text)?,
    }
    ensure!(system::is_connected(), "{RESOLV_CONF} still names another server");
    Ok(())
}

/// The names of the network changed, and nobody but us can write them down.
fn is_outdated(text: &str) -> bool {
    system::manager() == Manager::Resolvconf
        && ResolvConf::read(RESOLV_CONF).search != ResolvConf::parse(text).search
}

/// Everything as it was. Works in any state, and says nothing if there is nothing to do.
pub fn undo() -> Result<()> {
    if Path::new(DROP_IN).exists() {
        resolved(None)?;
    }
    let text = std::fs::read_to_string(RESOLV_CONF).unwrap_or_default();
    let ours = std::fs::read_link(RESOLV_CONF).is_ok_and(|path| path == Path::new(OWN_RESOLV_CONF));
    if ours {
        bring_back()?;
    } else if ResolvConf::parse(&text).servers.into_iter().any(system::is_ours) {
        resolvconf(None)?;
    }
    // Somebody else has written a new one since, which counts.
    let _ = std::fs::remove_file(KEPT);
    Ok(())
}

fn drop_in() -> String {
    format!(
        "# Made by Linux Snitch, for its encrypted DNS. It is gone when that is turned off.\n\
         [Resolve]\nDNS=\nDNS={}\nFallbackDNS=\nDomains=~.\nDNSOverTLS=no\n",
        LISTEN.ip()
    )
}

fn resolved(text: Option<&str>) -> Result<()> {
    let path = Path::new(DROP_IN);
    match text {
        Some(text) => {
            std::fs::create_dir_all(path.parent().context("no folder")?)?;
            write(path, text)?;
        }
        None => std::fs::remove_file(path)?,
    }
    // While the computer shuts down this is refused, and does not matter.
    let result = Command::new("systemctl")
        .args(["try-reload-or-restart", "systemd-resolved.service"])
        // Our unit comes after that one, so while ours stops, theirs waits for it to end.
        .args(text.is_none().then_some("--no-block"))
        .stdin(Stdio::null())
        .status()
        .context("systemctl")?;
    if text.is_some() {
        ensure!(result.success(), "systemd-resolved could not be told");
        // It writes its list of servers a moment later.
        for _ in 0..30 {
            if system::is_connected() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    Ok(())
}

fn resolvconf(text: Option<&str>) -> Result<()> {
    let program = system::resolvconf().context("resolvconf is not installed")?;
    let run = |arguments: &[&str]| -> Result<bool> {
        let mut child = Command::new(&program)
            .args(arguments)
            .stdin(Stdio::piped())
            .spawn()
            .context("resolvconf")?;
        let mut input = child.stdin.take().context("no input")?;
        let _ = input.write_all(text.unwrap_or_default().as_bytes());
        drop(input);
        Ok(child.wait()?.success())
    };
    let done = match text {
        // Only openresolv knows -x: nobody else counts while it is there. Debian's leaves
        // out what comes after an address of this computer.
        Some(_) => run(&["-x", "-a", KEY])? || run(&["-a", KEY])?,
        None => run(&["-f", "-d", KEY])? || run(&["-d", KEY])?,
    };
    ensure!(done, "resolvconf refused");
    Ok(())
}

fn write(path: &Path, text: &str) -> Result<()> {
    let why = || path.display().to_string();
    let new = path.with_extension("new");
    std::fs::write(&new, text).with_context(why)?;
    std::fs::rename(&new, path).with_context(why)
}

fn path(path: &str) -> Result<CString> {
    Ok(CString::new(Path::new(path).as_os_str().as_bytes())?)
}

/// Both exist afterwards, under the name of the other.
fn exchange(one: &str, other: &str) -> Result<()> {
    let (one, two) = (path(one)?, path(other)?);
    let here = libc::AT_FDCWD;
    // SAFETY: both are strings that end with a 0.
    let result =
        unsafe { libc::renameat2(here, one.as_ptr(), here, two.as_ptr(), libc::RENAME_EXCHANGE) };
    ensure!(result == 0, "{other}: {}", std::io::Error::last_os_error());
    Ok(())
}

/// The old one, be it a file or a link, stays what it was, with all its properties.
fn file(text: &str) -> Result<()> {
    write(Path::new(OWN_RESOLV_CONF), text)?;
    if std::fs::read_link(RESOLV_CONF).is_ok_and(|path| path == Path::new(OWN_RESOLV_CONF)) {
        return Ok(());
    }
    let _ = std::fs::remove_file(KEPT);
    std::os::unix::fs::symlink(OWN_RESOLV_CONF, KEPT).with_context(|| KEPT.to_owned())?;
    let result = if std::fs::symlink_metadata(RESOLV_CONF).is_ok() {
        exchange(KEPT, RESOLV_CONF)
    } else {
        std::fs::rename(KEPT, RESOLV_CONF).with_context(|| RESOLV_CONF.to_owned())
    };
    if let Err(problem) = result {
        // Still the new one.
        let _ = std::fs::remove_file(KEPT);
        bail!("{problem:#}. Is it locked (chattr +i), or the file of another system?");
    }
    Ok(())
}

fn bring_back() -> Result<()> {
    if std::fs::symlink_metadata(KEPT).is_err() {
        // There was none.
        return Ok(std::fs::remove_file(RESOLV_CONF)?);
    }
    // NetworkManager leaves a link to somewhere else alone, so its file is from the
    // network of then. This is what it would have written.
    let managed = std::fs::read(MANAGED).unwrap_or_default();
    let old = std::fs::read_to_string(KEPT).unwrap_or_default();
    let regular = std::fs::symlink_metadata(KEPT).is_ok_and(|one| one.is_file());
    if regular && old.contains("by NetworkManager") && !managed.is_empty() {
        std::fs::write(KEPT, managed)?;
    }
    Ok(std::fs::rename(KEPT, RESOLV_CONF)?)
}

/// For `systemctl restart`, and after a crash: then it is back in a moment, and nothing
/// may go out without encryption until then.
pub fn comes_back() -> bool {
    if std::env::var("SERVICE_RESULT").is_ok_and(|result| result != "success") {
        // If it does not come back, systemd starts linux-snitch-dns-undo.service.
        return true;
    }
    let jobs = Command::new("systemctl")
        .args(["list-jobs", "--no-legend", "linux-snitch-dns.service"])
        .output();
    jobs.is_ok_and(|jobs| {
        let text = String::from_utf8_lossy(&jobs.stdout).into_owned();
        text.split_whitespace().any(|word| word == "restart" || word == "start")
    })
}

pub fn read(path: &Path) -> Result<DnsSettings> {
    let text = match std::fs::read(path) {
        Ok(text) => text,
        Err(problem) if problem.kind() == std::io::ErrorKind::NotFound => {
            return Ok(DnsSettings::default());
        }
        Err(problem) => bail!("{}: {problem}", path.display()),
    };
    serde_json::from_slice(&text).with_context(|| path.display().to_string())
}
