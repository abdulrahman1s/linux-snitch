//! Asks for the password of the user, over polkit: its window is not ours, so what is typed
//! there is not seen here, and a program of the user cannot answer it.

use crate::pause::uptime;
use crate::process;
use snitch_core::protocol::Request;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Described in `packaging/io.github.abdulrahman1s.LinuxSnitch.policy`.
const CHANGE: &str = "io.github.abdulrahman1s.LinuxSnitch.change";
/// The same, but the question says what it is about.
const DNS: &str = "io.github.abdulrahman1s.LinuxSnitch.dns";
const LOOK: &str = "io.github.abdulrahman1s.LinuxSnitch.look";

/// A process, by its number and when it started: another one could have the number later.
type Process = (u32, u64);

/// Who may see servers.
static UNLOCKED: Mutex<Unlocked> = Mutex::new(Unlocked { now: Vec::new(), soon: Vec::new() });

struct Unlocked {
    /// Until they end.
    now: Vec<Process>,
    /// Who is not asked again until then, in seconds since the computer started.
    soon: Vec<(Place, i64)>,
}

/// Where the password was typed. Any program can start ours, so it is not enough that it was one
/// of them: as with `sudo`, it counts for one terminal. Only our window has none, and it
/// tells nothing to who started it.
#[derive(Clone, Copy, PartialEq)]
struct Place {
    user: u32,
    /// `None` is the window.
    terminal: Option<Process>,
}

impl Unlocked {
    fn add(&mut self, process: Process, place: Option<Place>, until: i64) {
        self.now.retain(|(pid, began)| process::started(*pid) == Some(*began));
        self.now.push(process);
        if let Some(place) = place {
            self.soon.retain(|(other, _)| *other != place);
            self.soon.push((place, until));
        }
    }

    /// With `minutes` of now, as they may have been made less since.
    fn is_soon(&mut self, place: Place, now: i64, minutes: u32) -> bool {
        self.soon.retain(|(_, until)| *until > now);
        let latest = now.saturating_add(i64::from(minutes) * 60);
        self.soon.iter().any(|(other, until)| *other == place && *until <= latest)
    }
}

fn unlocked() -> MutexGuard<'static, Unlocked> {
    UNLOCKED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The process at the other end of a connection.
pub struct Peer {
    pid: u32,
    user: u32,
    /// Another process could have its number later.
    started: u64,
}

impl Peer {
    pub fn of(stream: &UnixStream) -> Option<Self> {
        let mut found = libc::ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
        let mut size = size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: the buffer is as long as said.
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut found).cast(),
                &raw mut size,
            )
        };
        let pid = u32::try_from(found.pid).ok().filter(|_| result == 0)?;
        Some(Self { pid, user: found.uid, started: process::started(pid)? })
    }

    pub fn is_unlocked(&self) -> bool {
        self.user == 0 || unlocked().now.contains(&(self.pid, self.started))
    }

    fn place(&self) -> Option<Place> {
        let terminal = match process::terminal(self.pid) {
            Some(first) => Some((first, process::started(first)?)),
            None if self.is_window() => None,
            None => return None,
        };
        Some(Place { user: self.user, terminal })
    }

    /// The one installed with us.
    fn is_window(&self) -> bool {
        let own = std::fs::read_link("/proc/self/exe").ok();
        let path = std::fs::read_link(format!("/proc/{}/exe", self.pid)).ok();
        let (Some(own), Some(path)) = (own, path) else { return false };
        // Nix puts another program in front of it.
        let names = ["linux-snitch", ".linux-snitch-wrapped"];
        own.parent() == path.parent() && names.iter().any(|name| path.ends_with(name))
    }

    /// Who did so in the last `minutes` in the same place is not asked again.
    pub fn unlock(&self, minutes: u32) -> Result<(), &'static str> {
        if self.is_unlocked() {
            return Ok(());
        }
        let (process, place) = ((self.pid, self.started), self.place());
        if place.is_some_and(|place| unlocked().is_soon(place, uptime(), minutes)) {
            // From when it was typed, or it would never end.
            unlocked().add(process, None, 0);
            return Ok(());
        }
        self.confirm(&Request::Unlock).map_err(|problem| match problem {
            "problem-password-refused" => "problem-locked",
            other => other,
        })?;
        let until = uptime().saturating_add(i64::from(minutes) * 60);
        unlocked().add(process, place, until);
        Ok(())
    }

    /// Waits for the user. What went wrong is a key in `locales/`.
    pub fn confirm(&self, request: &Request) -> Result<(), &'static str> {
        // One question at a time.
        static ONE: Mutex<()> = Mutex::new(());
        if self.user == 0 {
            return Ok(());
        }
        let action = match request {
            Request::Dns(_) => DNS,
            Request::Unlock => LOOK,
            _ => CHANGE,
        };
        let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
        let result = Command::new("pkcheck")
            .args(["--action-id", action, "--allow-user-interaction", "--process"])
            .arg(format!("{},{},{}", self.pid, self.started, self.user))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        match result.map(|status| status.code()) {
            Ok(Some(0)) => Ok(()),
            // Nothing is there to show the question, as over SSH.
            Ok(Some(2)) => Err("problem-password-nowhere"),
            Ok(Some(1 | 3)) => Err("problem-password-refused"),
            Ok(_) => Err("problem-password-missing"),
            Err(problem) => {
                eprintln!("pkcheck: {problem}");
                Err("problem-password-missing")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nobody_is_asked_again_for_a_while_in_the_same_place() {
        let place = |user, terminal| Place { user, terminal };
        let (first, window) = (place(1000, Some((10, 5))), place(1000, None));
        let mut all = Unlocked { now: Vec::new(), soon: Vec::new() };
        assert!(!all.is_soon(first, 0, 15));
        all.add((20, 7), Some(first), 900);
        assert!(all.is_soon(first, 899, 15));
        // Another terminal, a later one with the same number, the window, another user.
        for other in [Some((11, 5)), Some((10, 6)), None].map(|one| place(1000, one)) {
            assert!(!all.is_soon(other, 1, 15));
        }
        assert!(!all.is_soon(place(1001, first.terminal), 1, 15));
        all.add((21, 7), Some(window), 900);
        assert!(all.is_soon(window, 1, 15));
        // Turned off, or made shorter, since.
        assert!(!all.is_soon(window, 1, 0));
        assert!(!all.is_soon(window, 1, 5));
        assert!(!all.is_soon(first, 900, 15));
    }
}
