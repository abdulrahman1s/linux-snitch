//! Asks for the password of the user, over polkit: its window is not ours, so what is typed
//! there is not seen here, and a program of the user cannot answer it.

use crate::process;
use snitch_core::protocol::Request;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::sync::Mutex;

/// Described in `packaging/io.github.abdulrahman1s.LinuxSnitch.policy`.
const CHANGE: &str = "io.github.abdulrahman1s.LinuxSnitch.change";
/// The same, but the question says what it is about.
const DNS: &str = "io.github.abdulrahman1s.LinuxSnitch.dns";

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

    /// Waits for the user. What went wrong is a key in `locales/`.
    pub fn confirm(&self, request: &Request) -> Result<(), &'static str> {
        // One question at a time.
        static ONE: Mutex<()> = Mutex::new(());
        if self.user == 0 {
            return Ok(());
        }
        let action = if let Request::Dns(_) = request { DNS } else { CHANGE };
        let _one = ONE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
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
