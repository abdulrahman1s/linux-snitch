//! Lets polkit ask in this terminal when no window can, as over SSH.

use std::io::{IsTerminal, Read};
use std::os::unix::fs::MetadataExt;
use std::process::{Child, Command, Stdio};

/// Asks for as long as it exists.
pub struct Prompt(Child);

impl Prompt {
    /// Nothing for root, who is never asked.
    pub fn start() -> Option<Self> {
        let root = std::fs::metadata("/proc/self").is_ok_and(|own| own.uid() == 0);
        if root || !std::io::stderr().is_terminal() {
            return None;
        }
        // It asks on the terminal itself, so its output is free to tell when it is ready.
        // With `--fallback` the window of the desktop goes first.
        let child = Command::new("pkttyagent")
            .args(["--notify-fd", "1", "--fallback", "--process"])
            .arg(std::process::id().to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let mut prompt = Self(child);
        if let Some(mut ready) = prompt.0.stdout.take() {
            let _ = ready.read_to_end(&mut Vec::new());
        }
        Some(prompt)
    }
}

impl Drop for Prompt {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
