//! The rules of nftables that send the first packet of each connection to the queue.
//!
//! Allowed packets leave as they came: a changed mark makes the kernel look up the route
//! again, which breaks VPNs that find their own packets by an exact mark.

use crate::kernel::Flow;
use crate::packet::{TCP, UDP};
use anyhow::{Context, Result, ensure};
use snitch_core::net::Direction;
use std::io::Write;
use std::process::{Command, Stdio};

pub const QUEUE: u16 = 4242;
/// Only on packets that are about to be refused.
pub const REFUSED: u32 = 0x0400_0000;

/// The chains for what comes in and goes through are after the firewall of the system
/// (priority 0), so there is no question about what that stops anyway. The one for what
/// goes out is before the addresses are changed (-150), but knows the connection (-200).
fn table() -> String {
    format!(
        "table inet linux_snitch {{}}
delete table inet linux_snitch
table inet linux_snitch {{
  chain refuse {{
    meta l4proto tcp reject with tcp reset
    reject with icmpx admin-prohibited
  }}
  chain output {{
    type filter hook output priority -160; policy accept;
    meta mark & {REFUSED:#x} == {REFUSED:#x} jump refuse
    oifname \"lo\" accept
    ct state new queue flags bypass to {QUEUE}
  }}
  chain input {{
    type filter hook input priority 10; policy accept;
    iifname \"lo\" accept
    ct state new queue flags bypass to {QUEUE}
  }}
  chain forward {{
    type filter hook forward priority 10; policy accept;
    meta mark & {REFUSED:#x} == {REFUSED:#x} jump refuse
    ct state new queue flags bypass to {QUEUE}
  }}
}}
"
    )
}

fn nft(input: &str) -> Result<()> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("start nft")?;
    child.stdin.take().context("no input")?.write_all(input.as_bytes())?;
    let result = child.wait_with_output()?;
    ensure!(result.status.success(), "nft: {}", String::from_utf8_lossy(&result.stderr).trim());
    Ok(())
}

pub fn start() -> Result<()> {
    nft(&table())
}

pub fn stop() {
    let _ = nft("table inet linux_snitch {}\ndelete table inet linux_snitch\n");
}

/// Makes the kernel forget the connection, so that its next packet counts as a new one.
pub fn cut(flow: &Flow, direction: Direction) {
    let protocol = match flow.protocol {
        TCP => "tcp",
        UDP => "udp",
        _ => return,
    };
    let (source, target) = match direction {
        Direction::Out => (flow.local_port, flow.remote_port),
        Direction::In => (flow.remote_port, flow.local_port),
    };
    let side = if direction == Direction::Out { "--orig-dst" } else { "--orig-src" };
    let result = Command::new("conntrack")
        .args(["-D", "-p", protocol, side, &flow.remote.to_string()])
        .args(["--orig-port-src", &source.to_string(), "--orig-port-dst", &target.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if let Err(problem) = result {
        eprintln!("conntrack: {problem}");
    }
}
