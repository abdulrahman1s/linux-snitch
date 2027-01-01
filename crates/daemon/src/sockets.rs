//! Ends TCP connections in the programs themselves. Refusing what they send is not enough
//! for a download: it sends nothing by itself any more, and would wait for ever.

use crate::kernel::Flow;
use anyhow::{Context, Result, ensure};
use std::fs::File;
use std::io::{Error, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::FromRawFd;

// From linux/netlink.h, linux/sock_diag.h and linux/inet_diag.h.
const HEADER: usize = 16;
const ID: usize = 48;
const REQUEST: usize = 8 + ID;
const ERROR: u16 = 2;
const DONE: u16 = 3;
const LIST: u16 = 20;
const DESTROY: u16 = 21;
const ASK: u16 = 0x1;
const ACKNOWLEDGE: u16 = 0x4;
const ALL: u16 = 0x300;
/// All states but those in which nothing is open: closed, waiting to be, and listening.
const OPEN: u32 = 0xfff & !(1 << 6 | 1 << 7 | 1 << 10);

/// Does nothing if the connection is over, or belongs to a container or virtual machine.
pub fn end(flow: &Flow) -> Result<()> {
    // SAFETY: nobody else has the new descriptor.
    let mut socket = unsafe {
        let kind = libc::SOCK_RAW | libc::SOCK_CLOEXEC;
        let socket = libc::socket(libc::AF_NETLINK, kind, libc::NETLINK_SOCK_DIAG);
        ensure!(socket >= 0, "socket: {}", Error::last_os_error());
        let wait = libc::timeval { tv_sec: 2, tv_usec: 0 };
        libc::setsockopt(
            socket,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const wait).cast(),
            size_of::<libc::timeval>() as u32,
        );
        File::from_raw_fd(socket)
    };
    // Sockets for IPv6 can have connections over IPv4.
    for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        if family == libc::AF_INET as u8 && flow.remote.is_ipv6() {
            continue;
        }
        let mut id = [0; ID];
        id[..2].copy_from_slice(&flow.local_port.to_be_bytes());
        id[2..4].copy_from_slice(&flow.remote_port.to_be_bytes());
        socket.write_all(&message(LIST, ASK | ALL, family, &id))?;
        for id in answers(&mut socket)? {
            if remote(family, &id) == flow.remote.to_canonical() {
                socket.write_all(&message(DESTROY, ASK | ACKNOWLEDGE, family, &id))?;
                answers(&mut socket)?;
            }
        }
    }
    Ok(())
}

fn message(kind: u16, flags: u16, family: u8, id: &[u8; ID]) -> Vec<u8> {
    let mut all = Vec::with_capacity(HEADER + REQUEST);
    all.extend(((HEADER + REQUEST) as u32).to_ne_bytes());
    all.extend(kind.to_ne_bytes());
    all.extend(flags.to_ne_bytes());
    all.extend([0; 8]);
    all.extend([family, libc::IPPROTO_TCP as u8, 0, 0]);
    all.extend(OPEN.to_ne_bytes());
    all.extend(id);
    all
}

/// The sockets that the kernel tells about, until it has no more.
fn answers(socket: &mut File) -> Result<Vec<[u8; ID]>> {
    let (mut found, mut buffer) = (Vec::new(), vec![0; 32768]);
    loop {
        let length = socket.read(&mut buffer).context("no answer about sockets")?;
        ensure!(length > 0, "no answer about sockets");
        if read(&buffer[..length], &mut found)? {
            return Ok(found);
        }
    }
}

/// Was it the last part?
fn read(mut bytes: &[u8], found: &mut Vec<[u8; ID]>) -> Result<bool> {
    while let Some((length, kind)) = bytes.first_chunk::<4>().zip(bytes.get(4..6)) {
        let length = u32::from_ne_bytes(*length) as usize;
        let body = bytes.get(HEADER..length).context("a broken answer about sockets")?;
        match u16::from_ne_bytes([kind[0], kind[1]]) {
            DONE => return Ok(true),
            ERROR => {
                let code = body.first_chunk().map_or(0, |code| -i32::from_ne_bytes(*code));
                // It ended by itself in the meantime.
                let fine = [0, libc::ENOENT].contains(&code);
                ensure!(fine, "end a connection: {}", Error::from_raw_os_error(code));
                return Ok(true);
            }
            // After four bytes about its state.
            LIST => found.extend(body.get(4..).and_then(|id| id.first_chunk::<ID>())),
            _ => {}
        }
        bytes = bytes.get(length.next_multiple_of(4)..).unwrap_or_default();
    }
    Ok(false)
}

fn remote(family: u8, id: &[u8; ID]) -> IpAddr {
    let six: [u8; 16] = std::array::from_fn(|at| id[20 + at]);
    if family == libc::AF_INET as u8 {
        Ipv4Addr::new(six[0], six[1], six[2], six[3]).into()
    } else {
        IpAddr::from(Ipv6Addr::from(six)).to_canonical()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_the_kernel_says() {
        let mut id = [0; ID];
        id[20..24].copy_from_slice(&[192, 0, 2, 7]);
        let mut answer = message(LIST, 0, 2, &id);
        // An answer has four bytes before the address, not eight.
        answer.drain(HEADER..HEADER + 4);
        answer[..4].copy_from_slice(&((HEADER + 4 + ID) as u32).to_ne_bytes());
        let mut found = Vec::new();
        assert!(!read(&answer, &mut found).unwrap());
        assert_eq!(remote(2, &found[0]), "192.0.2.7".parse::<IpAddr>().unwrap());
        let mut mapped = [0; ID];
        mapped[30..36].copy_from_slice(&[0xff, 0xff, 192, 0, 2, 7]);
        assert_eq!(remote(10, &mapped), "192.0.2.7".parse::<IpAddr>().unwrap());

        let say = |kind: u16, code: i32| {
            let mut all = 20_u32.to_ne_bytes().to_vec();
            all.extend(kind.to_ne_bytes());
            all.extend([0; 10]);
            all.extend((-code).to_ne_bytes());
            all
        };
        answer.extend(say(DONE, 0));
        assert!(read(&answer, &mut found).unwrap());
        assert!(read(&say(ERROR, 0), &mut found).unwrap());
        assert!(read(&say(ERROR, libc::ENOENT), &mut found).unwrap());
        assert!(read(&say(ERROR, libc::EOPNOTSUPP), &mut found).is_err());
        assert!(read(&answer[..40], &mut found).is_err());
    }
}
