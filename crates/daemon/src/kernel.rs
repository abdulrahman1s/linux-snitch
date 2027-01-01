//! The eBPF programs: who sends, and how much.

use crate::packet;
use anyhow::{Context, Result};
use libbpf_rs::btf::Btf;
use libbpf_rs::skel::{OpenSkel, Skel, SkelBuilder};
use libbpf_rs::{Link, MapCore, MapFlags, MapHandle, OpenObject, RingBuffer, RingBufferBuilder};
use snitch_core::net::canonical;
use std::cell::RefCell;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::rc::Rc;

#[allow(clippy::all, clippy::pedantic, dead_code, non_camel_case_types, non_snake_case)]
mod program {
    include!(concat!(env!("OUT_DIR"), "/snitch.skel.rs"));
}

/// One connection, as the side of this computer sees it. `struct flow` in the program.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Flow {
    pub remote: IpAddr,
    pub local_port: u16,
    pub remote_port: u16,
    pub protocol: u8,
    /// Not in a network of a container.
    pub host: bool,
}

const FLOW: usize = 24;

impl Flow {
    fn bytes(&self) -> [u8; FLOW] {
        let mut bytes = [0; FLOW];
        let remote = match self.remote {
            IpAddr::V4(address) => address.to_ipv6_mapped(),
            IpAddr::V6(address) => address,
        };
        bytes[..16].copy_from_slice(&remote.octets());
        bytes[16..18].copy_from_slice(&self.local_port.to_ne_bytes());
        bytes[18..20].copy_from_slice(&self.remote_port.to_ne_bytes());
        bytes[20] = self.protocol;
        bytes[21] = self.host.into();
        bytes
    }

    fn read(bytes: &[u8]) -> Option<Self> {
        let remote: [u8; 16] = bytes.get(..16)?.try_into().ok()?;
        let word = |at: usize| Some(u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?));
        Some(Self {
            remote: canonical(Ipv6Addr::from(remote).into()),
            local_port: word(16)?,
            remote_port: word(18)?,
            protocol: *bytes.get(20)?,
            host: *bytes.get(21)? != 0,
        })
    }
}

fn long(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

fn short(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn text(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|byte| *byte == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

#[derive(Clone, Debug)]
pub struct Owner {
    pub cgroup: u64,
    pub pid: u32,
    pub user: u32,
    pub name: String,
}

/// What was seen in a packet.
pub enum Seen {
    Names(String, Vec<IpAddr>),
    Server(Flow, String),
}

pub struct Kernel {
    owners: MapHandle,
    traffic: MapHandle,
    programs: MapHandle,
    packets: RingBuffer<'static>,
    seen: Rc<RefCell<Vec<Seen>>>,
    /// They end when these are dropped.
    _links: Vec<Link>,
}

impl Kernel {
    pub fn load() -> Result<Self> {
        let mut object: MaybeUninit<OpenObject> = MaybeUninit::uninit();
        let mut open = program::SnitchSkelBuilder::default().open(&mut object)?;
        let namespace = std::fs::metadata("/proc/self/ns/net")?.ino() as u32;
        open.maps.rodata_data.as_mut().context("no constants")?.host_namespace = namespace;
        let types = Btf::from_vmlinux()?;
        // Not every kernel has these, and nothing else depends on them.
        for (name, program) in [
            ("ping_v6_sendmsg", &mut open.progs.ping_v6_sendmsg),
            ("ping_v4_sendmsg", &mut open.progs.ping_v4_sendmsg),
            ("rawv6_sendmsg", &mut open.progs.rawv6_sendmsg),
            ("udpv6_sendmsg", &mut open.progs.udpv6_sendmsg),
        ] {
            program.set_autoload(has_function(&types, name));
        }
        let skeleton = open.load().context("the kernel did not accept the eBPF program")?;
        let mut links = Vec::new();
        let root = std::fs::File::open("/sys/fs/cgroup")?;
        for program in skeleton.object().progs_mut() {
            let name = program.name().to_string_lossy().into_owned();
            if !program.autoload() {
                continue;
            }
            links.push(
                if name.starts_with("count_") {
                    program.attach_cgroup(root.as_raw_fd())
                } else {
                    program.attach()
                }
                .with_context(|| format!("attach {name}"))?,
            );
        }
        let seen = Rc::new(RefCell::new(Vec::new()));
        let mut builder = RingBufferBuilder::new();
        let found = seen.clone();
        builder.add(&skeleton.maps.packets, move |data| {
            found.borrow_mut().extend(read_packet(data));
            0
        })?;
        Ok(Self {
            packets: builder.build()?,
            owners: MapHandle::try_from(&skeleton.maps.owners)?,
            traffic: MapHandle::try_from(&skeleton.maps.traffic)?,
            programs: MapHandle::try_from(&skeleton.maps.programs)?,
            seen,
            _links: links,
        })
    }

    /// Readable when a packet was seen.
    pub fn descriptor(&self) -> i32 {
        self.packets.epoll_fd()
    }

    pub fn seen(&self) -> Vec<Seen> {
        let _ = self.packets.consume();
        self.seen.take()
    }

    pub fn owner(&self, flow: &Flow) -> Option<Owner> {
        let value = self.owners.lookup(&flow.bytes(), MapFlags::ANY).ok()??;
        Some(Owner {
            cgroup: long(&value, 0)?,
            pid: short(&value, 8)?,
            user: short(&value, 12)?,
            name: text(value.get(16..32)?),
        })
    }

    /// What a process started as. It may be gone.
    pub fn program(&self, pid: u32) -> Option<String> {
        let value = self.programs.lookup(&pid.to_ne_bytes(), MapFlags::ANY).ok()??;
        Some(text(&value)).filter(|path| !path.is_empty())
    }

    /// Bytes sent and received by each connection, since it was first seen.
    pub fn traffic(&self) -> Vec<(Flow, u64, u64)> {
        let Ok(batches) = self.traffic.lookup_batch(4096, MapFlags::ANY, MapFlags::ANY) else {
            return Vec::new();
        };
        batches
            .filter_map(|(key, value)| {
                Some((Flow::read(&key)?, long(&value, 0)?, long(&value, 8)?))
            })
            .collect()
    }

    pub fn forget(&self, flow: &Flow) {
        let _ = self.traffic.delete(&flow.bytes());
    }
}

fn read_packet(data: &[u8]) -> Option<Seen> {
    let flow = Flow::read(data)?;
    let length = short(data, FLOW + 4)? as usize;
    let content = data.get(FLOW + 8..)?.get(..length)?;
    match short(data, FLOW)? {
        1 => packet::dns_answer(content).map(|(name, addresses)| Seen::Names(name, addresses)),
        2 => packet::tls_server(content).map(|name| Seen::Server(flow, name)),
        _ => None,
    }
}

/// From the types of the kernel. Its list of symbols is hidden from a service that
/// systemd keeps away from the settings of the kernel.
fn has_function(types: &Btf, name: &str) -> bool {
    types.type_by_name::<libbpf_rs::btf::types::Func>(name).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flows_survive_the_way_through_the_kernel() {
        for remote in ["1.2.3.4", "2001:db8::1"] {
            let remote = remote.parse().unwrap();
            let flow = Flow { remote, local_port: 1, remote_port: 443, protocol: 6, host: true };
            assert_eq!(Flow::read(&flow.bytes()), Some(flow));
        }
        assert_eq!(size_of::<program::types::flow>(), FLOW);
        assert_eq!(size_of::<program::types::owner>(), 32);
    }
}
