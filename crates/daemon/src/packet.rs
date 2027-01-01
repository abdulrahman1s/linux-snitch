//! Reads the few parts of packets that matter here. All of it comes from the network, so
//! nothing is trusted: what does not fit gives `None`.

use snitch_core::net::{canonical, host_name};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    pub source: IpAddr,
    pub target: IpAddr,
    pub protocol: u8,
    /// 0 for protocols without ports.
    pub source_port: u16,
    pub target_port: u16,
    /// The first one of a TCP connection, or of another protocol.
    pub opens: bool,
}

fn word(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn v6(data: &[u8], at: usize) -> Option<IpAddr> {
    let bytes: [u8; 16] = data.get(at..at + 16)?.try_into().ok()?;
    Some(Ipv6Addr::from(bytes).into())
}

fn v4(data: &[u8], at: usize) -> Option<IpAddr> {
    let bytes: [u8; 4] = data.get(at..at + 4)?.try_into().ok()?;
    Some(Ipv4Addr::from(bytes).into())
}

impl Packet {
    /// From the IP header on.
    pub fn parse(data: &[u8]) -> Option<Self> {
        let (source, target, mut protocol, mut start);
        match data.first()? >> 4 {
            4 => {
                source = v4(data, 12)?;
                target = v4(data, 16)?;
                protocol = *data.get(9)?;
                start = usize::from(data[0] & 15) * 4;
            }
            6 => {
                source = v6(data, 8)?;
                target = v6(data, 24)?;
                protocol = *data.get(6)?;
                start = 40;
                // Hop by hop, routing, and options of the target.
                while matches!(protocol, 0 | 43 | 60) {
                    protocol = *data.get(start)?;
                    start += usize::from(*data.get(start + 1)?) * 8 + 8;
                }
            }
            _ => return None,
        }
        let ports = matches!(protocol, TCP | UDP);
        let (source_port, target_port) =
            if ports { (word(data, start)?, word(data, start + 2)?) } else { (0, 0) };
        // SYN without ACK, RST and FIN.
        let opens = protocol != TCP || data.get(start + 13)? & 0x17 == 0x02;
        let (source, target) = (canonical(source), canonical(target));
        Some(Self { source, target, protocol, source_port, target_port, opens })
    }
}

/// The name that someone asked for, and the addresses in the answer.
pub fn dns_answer(data: &[u8]) -> Option<(String, Vec<IpAddr>)> {
    let flags = word(data, 2)?;
    // An answer, without an error.
    if flags & 0x8000 == 0 || flags & 15 != 0 || word(data, 4)? != 1 {
        return None;
    }
    let mut at = 12;
    let mut name = Vec::new();
    loop {
        let length = usize::from(*data.get(at)?);
        at += 1;
        match length {
            0 => break,
            1..64 => {
                if !name.is_empty() {
                    name.push(b'.');
                }
                name.extend_from_slice(data.get(at..at + length)?);
                at += length;
            }
            _ => return None,
        }
    }
    let name = host_name(std::str::from_utf8(&name).ok()?)?;
    at += 4;
    let mut addresses = Vec::new();
    for _ in 0..word(data, 6)? {
        // A record that was cut off ends the list, but what was before it counts.
        let Some((next, address)) = dns_record(data, at) else { break };
        addresses.extend(address);
        at = next;
    }
    Some((name, addresses))
}

fn dns_record(data: &[u8], mut at: usize) -> Option<(usize, Option<IpAddr>)> {
    loop {
        match *data.get(at)? {
            0 => break at += 1,
            length @ 1..64 => at += usize::from(length) + 1,
            // The rest of the name is somewhere before.
            192.. => break at += 2,
            _ => return None,
        }
    }
    let length = usize::from(word(data, at + 8)?);
    let start = at + 10;
    data.get(start..start + length)?;
    let address = match (word(data, at)?, length) {
        (1, 4) => v4(data, start),
        (28, 16) => v6(data, start),
        _ => None,
    };
    Some((start + length, address))
}

/// The name of the server in the first message of a TLS connection.
pub fn tls_server(data: &[u8]) -> Option<String> {
    // The headers of the record and of the message, the version and a random number.
    let mut at = 5 + 4 + 2 + 32;
    at += usize::from(*data.get(at)?) + 1;
    at += usize::from(word(data, at)?) + 2;
    at += usize::from(*data.get(at)?) + 1;
    at += 2;
    loop {
        let (kind, length) = (word(data, at)?, usize::from(word(data, at + 2)?));
        at += 4;
        if kind == 0 {
            // A list with one name, of the kind 0.
            let name = data.get(at..at + length)?;
            let size = usize::from(word(name, 3)?);
            return host_name(std::str::from_utf8(name.get(5..5 + size)?).ok()?);
        }
        at += length;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn syn(flags: u8) -> Vec<u8> {
        let mut data = vec![0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 2, 1, 1, 1, 1];
        data.extend([0x9c, 0x40, 0x01, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, flags]);
        data
    }

    #[test]
    fn packets() {
        let packet = Packet::parse(&syn(2)).unwrap();
        assert_eq!((packet.source_port, packet.target_port), (40000, 443));
        assert_eq!(packet.target.to_string(), "1.1.1.1");
        assert!(packet.opens);
        for flags in [0x12, 0x10, 0x04, 0x11] {
            assert!(!Packet::parse(&syn(flags)).unwrap().opens);
        }
        for length in 0..34 {
            assert_eq!(Packet::parse(&syn(2)[..length]), None);
        }
    }

    #[test]
    fn ipv6_with_options() {
        let mut data = vec![0x60, 0, 0, 0, 0, 16, 0, 64];
        data.extend([0; 32]);
        data.extend([17, 0, 0, 0, 0, 0, 0, 0]);
        data.extend([0, 53, 0, 99, 0, 8, 0, 0]);
        let packet = Packet::parse(&data).unwrap();
        assert_eq!((packet.protocol, packet.source_port, packet.target_port), (17, 53, 99));
    }

    fn answer() -> Vec<u8> {
        let mut data = vec![0, 1, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0];
        data.extend(b"\x03www\x07Example\x03com\x00\x00\x01\x00\x01");
        // CNAME, A, AAAA
        data.extend(b"\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x09\x00\x04\x01a\xc0\x10");
        data.extend(b"\x01a\xc0\x10\x00\x01\x00\x01\x00\x00\x00\x09\x00\x04\x01\x02\x03\x04");
        data.extend(b"\x01a\xc0\x10\x00\x1c\x00\x01\x00\x00\x00\x09\x00\x10");
        data.extend([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        data
    }

    #[test]
    fn names() {
        let data = answer();
        let (name, addresses) = dns_answer(&data).unwrap();
        assert_eq!(name, "www.example.com");
        assert_eq!(
            addresses,
            ["1.2.3.4".parse::<IpAddr>().unwrap(), "2001:db8::1".parse().unwrap()]
        );
        for length in 0..data.len() {
            let _ = dns_answer(&data[..length]);
        }
        let mut question = data.clone();
        question[2] = 1;
        assert_eq!(dns_answer(&question), None);
    }

    fn hello(name: &str) -> Vec<u8> {
        let mut data = vec![22, 3, 1, 0, 0, 1, 0, 0, 0, 3, 3];
        data.extend([7; 32]);
        data.extend([2, 9, 9]); // session
        data.extend([0, 2, 0x13, 1]); // ciphers
        data.extend([1, 0]); // compression
        data.extend([0, 99]); // all extensions
        data.extend([0, 43, 0, 3, 2, 3, 4]);
        let length = name.len() as u8;
        data.extend([0, 0, 0, length + 5, 0, length + 3, 0, 0, length]);
        data.extend(name.as_bytes());
        data
    }

    #[test]
    fn tls() {
        let data = hello("www.example.com");
        assert_eq!(tls_server(&data).as_deref(), Some("www.example.com"));
        for length in 0..data.len() {
            assert_eq!(tls_server(&data[..length]), None);
        }
        assert_eq!(tls_server(&hello("ev\nil")), None);
    }
}
