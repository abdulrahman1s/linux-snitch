//! Addresses, host names and protocols.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Other,
}

impl Protocol {
    pub fn from_number(number: u8) -> Self {
        match number {
            6 => Self::Tcp,
            17 => Self::Udp,
            1 | 58 => Self::Icmp,
            _ => Self::Other,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
            Self::Icmp => "ICMP",
            Self::Other => "other",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Out,
    In,
}

/// Where an address is, as far as the address itself tells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Zone {
    Loopback,
    Broadcast,
    Multicast,
    Local,
    Internet,
}

/// IPv4 inside of IPv6 (`::ffff:1.2.3.4`) is IPv4.
pub fn canonical(address: IpAddr) -> IpAddr {
    address.to_canonical()
}

pub fn zone(address: IpAddr) -> Zone {
    match canonical(address) {
        IpAddr::V4(a) if a.is_loopback() => Zone::Loopback,
        IpAddr::V4(a) if a.is_broadcast() => Zone::Broadcast,
        IpAddr::V4(a) if a.is_multicast() => Zone::Multicast,
        IpAddr::V4(a) => {
            let [x, y, ..] = a.octets();
            // 100.64/10 is for the networks of providers, and of Tailscale.
            let shared = x == 100 && (64..128).contains(&y);
            if a.is_private() || a.is_link_local() || a.is_unspecified() || shared {
                Zone::Local
            } else {
                Zone::Internet
            }
        }
        IpAddr::V6(a) if a.is_loopback() => Zone::Loopback,
        IpAddr::V6(a) if a.is_multicast() => Zone::Multicast,
        IpAddr::V6(a) => {
            let first = a.segments()[0];
            let local = first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80 || a.is_unspecified();
            if local { Zone::Local } else { Zone::Internet }
        }
    }
}

/// All addresses as one kind of number, IPv4 in its place inside of IPv6.
fn number(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(a) => a.to_ipv6_mapped().to_bits(),
        IpAddr::V6(a) => a.to_bits(),
    }
}

/// Addresses from the first to the last: `10.0.0.1`, `10.0.0.0/8` or `10.0.0.1-10.0.0.9`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Range {
    pub first: u128,
    pub last: u128,
}

impl Range {
    pub fn one(address: IpAddr) -> Self {
        let number = number(address);
        Self { first: number, last: number }
    }
    pub fn contains(&self, address: IpAddr) -> bool {
        (self.first..=self.last).contains(&number(address))
    }
    pub fn size(&self) -> u128 {
        (self.last - self.first).saturating_add(1)
    }
}

impl FromStr for Range {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let wrong = || format!("“{text}” is not an IP address or range");
        let address = |part: &str| part.trim().parse::<IpAddr>().map_err(|_| wrong());
        if let Some((base, length)) = text.split_once('/') {
            let base = address(base)?;
            let length: u32 = length.parse().map_err(|_| wrong())?;
            let (bits, offset) = if base.is_ipv4() { (32, 96) } else { (128, 0) };
            if length > bits {
                return Err(wrong());
            }
            let host = u128::MAX.checked_shr(offset + length).unwrap_or(0);
            let first = number(base) & !host;
            return Ok(Self { first, last: first | host });
        }
        if let Some((first, last)) = text.split_once('-') {
            let (first, last) = (address(first)?, address(last)?);
            if first.is_ipv4() != last.is_ipv4() || number(first) > number(last) {
                return Err(wrong());
            }
            return Ok(Self { first: number(first), last: number(last) });
        }
        address(text).map(Self::one)
    }
}

impl fmt::Display for Range {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let address = |number: u128| canonical(Ipv6Addr::from_bits(number).into());
        let (first, last) = (address(self.first), address(self.last));
        if self.first == self.last {
            return write!(f, "{first}");
        }
        let host = self.first ^ self.last;
        // A network: the same start, then only zeros to only ones.
        if host & host.wrapping_add(1) == 0 && self.first & host == 0 {
            let length = host.leading_zeros() - if first.is_ipv4() { 96 } else { 0 };
            return write!(f, "{first}/{length}");
        }
        write!(f, "{first}-{last}")
    }
}

impl Serialize for Range {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Range {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?.parse().map_err(serde::de::Error::custom)
    }
}

/// Lower case, without the dot at the end. `None` if it cannot be the name of a host.
pub fn host_name(text: &str) -> Option<String> {
    let name = text.trim().trim_end_matches('.').to_ascii_lowercase();
    let fits = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    (name.len() <= 253 && name.split('.').all(fits) && name.parse::<Ipv4Addr>().is_err())
        .then_some(name)
}

/// Names that are only known here, or are not for real sites.
const LOCAL: [&str; 11] = [
    "local",
    "localhost",
    "localdomain",
    "internal",
    "lan",
    "home",
    "home.arpa",
    "onion",
    "test",
    "invalid",
    "example",
];

/// Could this be the name of a site on the internet?
pub fn public_name(name: &str) -> bool {
    name.contains('.')
        && !name.contains('_')
        && name.parse::<IpAddr>().is_err()
        && host_name(name).as_deref() == Some(name)
        && !LOCAL.iter().any(|end| in_domain(name, end))
}

/// The part that someone registered: `example.co.uk` of `www.example.co.uk`.
pub fn registered_domain(host: &str) -> &str {
    psl::domain_str(host).unwrap_or(host)
}

/// Is it in a part of the internet in which names are registered, such as `com`?
pub fn is_public_name(name: &str) -> bool {
    psl::suffix(name.as_bytes()).is_some_and(|suffix| suffix.is_known())
}

/// Is it this domain, or below it?
pub fn in_domain(host: &str, domain: &str) -> bool {
    host.strip_suffix(domain).is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn ranges() {
        for (text, inside, outside) in [
            ("10.0.0.0/8", "10.255.255.255", "11.0.0.0"),
            ("1.1.1.1", "1.1.1.1", "1.1.1.2"),
            ("10.0.0.3-10.0.0.9", "10.0.0.9", "10.0.0.10"),
            ("2001:db8::/32", "2001:db8:ffff::1", "2001:db9::"),
            ("0.0.0.0/0", "255.255.255.255", "::1"),
        ] {
            let range: Range = text.parse().unwrap();
            assert!(range.contains(ip(inside)), "{text}");
            assert!(!range.contains(ip(outside)), "{text}");
            assert_eq!(range.to_string(), text);
        }
        assert_eq!("::/0".parse::<Range>().unwrap().size(), u128::MAX);
        for wrong in ["", "10.0.0.0/33", "1.1.1.9-1.1.1.1", "1.1.1.1-::1", "host"] {
            assert!(wrong.parse::<Range>().is_err(), "{wrong}");
        }
    }

    #[test]
    fn zones() {
        for (address, expected) in [
            ("127.0.0.53", Zone::Loopback),
            ("::1", Zone::Loopback),
            ("::ffff:192.168.1.1", Zone::Local),
            ("100.100.1.1", Zone::Local),
            ("fe80::1", Zone::Local),
            ("ff02::fb", Zone::Multicast),
            ("224.0.0.251", Zone::Multicast),
            ("255.255.255.255", Zone::Broadcast),
            ("1.1.1.1", Zone::Internet),
            ("2606:4700::1111", Zone::Internet),
        ] {
            assert_eq!(zone(ip(address)), expected, "{address}");
        }
    }

    #[test]
    fn names() {
        assert_eq!(host_name("WWW.Example.com.").as_deref(), Some("www.example.com"));
        assert_eq!(host_name("_dmarc.example.com").as_deref(), Some("_dmarc.example.com"));
        for wrong in ["", "1.2.3.4", "a..b", "a b", "<script>"] {
            assert_eq!(host_name(wrong), None, "{wrong}");
        }
        assert_eq!(registered_domain("www.example.co.uk"), "example.co.uk");
        assert_eq!(registered_domain("localhost"), "localhost");
        assert!(in_domain("a.example.com", "example.com"));
        assert!(in_domain("example.com", "example.com"));
        assert!(!in_domain("badexample.com", "example.com"));
    }
}
