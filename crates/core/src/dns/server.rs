//! Where a server is and how to talk to it, from what the user typed.

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    #[default]
    Https,
    Http3,
    Tls,
    Quic,
    Dnscrypt,
    /// These two can be read by everyone on the way.
    Udp,
    Tcp,
}

impl Protocol {
    pub const ALL: [Self; 7] =
        [Self::Https, Self::Http3, Self::Tls, Self::Quic, Self::Dnscrypt, Self::Udp, Self::Tcp];

    /// As in the settings.
    pub fn id(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Http3 => "http3",
            Self::Tls => "tls",
            Self::Quic => "quic",
            Self::Dnscrypt => "dnscrypt",
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Https => "HTTPS",
            Self::Http3 => "HTTP/3",
            Self::Tls => "TLS",
            Self::Quic => "QUIC",
            Self::Dnscrypt => "DNSCrypt",
            Self::Udp => "UDP",
            Self::Tcp => "TCP",
        }
    }

    pub fn encrypted(self) -> bool {
        !matches!(self, Self::Udp | Self::Tcp)
    }

    pub fn port(self) -> u16 {
        match self {
            Self::Https | Self::Http3 | Self::Dnscrypt => 443,
            Self::Tls | Self::Quic => 853,
            Self::Udp | Self::Tcp => 53,
        }
    }

    fn scheme(self) -> &'static str {
        match self {
            Self::Http3 => "h3",
            other => other.id(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Server {
    pub protocol: Protocol,
    /// Empty if only the name is known.
    pub addresses: Vec<SocketAddr>,
    /// Whose certificate it has to show. For DNSCrypt the name of the provider.
    pub host: String,
    pub port: u16,
    /// For HTTP.
    pub path: String,
    /// Of the provider, for DNSCrypt.
    pub key: [u8; 32],
}

impl fmt::Display for Server {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let host = match self.host.parse::<IpAddr>() {
            Ok(IpAddr::V6(address)) => format!("[{address}]"),
            _ => self.host.clone(),
        };
        write!(f, "{}://{host}", self.protocol.scheme())?;
        if self.port != self.protocol.port() && self.protocol != Protocol::Dnscrypt {
            write!(f, ":{}", self.port)?;
        }
        f.write_str(&self.path)
    }
}

impl Server {
    /// `https://dns.example.org/dns-query`, `h3://…`, `tls://…`, `quic://…`, `tcp://…`,
    /// `udp://…`, `sdns://…` or only an address. The addresses of a name can follow,
    /// separated by spaces.
    pub fn parse(text: &str) -> Result<Self> {
        let mut words = text.split_whitespace();
        let first = words.next().context("enter the address of a server")?;
        ensure!(text.len() < 1000, "this is too long for the address of a server");
        let more = words
            .map(|word| {
                word.parse::<IpAddr>().with_context(|| format!("“{word}” is no IP address"))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut server = match first.split_once("://") {
            Some(("sdns", stamp)) => parse_stamp(stamp)?,
            Some((scheme, rest)) => parse_url(scheme, rest)?,
            None => {
                let address: IpAddr = first
                    .parse()
                    .ok()
                    .with_context(|| format!("“{first}” is neither a URL nor an IP address"))?;
                plain(Protocol::Udp, address.to_string(), 53)
            }
        };
        if let Ok(address) = server.host.parse::<IpAddr>() {
            server.addresses = vec![SocketAddr::new(address, server.port)];
        }
        if !more.is_empty() {
            ensure!(server.protocol != Protocol::Dnscrypt, "the stamp has the address already");
            let port = server.port;
            server.addresses = more.into_iter().map(|ip| SocketAddr::new(ip, port)).collect();
        }
        let named = server.addresses.is_empty();
        ensure!(
            !named || server.protocol.encrypted(),
            "a server without encryption needs an IP address"
        );
        Ok(server)
    }
}

fn plain(protocol: Protocol, host: String, port: u16) -> Server {
    Server { protocol, addresses: Vec::new(), host, port, path: String::new(), key: [0; 32] }
}

/// A name or an address, and maybe a port.
fn parse_host(text: &str, usual: u16) -> Result<(String, u16)> {
    let wrong = || format!("“{text}” is not the name of a server");
    if let Ok(address) = text.parse::<IpAddr>() {
        return Ok((address.to_string(), usual));
    }
    let (host, port) = match text.strip_prefix('[') {
        Some(rest) => {
            let (host, port) = rest.split_once(']').with_context(wrong)?;
            ensure!(host.parse::<std::net::Ipv6Addr>().is_ok(), wrong());
            (host, port.strip_prefix(':'))
        }
        None => text.split_once(':').map_or((text, None), |(host, port)| (host, Some(port))),
    };
    let port = port.map_or(Ok(usual), str::parse).ok().filter(|port| *port > 0);
    let host = match host.parse::<IpAddr>() {
        Ok(address) => address.to_string(),
        Err(_) => crate::net::host_name(host).with_context(wrong)?,
    };
    Ok((host, port.with_context(wrong)?))
}

fn parse_url(scheme: &str, rest: &str) -> Result<Server> {
    let protocol = match scheme {
        "https" => Protocol::Https,
        "h3" | "http3" => Protocol::Http3,
        "tls" => Protocol::Tls,
        "quic" => Protocol::Quic,
        "udp" | "dns" => Protocol::Udp,
        "tcp" => Protocol::Tcp,
        _ => bail!("“{scheme}://” is not known here"),
    };
    let slash = rest.find('/').unwrap_or(rest.len());
    let (host, path) = rest.split_at(slash);
    let (host, port) = parse_host(host, protocol.port())?;
    let mut server = plain(protocol, host, port);
    if matches!(protocol, Protocol::Https | Protocol::Http3) {
        server.path = check_path(path)?;
    } else {
        ensure!(path.is_empty() || path == "/", "only HTTPS has a path");
    }
    Ok(server)
}

fn check_path(path: &str) -> Result<String> {
    // Some write where the question goes, which is for another method than ours.
    let path = path.strip_suffix("{?dns}").unwrap_or(path);
    ensure!(path.bytes().all(|byte| byte.is_ascii_graphic() && byte != b'#'), "the path is wrong");
    Ok(if path.is_empty() { "/".into() } else { path.into() })
}

/// See <https://dnscrypt.info/stamps-specifications>.
fn parse_stamp(text: &str) -> Result<Server> {
    let bytes = base64(text).context("the stamp is broken")?;
    let mut stamp = Stamp(&bytes);
    let protocol = match stamp.take(1).context("the stamp is empty")?[0] {
        0 => Protocol::Udp,
        1 => Protocol::Dnscrypt,
        2 => Protocol::Https,
        3 => Protocol::Tls,
        4 => Protocol::Quic,
        _ => bail!("this kind of stamp is not supported"),
    };
    let cut = "the stamp is cut off";
    // What the server promises. Nobody can check that.
    stamp.take(8).context(cut)?;
    let address = stamp.text().context(cut)?;
    let usual = protocol.port();
    let (address, port) = if address.is_empty() {
        (None, usual)
    } else if let Some(port) = address.strip_prefix(':') {
        (None, port.parse().ok().context("the stamp has a wrong port")?)
    } else {
        let (host, port) = parse_host(&address, usual)?;
        (Some(host.parse::<IpAddr>().ok().context("the stamp has no IP address")?), port)
    };
    let at = address.map(|address| SocketAddr::new(address, port));
    let server = match protocol {
        Protocol::Udp => {
            plain(protocol, address.context("the stamp has no IP address")?.to_string(), port)
        }
        Protocol::Dnscrypt => {
            let key = stamp.part().context(cut)?;
            let key = key.try_into().ok().context("the key in the stamp is wrong")?;
            let host = crate::net::host_name(&stamp.text().context(cut)?);
            ensure!(at.is_some(), "the stamp has no IP address");
            Server { key, ..plain(protocol, host.context("the stamp has no name")?, port) }
        }
        _ => {
            stamp.hashes().context(cut)?;
            let (host, own) = parse_host(&stamp.text().context(cut)?, port)?;
            let path = match protocol {
                Protocol::Https => check_path(&stamp.text().context(cut)?)?,
                _ => String::new(),
            };
            Server { path, ..plain(protocol, host, own) }
        }
    };
    let addresses = at.map(|at| SocketAddr::new(at.ip(), server.port)).into_iter().collect();
    Ok(Server { addresses, ..server })
}

struct Stamp<'a>(&'a [u8]);

impl<'a> Stamp<'a> {
    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let (part, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(part)
    }
    fn part(&mut self) -> Option<&'a [u8]> {
        let length = self.take(1)?[0];
        self.take(length.into())
    }
    fn text(&mut self) -> Option<String> {
        String::from_utf8(self.part()?.to_vec()).ok()
    }
    /// Of certificates, which are skipped: the usual check of them happens anyway. The
    /// highest bit of a length says that another one follows.
    fn hashes(&mut self) -> Option<()> {
        loop {
            let length = self.take(1)?[0];
            self.take((length & 0x7f).into())?;
            if length & 0x80 == 0 {
                return Some(());
            }
        }
    }
}

/// The form for URLs, without `=` at the end.
fn base64(text: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(text.len() * 3 / 4);
    let (mut value, mut bits) = (0u32, 0);
    for letter in text.trim_end_matches('=').bytes() {
        let six = match letter {
            b'A'..=b'Z' => letter - b'A',
            b'a'..=b'z' => letter - b'a' + 26,
            b'0'..=b'9' => letter - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        value = (value << 6 | u32::from(six)) & 0xffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((value >> bits) as u8);
        }
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(text: &str) -> (String, Vec<String>) {
        let server = Server::parse(text).unwrap_or_else(|problem| panic!("{text}: {problem:#}"));
        (server.to_string(), server.addresses.iter().map(ToString::to_string).collect())
    }

    #[test]
    fn what_a_user_can_type() {
        for (text, url, addresses) in [
            ("1.1.1.1", "udp://1.1.1.1", &["1.1.1.1:53"][..]),
            ("2620:fe::fe", "udp://[2620:fe::fe]", &["[2620:fe::fe]:53"]),
            ("tcp://9.9.9.9:5353", "tcp://9.9.9.9:5353", &["9.9.9.9:5353"]),
            ("https://Dns.Example.org/dns-query", "https://dns.example.org/dns-query", &[]),
            ("https://dns.example.org", "https://dns.example.org/", &[]),
            ("h3://a.example/q{?dns} 192.0.2.1", "h3://a.example/q", &["192.0.2.1:443"]),
            (
                " tls://dns.example.org:8853  192.0.2.1 2001:db8::1 ",
                "tls://dns.example.org:8853",
                &["192.0.2.1:8853", "[2001:db8::1]:8853"],
            ),
            ("quic://[2001:db8::1]:784", "quic://[2001:db8::1]:784", &["[2001:db8::1]:784"]),
            ("https://1.1.1.1/dns-query", "https://1.1.1.1/dns-query", &["1.1.1.1:443"]),
        ] {
            let addresses = addresses.iter().map(|one| (*one).to_owned()).collect();
            assert_eq!(shown(text), (url.to_owned(), addresses), "{text}");
        }
    }

    #[test]
    fn mistakes() {
        for text in [
            "",
            "example.org",
            "udp://dns.example.org",
            "http://dns.example.org/dns-query",
            "tls://dns.example.org/path",
            "tls://dns.example.org:0",
            "tls://dns.example.org:port",
            "tls://dns example",
            "tls://[192.0.2.1]",
            "https://dns.example.org/a#b",
            "sdns://",
            "sdns://AAAA",
            "sdns://?",
            "sdns://gQ",
        ] {
            assert!(Server::parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn stamps() {
        let wikimedia =
            "sdns://AgcAAAAAAAAADjE4NS43MS4xMzguMTM4ABF3aWtpbWVkaWEtZG5zLm9yZwovZG5zLXF1ZXJ5";
        let (url, addresses) = shown(wikimedia);
        assert_eq!(url, "https://wikimedia-dns.org/dns-query");
        assert_eq!(addresses, ["185.71.138.138:443"]);
        let tls = "sdns://AwcAAAAAAAAADjE4NS43MS4xMzguMTM4ABF3aWtpbWVkaWEtZG5zLm9yZw";
        assert_eq!(
            shown(tls),
            ("tls://wikimedia-dns.org".into(), vec!["185.71.138.138:853".into()])
        );
        // With the hash of a certificate, and an address that is no name.
        let adguard = "sdns://AgMAAAAAAAAADDk0LjE0MC4xNC4xNCCbNPrD425-Kx_uSEenN2Yi1M4shzeMLqLUY\
                       Ecj3T_2KQw5NC4xNDAuMTQuMTQKL2Rucy1xdWVyeQ";
        assert_eq!(shown(adguard).0, "https://94.140.14.14/dns-query");
        let quad9 = "sdns://AQMAAAAAAAAADDkuOS45Ljk6ODQ0MyBnyEe4yHWM0SAkVUO-dWdG3zTfHYTAC4xHA2jf\
                     gh2GPhkyLmRuc2NyeXB0LWNlcnQucXVhZDkubmV0";
        let server = Server::parse(quad9).unwrap();
        assert_eq!(server.host, "2.dnscrypt-cert.quad9.net");
        assert_eq!(server.addresses, ["9.9.9.9:8443".parse().unwrap()]);
        assert_eq!(server.key[..4], [0x67, 0xc8, 0x47, 0xb8]);
        // Cut off anywhere, it is wrong or something else, but never a panic.
        for length in 7..quad9.len() {
            let _ = Server::parse(&quad9[..length]);
            let _ = Server::parse(&wikimedia[..length.min(wikimedia.len())]);
        }
    }
}
