//! Well-known servers. What is said here about each comes from its own pages, and each
//! protocol was tried (in January 2027; `snitch-dns check` does it again).

use super::{Protocol, Server};
use crate::i18n;
use anyhow::{Context, Result, ensure};
use std::net::{IpAddr, SocketAddr};

/// What a provider does not answer. Others get the truth.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Filters {
    pub malware: bool,
    /// And trackers.
    pub ads: bool,
    pub adult: bool,
}

impl Filters {
    /// `Blocks malware, adult sites`
    pub fn text(self) -> String {
        let parts = [
            (self.malware, "dns-filters-malware"),
            (self.ads, "dns-filters-ads"),
            (self.adult, "dns-filters-adult"),
        ];
        let parts: Vec<_> =
            parts.iter().filter(|(on, _)| *on).map(|(_, key)| i18n::text(key)).collect();
        match parts.is_empty() {
            true => i18n::text("dns-filters-nothing"),
            false => parts.join(&format!("{} ", i18n::text("manage-comma"))),
        }
    }
}

/// What a provider keeps, by its own statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keeps {
    Nothing,
    /// Nothing that says who asked.
    Anonymous,
    /// Deleted after about a day, without the whole address.
    Day,
    /// With the address for up to two days, and without it forever.
    TwoDays,
    /// What the user chose there.
    Yours,
    /// It does not say so clearly.
    Unclear,
}

impl Keeps {
    /// Of its text in `locales/`.
    pub fn key(self) -> &'static str {
        match self {
            Self::Nothing => "dns-keeps-nothing",
            Self::Anonymous => "dns-keeps-anonymous",
            Self::Day => "dns-keeps-day",
            Self::TwoDays => "dns-keeps-two-days",
            Self::Yours => "dns-keeps-yours",
            Self::Unclear => "dns-keeps-unclear",
        }
    }
}

#[derive(Debug)]
pub struct Provider {
    /// In the settings, so it never changes.
    pub id: &'static str,
    name: &'static str,
    /// One of several of this provider, as a key in `locales/`.
    variant: &'static str,
    pub filters: Filters,
    pub keeps: Keeps,
    /// Where it says so.
    pub website: &'static str,
    /// Needs the number of the user's own settings there.
    pub needs_id: bool,
    addresses: &'static [&'static str],
    /// Where the encrypted ones are, if somewhere else.
    encrypted: &'static [&'static str],
    /// The names in its certificates.
    tls: &'static str,
    quic: &'static str,
    /// With the path.
    https: &'static str,
    http3: bool,
    dnscrypt: &'static [&'static str],
    /// Without encryption.
    plain: bool,
}

const NOTHING: Filters = Filters { malware: false, ads: false, adult: false };
const MALWARE: Filters = Filters { malware: true, ..NOTHING };
const ADS: Filters = Filters { ads: true, ..MALWARE };
const ADULT: Filters = Filters { adult: true, ..MALWARE };
const ALL: Filters = Filters { adult: true, ..ADS };

const BASE: Provider = Provider {
    id: "",
    name: "",
    variant: "",
    filters: NOTHING,
    keeps: Keeps::Unclear,
    website: "",
    needs_id: false,
    addresses: &[],
    encrypted: &[],
    tls: "",
    quic: "",
    https: "",
    http3: false,
    dnscrypt: &[],
    plain: true,
};

const CLOUDFLARE: Provider = Provider {
    name: "Cloudflare",
    keeps: Keeps::Day,
    website: "https://developers.cloudflare.com/1.1.1.1/privacy/public-dns-resolver/",
    http3: true,
    ..BASE
};
const QUAD9: Provider = Provider {
    name: "Quad9",
    keeps: Keeps::Anonymous,
    website: "https://quad9.net/service/privacy/",
    http3: true,
    ..BASE
};
const ADGUARD: Provider = Provider {
    name: "AdGuard",
    keeps: Keeps::Anonymous,
    website: "https://adguard-dns.io/en/privacy.html",
    http3: true,
    ..BASE
};
const OPENDNS: Provider =
    Provider { name: "OpenDNS", website: "https://www.opendns.com/setupguide/", ..BASE };
const CLEANBROWSING: Provider = Provider {
    name: "CleanBrowsing",
    keeps: Keeps::Anonymous,
    website: "https://cleanbrowsing.org/privacy",
    ..BASE
};
const CONTROL_D: Provider = Provider {
    name: "Control D",
    keeps: Keeps::Nothing,
    website: "https://docs.controld.com/docs/free-dns",
    encrypted: &["76.76.2.11", "2606:1a40::11"],
    http3: true,
    ..BASE
};
const DNS4EU: Provider = Provider {
    name: "DNS4EU",
    keeps: Keeps::Anonymous,
    website: "https://www.joindns4.eu/for-public",
    ..BASE
};

pub const PROVIDERS: &[Provider] = &[
    Provider {
        id: "quad9",
        filters: MALWARE,
        addresses: &["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"],
        tls: "dns.quad9.net",
        quic: "dns.quad9.net",
        https: "dns.quad9.net/dns-query",
        dnscrypt: &[
            "AQMAAAAAAAAADDkuOS45Ljk6ODQ0MyBnyEe4yHWM0SAkVUO-dWdG3zTfHYTAC4xHA2jfgh2GPhkyLmRuc2NyeXB0LWNlcnQucXVhZDkubmV0",
            "AQMAAAAAAAAAFDE0OS4xMTIuMTEyLjExMjo4NDQzIGfIR7jIdYzRICRVQ751Z0bfNN8dhMALjEcDaN-CHYY-GTIuZG5zY3J5cHQtY2VydC5xdWFkOS5uZXQ",
        ],
        ..QUAD9
    },
    Provider {
        id: "quad9-unfiltered",
        variant: "dns-variant-unfiltered",
        addresses: &["9.9.9.10", "149.112.112.10", "2620:fe::10", "2620:fe::fe:10"],
        tls: "dns10.quad9.net",
        quic: "dns10.quad9.net",
        https: "dns10.quad9.net/dns-query",
        dnscrypt: &[
            "AQcAAAAAAAAADTkuOS45LjEwOjg0NDMgZ8hHuMh1jNEgJFVDvnVnRt803x2EwAuMRwNo34Idhj4ZMi5kbnNjcnlwdC1jZXJ0LnF1YWQ5Lm5ldA",
        ],
        ..QUAD9
    },
    Provider {
        id: "cloudflare",
        addresses: &["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"],
        tls: "one.one.one.one",
        https: "cloudflare-dns.com/dns-query",
        ..CLOUDFLARE
    },
    Provider {
        id: "cloudflare-security",
        variant: "dns-variant-security",
        filters: MALWARE,
        addresses: &["1.1.1.2", "1.0.0.2", "2606:4700:4700::1112", "2606:4700:4700::1002"],
        tls: "security.cloudflare-dns.com",
        https: "security.cloudflare-dns.com/dns-query",
        ..CLOUDFLARE
    },
    Provider {
        id: "cloudflare-family",
        variant: "dns-variant-family",
        filters: ADULT,
        addresses: &["1.1.1.3", "1.0.0.3", "2606:4700:4700::1113", "2606:4700:4700::1003"],
        tls: "family.cloudflare-dns.com",
        https: "family.cloudflare-dns.com/dns-query",
        ..CLOUDFLARE
    },
    Provider {
        id: "google",
        name: "Google",
        keeps: Keeps::TwoDays,
        website: "https://developers.google.com/speed/public-dns/privacy",
        addresses: &["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"],
        tls: "dns.google",
        https: "dns.google/dns-query",
        http3: true,
        ..BASE
    },
    Provider {
        id: "adguard",
        filters: ADS,
        addresses: &["94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"],
        tls: "dns.adguard-dns.com",
        quic: "dns.adguard-dns.com",
        https: "dns.adguard-dns.com/dns-query",
        dnscrypt: &[
            "AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20",
            "AQMAAAAAAAAAETk0LjE0MC4xNS4xNTo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20",
        ],
        ..ADGUARD
    },
    Provider {
        id: "adguard-family",
        variant: "dns-variant-family",
        filters: ALL,
        addresses: &["94.140.14.15", "94.140.15.16", "2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"],
        tls: "family.adguard-dns.com",
        quic: "family.adguard-dns.com",
        https: "family.adguard-dns.com/dns-query",
        dnscrypt: &[
            "AQMAAAAAAAAAETk0LjE0MC4xNC4xNTo1NDQzILgxXdexS27jIKRw3C7Wsao5jMnlhvhdRUXWuMm1AFq6ITIuZG5zY3J5cHQuZmFtaWx5Lm5zMS5hZGd1YXJkLmNvbQ",
            "AQMAAAAAAAAAETk0LjE0MC4xNS4xNjo1NDQzILgxXdexS27jIKRw3C7Wsao5jMnlhvhdRUXWuMm1AFq6ITIuZG5zY3J5cHQuZmFtaWx5Lm5zMS5hZGd1YXJkLmNvbQ",
        ],
        ..ADGUARD
    },
    Provider {
        id: "adguard-unfiltered",
        variant: "dns-variant-unfiltered",
        addresses: &["94.140.14.140", "94.140.14.141", "2a10:50c0::1:ff", "2a10:50c0::2:ff"],
        tls: "unfiltered.adguard-dns.com",
        quic: "unfiltered.adguard-dns.com",
        https: "unfiltered.adguard-dns.com/dns-query",
        dnscrypt: &[
            "AQcAAAAAAAAAEjk0LjE0MC4xNC4xNDA6NTQ0MyC16ETWuDo-PhJo62gfvqcN48X6aNvWiBQdvy7AZrLa-iUyLmRuc2NyeXB0LnVuZmlsdGVyZWQubnMxLmFkZ3VhcmQuY29t",
        ],
        ..ADGUARD
    },
    Provider {
        id: "dns4eu",
        filters: MALWARE,
        addresses: &[
            "86.54.11.1",
            "86.54.11.201",
            "2a13:1001::86:54:11:1",
            "2a13:1001::86:54:11:201",
        ],
        tls: "protective.joindns4.eu",
        https: "protective.joindns4.eu/dns-query",
        ..DNS4EU
    },
    Provider {
        id: "dns4eu-ads",
        variant: "dns-variant-ads",
        filters: ADS,
        addresses: &[
            "86.54.11.13",
            "86.54.11.213",
            "2a13:1001::86:54:11:13",
            "2a13:1001::86:54:11:213",
        ],
        tls: "noads.joindns4.eu",
        https: "noads.joindns4.eu/dns-query",
        ..DNS4EU
    },
    Provider {
        id: "dns4eu-family",
        variant: "dns-variant-family",
        filters: ADULT,
        addresses: &[
            "86.54.11.12",
            "86.54.11.212",
            "2a13:1001::86:54:11:12",
            "2a13:1001::86:54:11:212",
        ],
        tls: "child.joindns4.eu",
        https: "child.joindns4.eu/dns-query",
        ..DNS4EU
    },
    Provider {
        id: "dns4eu-unfiltered",
        variant: "dns-variant-unfiltered",
        addresses: &["86.54.11.100", "86.54.11.200", "2a13:1001::86:54:11:100"],
        tls: "unfiltered.joindns4.eu",
        https: "unfiltered.joindns4.eu/dns-query",
        ..DNS4EU
    },
    Provider {
        id: "controld",
        variant: "dns-variant-unfiltered",
        addresses: &["76.76.2.0", "76.76.10.0", "2606:1a40::", "2606:1a40:1::"],
        tls: "p0.freedns.controld.com",
        quic: "p0.freedns.controld.com",
        https: "freedns.controld.com/p0",
        ..CONTROL_D
    },
    Provider {
        id: "controld-security",
        variant: "dns-variant-security",
        filters: MALWARE,
        addresses: &["76.76.2.1", "76.76.10.1", "2606:1a40::1", "2606:1a40:1::1"],
        tls: "p1.freedns.controld.com",
        quic: "p1.freedns.controld.com",
        https: "freedns.controld.com/p1",
        ..CONTROL_D
    },
    Provider {
        id: "controld-ads",
        variant: "dns-variant-ads",
        filters: ADS,
        addresses: &["76.76.2.2", "76.76.10.2", "2606:1a40::2", "2606:1a40:1::2"],
        tls: "p2.freedns.controld.com",
        quic: "p2.freedns.controld.com",
        https: "freedns.controld.com/p2",
        ..CONTROL_D
    },
    Provider {
        id: "controld-family",
        variant: "dns-variant-family",
        filters: ALL,
        addresses: &["76.76.2.4", "76.76.10.4", "2606:1a40::4", "2606:1a40:1::4"],
        tls: "family.freedns.controld.com",
        quic: "family.freedns.controld.com",
        https: "freedns.controld.com/family",
        ..CONTROL_D
    },
    Provider {
        id: "nextdns",
        name: "NextDNS",
        keeps: Keeps::Yours,
        website: "https://nextdns.io/privacy",
        needs_id: true,
        addresses: &["45.90.28.0", "45.90.30.0", "2a07:a8c0::", "2a07:a8c1::"],
        tls: "{id}.dns.nextdns.io",
        quic: "{id}.dns.nextdns.io",
        https: "dns.nextdns.io/{id}",
        http3: true,
        // These only know the address of who asks.
        plain: false,
        ..BASE
    },
    Provider {
        id: "opendns",
        filters: MALWARE,
        addresses: &["208.67.222.222", "208.67.220.220", "2620:119:35::35", "2620:119:53::53"],
        tls: "dns.opendns.com",
        https: "doh.opendns.com/dns-query",
        dnscrypt: &[
            "AQEAAAAAAAAADjIwOC42Ny4yMjAuMjIwILc1EUAgbyJdPivYItf9aR6hwzzI1maNDL4Ev6vKQ_t5GzIuZG5zY3J5cHQtY2VydC5vcGVuZG5zLmNvbQ",
        ],
        ..OPENDNS
    },
    Provider {
        id: "opendns-family",
        variant: "dns-variant-family",
        filters: ADULT,
        addresses: &["208.67.222.123", "208.67.220.123"],
        tls: "familyshield.opendns.com",
        https: "doh.familyshield.opendns.com/dns-query",
        dnscrypt: &[
            "AQEAAAAAAAAADjIwOC42Ny4yMjAuMTIzILc1EUAgbyJdPivYItf9aR6hwzzI1maNDL4Ev6vKQ_t5GzIuZG5zY3J5cHQtY2VydC5vcGVuZG5zLmNvbQ",
        ],
        ..OPENDNS
    },
    Provider {
        id: "cleanbrowsing-security",
        variant: "dns-variant-security",
        filters: MALWARE,
        addresses: &["185.228.168.9", "185.228.169.9", "2a0d:2a00:1::2", "2a0d:2a00:2::2"],
        tls: "security-filter-dns.cleanbrowsing.org",
        https: "doh.cleanbrowsing.org/doh/security-filter/",
        dnscrypt: &[
            "AQIAAAAAAAAAEjE4NS4yMjguMTY4Ljk6ODQ0MyC8rDL61UNpFx8IMtYHUCfDIIzu8Ojpn5QY3HdgZdSPKRFjbGVhbmJyb3dzaW5nLm9yZw",
        ],
        ..CLEANBROWSING
    },
    Provider {
        id: "cleanbrowsing-family",
        variant: "dns-variant-family",
        filters: ADULT,
        addresses: &["185.228.168.168", "185.228.169.168", "2a0d:2a00:1::", "2a0d:2a00:2::"],
        tls: "family-filter-dns.cleanbrowsing.org",
        https: "doh.cleanbrowsing.org/doh/family-filter/",
        dnscrypt: &[
            "AQIAAAAAAAAAFDE4NS4yMjguMTY4LjE2ODo4NDQzILysMvrVQ2kXHwgy1gdQJ8MgjO7w6OmflBjcd2Bl1I8pEWNsZWFuYnJvd3Npbmcub3Jn",
        ],
        ..CLEANBROWSING
    },
    Provider {
        id: "dns-sb",
        name: "DNS.SB",
        keeps: Keeps::Nothing,
        website: "https://dns.sb/privacy/",
        addresses: &["185.222.222.222", "45.11.45.11", "2a09::", "2a11::"],
        tls: "dot.sb",
        https: "doh.dns.sb/dns-query",
        ..BASE
    },
    Provider {
        id: "wikimedia",
        name: "Wikimedia",
        keeps: Keeps::Nothing,
        website: "https://meta.wikimedia.org/wiki/Wikimedia_DNS",
        addresses: &["185.71.138.138", "2001:67c:930::1"],
        tls: "wikimedia-dns.org",
        https: "wikimedia-dns.org/dns-query",
        plain: false,
        ..BASE
    },
];

pub fn provider(id: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|provider| provider.id == id)
}

/// The only letters that a number of NextDNS has. It becomes part of a name and a path.
fn is_id(id: &str) -> bool {
    (1..=32).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

impl Provider {
    /// `Cloudflare (family)`
    pub fn title(&self) -> String {
        match self.variant {
            "" => self.name.to_owned(),
            variant => format!("{} ({})", self.name, i18n::text(variant)),
        }
    }

    pub fn protocols(&self) -> Vec<Protocol> {
        let has = |protocol: &Protocol| match protocol {
            Protocol::Https => !self.https.is_empty(),
            Protocol::Http3 => self.http3,
            Protocol::Tls => !self.tls.is_empty(),
            Protocol::Quic => !self.quic.is_empty(),
            Protocol::Dnscrypt => !self.dnscrypt.is_empty(),
            Protocol::Udp | Protocol::Tcp => self.plain,
        };
        Protocol::ALL.into_iter().filter(has).collect()
    }

    pub fn server(&self, protocol: Protocol, id: &str) -> Result<Server> {
        let name = self.name;
        ensure!(
            self.protocols().contains(&protocol),
            "{name} does not offer {} here",
            protocol.name()
        );
        ensure!(!self.needs_id || is_id(id), "{name} needs the ID of your settings there");
        if protocol == Protocol::Dnscrypt {
            let mut servers = Vec::new();
            for stamp in self.dnscrypt {
                servers.push(Server::parse(&format!("sdns://{stamp}"))?);
            }
            let addresses = servers.iter().flat_map(|server| server.addresses.clone()).collect();
            let first = servers.pop().context("no stamp")?;
            return Ok(Server { addresses, ..first });
        }
        let host = match protocol {
            Protocol::Https | Protocol::Http3 => self.https,
            Protocol::Tls => self.tls,
            Protocol::Quic => self.quic,
            _ => self.addresses[0],
        };
        let host = host.replace("{id}", &id.to_lowercase());
        let slash = host.find('/').unwrap_or(host.len());
        let (host, path) = host.split_at(slash);
        let port = protocol.port();
        let other = protocol.encrypted() && !self.encrypted.is_empty();
        let addresses = if other { self.encrypted } else { self.addresses };
        let addresses = addresses.iter().filter_map(|one| one.parse::<IpAddr>().ok());
        Ok(Server {
            protocol,
            addresses: addresses.map(|address| SocketAddr::new(address, port)).collect(),
            host: host.to_owned(),
            port,
            path: path.to_owned(),
            key: [0; 32],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn all_are_complete() {
        let ids: HashSet<&str> = PROVIDERS.iter().map(|provider| provider.id).collect();
        assert_eq!(ids.len(), PROVIDERS.len());
        for provider in PROVIDERS {
            let id = if provider.needs_id { "abc123" } else { "" };
            assert!(provider.website.starts_with("https://"), "{}", provider.id);
            for protocol in provider.protocols() {
                let server = provider.server(protocol, id).unwrap();
                assert!(!server.host.contains(['{', '/']), "{server}");
                assert!(!server.addresses.is_empty(), "{server}");
                let written = [provider.addresses.len(), provider.encrypted.len()];
                let count = server.addresses.len();
                assert!(protocol == Protocol::Dnscrypt || written.contains(&count), "{server}");
                // What is shown can be typed.
                if protocol != Protocol::Dnscrypt {
                    assert_eq!(Server::parse(&server.to_string()).unwrap().host, server.host);
                }
            }
        }
    }

    #[test]
    fn an_id_is_no_way_to_another_server() {
        let next = provider("nextdns").unwrap();
        let server = next.server(Protocol::Tls, "ABC123").unwrap();
        assert_eq!(server.to_string(), "tls://abc123.dns.nextdns.io");
        for wrong in ["", "a.evil.example/", "a b", "../x"] {
            assert!(next.server(Protocol::Https, wrong).is_err(), "{wrong}");
        }
    }
}
