//! Where this computer is: in which network, and about where on earth.

use snitch_core::protocol::Network;
use std::fs;
use std::net::Ipv4Addr;

/// The router of the default route, and its interface.
fn gateway(routes: &str) -> Option<(Ipv4Addr, &str)> {
    let mut best: Option<(u32, Ipv4Addr, &str)> = None;
    for line in routes.lines().skip(1) {
        let words: Vec<&str> = line.split_whitespace().collect();
        let [interface, "00000000", router, _, _, _, metric, "00000000", ..] = words[..] else {
            continue;
        };
        let (Ok(router), Ok(metric)) = (u32::from_str_radix(router, 16), metric.parse()) else {
            continue;
        };
        if router != 0 && best.is_none_or(|(lowest, ..)| metric < lowest) {
            best = Some((metric, Ipv4Addr::from(router.to_ne_bytes()), interface));
        }
    }
    best.map(|(_, router, interface)| (router, interface))
}

fn hardware(neighbours: &str, address: Ipv4Addr) -> Option<&str> {
    let address = address.to_string();
    neighbours.lines().skip(1).find_map(|line| {
        let words: Vec<&str> = line.split_whitespace().collect();
        let hardware = *words.get(3)?;
        (words[0] == address && hardware != "00:00:00:00:00:00").then_some(hardware)
    })
}

pub fn current() -> Option<Network> {
    let routes = fs::read_to_string("/proc/net/route").ok()?;
    let (router, interface) = gateway(&routes)?;
    let neighbours = fs::read_to_string("/proc/net/arp").ok()?;
    let id = hardware(&neighbours, router)?.to_owned();
    Some(Network { id, name: format!("{router} ({interface})") })
}

/// For computers that are set to UTC.
const GREENWICH: (f64, f64) = (51.48, 0.0);

/// The city that the time zone is named after. Nothing else here knows a place, and
/// asking someone on the internet would tell them.
pub fn home() -> (f64, f64) {
    let zone = std::env::var("TZ").ok().filter(|zone| zone.contains('/')).or_else(|| {
        let path = fs::read_link("/etc/localtime").ok()?;
        Some(path.to_str()?.split_once("zoneinfo/")?.1.to_owned())
    });
    zone.and_then(|zone| place(&zone)).unwrap_or(GREENWICH)
}

fn place(zone: &str) -> Option<(f64, f64)> {
    let zone = zone.trim_start_matches("posix/").trim_start_matches("right/");
    include_str!("../data/zones.tsv").lines().find_map(|line| {
        let mut words = line.split('\t');
        let (name, latitude, longitude) = (words.next()?, words.next()?, words.next()?);
        (name == zone).then_some((latitude.parse().ok()?, longitude.parse().ok()?))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes() {
        let routes = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n\
            wlan0\t00000000\t0102A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
            eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
            eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";
        let (router, interface) = gateway(routes).unwrap();
        assert_eq!((router.to_string().as_str(), interface), ("192.168.1.1", "eth0"));
        let neighbours = "IP address HW type Flags HW address Mask Device\n\
            192.168.1.1 0x1 0x2 aa:bb:cc:dd:ee:ff * eth0\n";
        assert_eq!(hardware(neighbours, router), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(gateway("Iface\n"), None);
    }

    #[test]
    fn places() {
        let (latitude, longitude) = place("Africa/Cairo").unwrap();
        assert!((latitude - 30.0).abs() < 0.2 && (longitude - 31.2).abs() < 0.2);
        assert!(place("Europe/Vienna").is_some());
        assert_eq!(place("Nowhere/City"), None);
    }
}
