//! Which name an address was looked up under: from the answers of name servers, and from
//! systemd-resolved, which programs can also ask without the network.

use serde_json::Value;
use snitch_core::net::{canonical, host_name};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::net::UnixStream;
use std::time::Duration;

const LIMIT: usize = 100_000;

#[derive(Default)]
pub struct Names {
    names: HashMap<IpAddr, (String, u64)>,
    clock: u64,
}

impl Names {
    pub fn learn(&mut self, name: &str, addresses: &[IpAddr]) {
        if self.names.len() > LIMIT {
            let middle = self.clock.saturating_sub(LIMIT as u64 / 2);
            self.names.retain(|_, (_, time)| *time > middle);
        }
        for address in addresses {
            self.clock += 1;
            self.names.insert(canonical(*address), (name.to_owned(), self.clock));
        }
    }

    pub fn of(&self, address: IpAddr) -> Option<&str> {
        self.names.get(&address).map(|(name, _)| name.as_str())
    }
}

const MONITOR: &str = "/run/systemd/resolve/io.systemd.Resolve.Monitor";

/// Follows systemd-resolved for as long as the service runs, and tries again when that
/// restarts. Does nothing on a system without it.
pub fn follow_resolved(each: impl Fn(String, Vec<IpAddr>)) {
    loop {
        if std::path::Path::new(MONITOR).exists()
            && let Err(problem) = subscribe(&each)
        {
            eprintln!("systemd-resolved: {problem:#}");
        }
        std::thread::sleep(Duration::from_secs(10));
    }
}

fn subscribe(each: &impl Fn(String, Vec<IpAddr>)) -> anyhow::Result<()> {
    let mut stream = UnixStream::connect(MONITOR)?;
    stream.write_all(
        b"{\"method\":\"io.systemd.Resolve.Monitor.SubscribeQueryResults\",\"more\":true}\0",
    )?;
    let mut stream = BufReader::new(stream);
    let mut message = Vec::new();
    while stream.read_until(0, &mut message)? > 0 {
        message.pop();
        let value: Value = serde_json::from_slice(&message)?;
        message.clear();
        if let Some(error) = value.get("error") {
            anyhow::bail!("{error}");
        }
        if let Some((name, addresses)) = answer(&value["parameters"]) {
            each(name, addresses);
        }
    }
    Ok(())
}

fn answer(value: &Value) -> Option<(String, Vec<IpAddr>)> {
    let name = host_name(value["question"].get(0)?["name"].as_str()?)?;
    let addresses = value["answer"].as_array()?.iter().filter_map(|answer| {
        let bytes: Vec<u8> = answer["rr"]["address"]
            .as_array()?
            .iter()
            .filter_map(|byte| byte.as_u64()?.try_into().ok())
            .collect();
        match bytes.len() {
            4 => Some(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?).into()),
            16 => Some(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?).into()),
            _ => None,
        }
    });
    Some((name, addresses.collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_of_resolved() {
        let value = serde_json::json!({
            "state": "success",
            "question": [{"class": 1, "type": 1, "name": "example.com"}],
            "answer": [
                {"rr": {"key": {"type": 1, "name": "example.com"}, "address": [1, 2, 3, 4]}},
                {"raw": "AAAA"},
            ],
        });
        let (name, addresses) = answer(&value).unwrap();
        assert_eq!(name, "example.com");
        assert_eq!(addresses, ["1.2.3.4".parse::<IpAddr>().unwrap()]);
        assert!(answer(&serde_json::json!({"state": "errno"})).is_none());
    }

    #[test]
    fn the_last_name_counts() {
        let mut names = Names::default();
        let address = ["::ffff:1.2.3.4".parse().unwrap()];
        names.learn("a.com", &address);
        names.learn("b.com", &address);
        assert_eq!(names.of("1.2.3.4".parse().unwrap()), Some("b.com"));
    }
}
