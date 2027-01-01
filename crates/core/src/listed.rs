//! What all block lists together say about a server, and a memory of it.
//!
//! Programs connect to the same few servers again and again, and most are on no list, which
//! takes the longest to find out: each list is asked about each part of the name. When a rule
//! changes, everything in the history is asked again.

use crate::blocklist::Match;
use crate::rules::ActiveList;
use std::collections::HashMap;
use std::net::IpAddr;

/// The list, and what it has.
pub type Listed = Option<(u64, Match)>;

/// Without the memory.
pub fn find(lists: &[ActiveList], host: Option<&str>, address: IpAddr) -> Listed {
    by_address(lists, address).or_else(|| by_name(lists, host?))
}

fn by_address(lists: &[ActiveList], address: IpAddr) -> Listed {
    let active = lists.iter().rev().find(|active| active.list.has_address(address))?;
    Some((active.id, Match::Address))
}

fn by_name(lists: &[ActiveList], host: &str) -> Listed {
    let found = lists.iter().filter_map(|active| Some((active.id, active.list.find_name(host)?)));
    found.max_by_key(|(_, what)| *what)
}

/// This many names, and up to as many that were not asked for since.
const MOST: usize = 8192;

/// Names only. An address is found at once, and a name can have very many.
#[derive(Default)]
pub struct Memory {
    /// The lists that it is about: their ID and [stamp](crate::blocklist::Blocklist::stamp).
    lists: Vec<(u64, u64)>,
    recent: HashMap<Box<str>, Listed>,
    /// Goes when there are too many recent ones. What is asked for again is recent.
    before: HashMap<Box<str>, Listed>,
}

impl Memory {
    pub fn find(&mut self, lists: &[ActiveList], host: Option<&str>, address: IpAddr) -> Listed {
        // Each time, so that nobody has to remember to tell when a list is another.
        let now = || lists.iter().map(|active| (active.id, active.list.stamp()));
        if !now().eq(self.lists.iter().copied()) {
            *self = Self { lists: now().collect(), ..Self::default() };
        }
        if let Some(found) = by_address(lists, address) {
            return Some(found);
        }
        let host = host?;
        if let Some(known) = self.recent.get(host) {
            return *known;
        }
        let (name, found) = match self.before.remove_entry(host) {
            Some(known) => known,
            None => (host.into(), by_name(lists, host)),
        };
        if self.recent.len() >= MOST {
            self.before = std::mem::take(&mut self.recent);
        }
        self.recent.insert(name, found);
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocklist::{Blocklist, Names};

    const NOWHERE: &str = "203.0.113.1";

    fn ask(memory: &mut Memory, lists: &[ActiveList], host: &str) -> Listed {
        let address = NOWHERE.parse().unwrap();
        let found = memory.find(lists, Some(host), address);
        assert_eq!(found, find(lists, Some(host), address), "{host}");
        assert_eq!(found, memory.find(lists, Some(host), address), "{host}, again");
        found
    }

    #[test]
    fn the_most_exact_list_is_named() {
        let domain = Blocklist::parse("example.com", Names::Domains);
        let below = Blocklist::parse("ads.example.com\n9.9.9.9", Names::Domains);
        let host = Blocklist::parse("a.ads.example.com", Names::Hosts);
        let lists = [(1, &host), (2, &below), (3, &domain)];
        let lists = lists.map(|(id, list)| ActiveList { id, list });
        let memory = &mut Memory::default();
        assert_eq!(ask(memory, &lists, "a.ads.example.com"), Some((1, Match::Host)));
        assert_eq!(ask(memory, &lists, "b.ads.example.com"), Some((2, Match::Domain(3))));
        assert_eq!(ask(memory, &lists, "www.example.com"), Some((3, Match::Domain(2))));
        assert_eq!(ask(memory, &lists, "example.net"), None);
        // The name is known, but the address is another.
        let address = "9.9.9.9".parse().unwrap();
        assert_eq!(memory.find(&lists, Some("example.net"), address), Some((2, Match::Address)));
        assert_eq!(memory.find(&lists, None, address), Some((2, Match::Address)));
    }

    #[test]
    fn another_list_is_noticed() {
        let mut list = Blocklist::parse("example.com", Names::Domains);
        let memory = &mut Memory::default();
        let host = "www.example.com";
        assert!(ask(memory, &[ActiveList { id: 1, list: &list }], host).is_some());
        assert!(ask(memory, &[], host).is_none(), "it was turned off");
        assert!(ask(memory, &[ActiveList { id: 1, list: &list }], host).is_some());
        list.set_names(Names::Hosts);
        assert!(ask(memory, &[ActiveList { id: 1, list: &list }], host).is_none());
        let update = Blocklist::parse("www.example.com", Names::Hosts);
        assert!(ask(memory, &[ActiveList { id: 1, list: &update }], host).is_some());
    }

    #[test]
    fn it_has_an_end() {
        let list = Blocklist::parse("example.com", Names::Domains);
        let lists = [ActiveList { id: 1, list: &list }];
        let mut memory = Memory::default();
        for at in 0..MOST * 3 {
            let address = NOWHERE.parse().unwrap();
            memory.find(&lists, Some(&format!("n{at}.example.net")), address);
            // In use all the time.
            memory.find(&lists, Some("www.example.com"), address);
            assert!(memory.recent.len() <= MOST && memory.before.len() <= MOST);
        }
        assert!(memory.recent.contains_key("www.example.com"));
    }
}
