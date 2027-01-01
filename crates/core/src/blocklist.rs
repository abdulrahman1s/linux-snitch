//! Lists of addresses and names to deny, in the forms in which they are published.
//!
//! Some have millions of names, and the first packet of a connection waits for the answer.
//! So a name is kept only as its hash of 64 bits. They are in order, in one block of memory
//! that is also the file: about 6 bytes for a name, and nothing to build when the service
//! starts. The hash has a secret key, so nobody can find a name that is taken for another, and
//! by chance that happens once in a million million lookups of the largest lists.

use crate::net::{Range, host_name};
use anyhow::{Result, ensure};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::BufRead;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

/// What a list says about names: only these, or also everything below them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Names {
    /// As in `/etc/hosts`.
    Hosts,
    #[default]
    Domains,
}

pub fn check_url(url: &str) -> Result<()> {
    // Someone on the way could change what is sent without encryption.
    ensure!(url.starts_with("https://"), "the address has to start with https://");
    Ok(())
}

/// What it says, in the form of its file: [`MAGIC`], the key, how many there are of each
/// kind, where it is from, and the tables. Numbers begin with their highest byte, so their
/// order is that of their bytes.
#[derive(Debug)]
pub struct Blocklist {
    data: Box<[u8]>,
    names: Names,
    stamp: u64,
    key: Key,
    source: (usize, usize),
    /// From files such as `/etc/hosts`: only these.
    hosts: Hashes,
    /// Marked as domains: also what is below them.
    domains: Hashes,
    /// Without a mark. [`Names`] says what they are.
    plain: Hashes,
    /// From the first to the last. None touches another.
    short: Table,
    long: Table,
}

const MAGIC: &[u8; 8] = b"SNITCHL1";
const COUNTS: usize = MAGIC.len() + 16;
const HEADER: usize = COUNTS + 6 * 4;
/// Two addresses.
const SHORT: usize = 8;
const LONG: usize = 32;

type Key = (u64, u64);

/// Part of the data: records of one size.
#[derive(Clone, Copy, Debug, Default)]
struct Table {
    start: usize,
    count: usize,
    width: usize,
}

/// Hashes without their first bytes. Those are the number of a bucket, and an index says
/// where each of these starts.
#[derive(Clone, Copy, Debug, Default)]
struct Hashes {
    index: usize,
    table: Table,
}

/// How many bytes at the start of a hash choose its bucket. Two need an index of 256 KiB,
/// which only many names make up for.
fn bucket_bytes(count: usize) -> usize {
    if count < 1 << 16 { 1 } else { 2 }
}

/// The later ones are more exact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Match {
    /// This many parts of the name are on the list.
    Domain(usize),
    Host,
    Address,
}

impl Blocklist {
    pub fn parse(text: &str, names: Names) -> Self {
        // It ends, and is not too large for what it is made for.
        Self::read(text.as_bytes(), names, "", None).expect("a text can be read")
    }

    /// Each line is a name, an address, a range, or an address with names as in
    /// `/etc/hosts`. Anything else is left out: lists from the internet are never perfect.
    /// With the key of the `old` one the same lines make the same data.
    pub fn read(
        mut from: impl BufRead,
        names: Names,
        source: &str,
        old: Option<&Self>,
    ) -> Result<Self> {
        let random = || RandomState::new().build_hasher().finish();
        let mut parts = Parts {
            key: old.map_or_else(|| (random(), random()), |old| old.key),
            ..Parts::default()
        };
        let mut line = Vec::new();
        while from.read_until(b'\n', &mut line)? > 0 {
            parts.add(&String::from_utf8_lossy(&line));
            line.clear();
        }
        Self::open(parts.data(source).into(), names)
    }

    /// What [`data`](Self::data) gave. Damage is found here, so that looking cannot fail.
    pub fn open(data: Box<[u8]>, names: Names) -> Result<Self> {
        ensure!(data.len() >= HEADER && data.starts_with(MAGIC), "this is not a list");
        let count = |at: usize| number(&data, COUNTS + at * 4) as usize;
        let key = |at: usize| {
            let (high, low) = (number(&data, at), number(&data, at + 4));
            u64::from(high) << 32 | u64::from(low)
        };
        let mut end = HEADER;
        let mut next = |count: usize, width: usize| {
            let table = Table { start: end, count, width };
            end += count * width;
            table
        };
        let source = next(count(5), 1);
        let mut hashes = |count: usize| {
            let bytes = bucket_bytes(count);
            let index = next(if count == 0 { 0 } else { (1 << (8 * bytes)) + 1 }, 4).start;
            Hashes { index, table: next(count, 8 - bytes) }
        };
        let (hosts, domains, plain) = (hashes(count(0)), hashes(count(1)), hashes(count(2)));
        let (short, long) = (next(count(3), SHORT), next(count(4), LONG));
        ensure!(end == data.len(), "the list is not complete");
        for hashes in [hosts, domains, plain].iter().filter(|hashes| hashes.table.count > 0) {
            let index = &data[hashes.index..hashes.table.start];
            let mut places = index.as_chunks::<4>().0.iter().map(|place| number(place, 0) as usize);
            ensure!(places.clone().is_sorted(), "the list is damaged");
            ensure!(places.next_back() == Some(hashes.table.count), "the list is damaged");
        }
        Ok(Self {
            key: (key(MAGIC.len()), key(MAGIC.len() + 8)),
            source: (source.start, source.count),
            names,
            stamp: new_stamp(),
            hosts,
            domains,
            plain,
            short,
            long,
            data,
        })
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// What was given when it was read.
    pub fn source(&self) -> &str {
        let (start, length) = self.source;
        std::str::from_utf8(&self.data[start..start + length]).unwrap_or("")
    }

    pub fn set_names(&mut self, names: Names) {
        if self.names != names {
            self.names = names;
            self.stamp = new_stamp();
        }
    }

    /// No other list has it, nor this one after a change.
    pub fn stamp(&self) -> u64 {
        self.stamp
    }

    pub fn len(&self) -> usize {
        let names = [self.hosts, self.domains, self.plain].map(|hashes| hashes.table.count);
        names.iter().sum::<usize>() + self.short.count + self.long.count
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn find(&self, host: Option<&str>, address: IpAddr) -> Option<Match> {
        if self.has_address(address) {
            return Some(Match::Address);
        }
        self.find_name(host?)
    }

    pub fn find_name(&self, mut name: &str) -> Option<Match> {
        let (exact, below) = match self.names {
            Names::Hosts => ([self.hosts, self.plain], [self.domains, Hashes::default()]),
            Names::Domains => ([self.hosts, Hashes::default()], [self.domains, self.plain]),
        };
        let has = |tables: [Hashes; 2], hash| tables.iter().any(|one| self.has(one, hash));
        let mut hash = hash(self.key, name);
        if has(exact, hash) {
            return Some(Match::Host);
        }
        loop {
            if has(below, hash) {
                return Some(Match::Domain(name.split('.').count()));
            }
            name = name.split_once('.')?.1;
            hash = self::hash(self.key, name);
        }
    }

    fn has(&self, hashes: &Hashes, hash: u64) -> bool {
        let Table { start, count, width } = hashes.table;
        if count == 0 {
            return false;
        }
        let bits = 8 * width;
        let bucket = (hash >> bits) as usize;
        let place = |at: usize| number(&self.data, hashes.index + at * 4) as usize;
        let (first, end) = (place(bucket), place(bucket + 1));
        let record = |at: usize| {
            let bytes = &self.data[start + at * width..][..width];
            bytes.iter().fold(0, |number, byte| number << 8 | u64::from(*byte))
        };
        // Hashes are spread evenly, so this one is a few steps from where it should be.
        // To halve the bucket again and again would read more places of the memory.
        let wanted = hash & ((1 << bits) - 1);
        let part = (wanted >> (bits - 16)) as usize;
        let mut at = first + (((end - first) * part) >> 16);
        while at > first && record(at - 1) >= wanted {
            at -= 1;
        }
        while at < end && record(at) < wanted {
            at += 1;
        }
        at < end && record(at) == wanted
    }

    pub fn has_address(&self, address: IpAddr) -> bool {
        let wanted = Range::one(address).first;
        let within = |table: Table, wanted: &[u8]| {
            let records = &self.data[table.start..table.start + table.count * table.width];
            // The last one that does not start after it.
            let at = match search(records, table.width, wanted) {
                Ok(_) => return true,
                Err(0) => return false,
                Err(after) => after - 1,
            };
            let last = &records[at * table.width..][table.width / 2..table.width];
            wanted <= last
        };
        within(self.long, &wanted.to_be_bytes())
            || short(wanted).is_some_and(|wanted| within(self.short, &wanted.to_be_bytes()))
    }
}

fn new_stamp() -> u64 {
    static LAST: AtomicU64 = AtomicU64::new(0);
    LAST.fetch_add(1, Ordering::Relaxed)
}

impl Default for Blocklist {
    fn default() -> Self {
        Self::parse("", Names::default())
    }
}

/// The place of a record that is this, or where it would be.
fn search(records: &[u8], width: usize, wanted: &[u8]) -> Result<usize, usize> {
    let (mut low, mut high) = (0, records.len() / width);
    while low < high {
        let middle = low.midpoint(high);
        match records[middle * width..][..wanted.len()].cmp(wanted) {
            std::cmp::Ordering::Equal => return Ok(middle),
            std::cmp::Ordering::Less => low = middle + 1,
            std::cmp::Ordering::Greater => high = middle,
        }
    }
    Err(low)
}

fn number(data: &[u8], at: usize) -> u32 {
    data[at..at + 4].iter().fold(0, |number, byte| number << 8 | u32::from(*byte))
}

/// SipHash. The one that the standard library offers instead may be another tomorrow, but
/// these are in files.
#[allow(deprecated)]
fn hash(key: Key, name: &str) -> u64 {
    let mut hasher = std::hash::SipHasher::new_with_keys(key.0, key.1);
    hasher.write(name.as_bytes());
    hasher.finish()
}

/// An IPv4 address, out of the form that it has in a [`Range`].
fn short(number: u128) -> Option<u32> {
    let base = Range::one(IpAddr::from([0, 0, 0, 0])).first;
    number.checked_sub(base).and_then(|number| number.try_into().ok())
}

/// A list while it is read.
#[derive(Default)]
struct Parts {
    key: Key,
    hosts: Vec<u64>,
    domains: Vec<u64>,
    plain: Vec<u64>,
    ranges: Vec<Range>,
}

impl Parts {
    fn add(&mut self, line: &str) {
        let key = self.key;
        let hash = |name: String| hash(key, &name);
        let line = line.split(['#', ';']).next().unwrap_or("").trim();
        // `||example.com^`, of lists for ad blockers. Their other rules are about parts
        // of pages, which cannot be seen here.
        if let Some(name) = line.strip_prefix("||").and_then(|rest| rest.strip_suffix('^')) {
            self.domains.extend(host_name(name).map(hash));
            return;
        }
        if line.is_empty() || line.starts_with(['!', '[', '@', '|', '/']) {
            return;
        }
        let mut words = line.split([' ', '\t', ',']).filter(|word| !word.is_empty());
        let Some(first) = words.next() else { return };
        if let Ok(range) = first.parse::<Range>() {
            let mut named = words.peekable();
            if named.peek().is_none() {
                self.ranges.push(range);
            }
            // `0.0.0.0 ads.example.com`, but also `127.0.0.1 localhost`.
            let listed = named.filter_map(host_name).filter(|name| name.contains('.'));
            self.hosts.extend(listed.map(hash));
            return;
        }
        for word in std::iter::once(first).chain(words) {
            let (names, name) = match word.strip_prefix("*.") {
                Some(name) => (&mut self.domains, name),
                None => (&mut self.plain, word),
            };
            names.extend(host_name(name).filter(|name| name.contains('.')).map(hash));
        }
    }

    fn data(self, source: &str) -> Vec<u8> {
        let (short, long): (Vec<Range>, Vec<Range>) = joined(self.ranges)
            .into_iter()
            .partition(|range| short(range.first).is_some() && short(range.last).is_some());
        let names = [self.hosts, self.domains, self.plain].map(|mut hashes| {
            hashes.sort_unstable();
            hashes.dedup();
            hashes
        });
        let counts = names.iter().map(Vec::len);
        let counts = counts.chain([short.len(), long.len(), source.len()]);
        let mut data = MAGIC.to_vec();
        data.extend(self.key.0.to_be_bytes());
        data.extend(self.key.1.to_be_bytes());
        // What is downloaded is limited to far less than what fits in 32 bits.
        data.extend(counts.flat_map(|count| (count as u32).to_be_bytes()));
        data.extend(source.as_bytes());
        for hashes in names.iter().filter(|hashes| !hashes.is_empty()) {
            let bytes = bucket_bytes(hashes.len());
            let shift = 8 * (8 - bytes);
            data.reserve_exact((4 << (8 * bytes)) + 4 + hashes.len() * (8 - bytes));
            let mut place = 0;
            for bucket in 0..1_u64 << (8 * bytes) {
                data.extend((place as u32).to_be_bytes());
                place += hashes[place..].partition_point(|hash| hash >> shift == bucket);
            }
            data.extend((place as u32).to_be_bytes());
            for hash in hashes {
                data.extend(&hash.to_be_bytes()[bytes..]);
            }
        }
        for range in short {
            data.extend((range.first as u32).to_be_bytes());
            data.extend((range.last as u32).to_be_bytes());
        }
        for range in long {
            data.extend(range.first.to_be_bytes());
            data.extend(range.last.to_be_bytes());
        }
        data
    }
}

fn joined(mut ranges: Vec<Range>) -> Vec<Range> {
    ranges.sort_unstable();
    let mut result: Vec<Range> = Vec::with_capacity(ranges.len());
    for range in ranges {
        match result.last_mut() {
            Some(before) if range.first <= before.last.saturating_add(1) => {
                before.last = before.last.max(range.last);
            }
            _ => result.push(range),
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOWHERE: &str = "203.0.113.1";

    fn finds(list: &Blocklist, host: &str) -> bool {
        list.find(Some(host), NOWHERE.parse().unwrap()).is_some()
    }

    #[test]
    fn hosts_file() {
        let list = Blocklist::parse(
            "# comment\n127.0.0.1 localhost\n0.0.0.0 ads.example.com tracker.example.net # why\n::1 ip6-localhost\n",
            Names::Domains,
        );
        assert_eq!(list.len(), 2);
        assert!(finds(&list, "ads.example.com"));
        assert!(finds(&list, "tracker.example.net"));
        assert!(!finds(&list, "www.ads.example.com"));
        assert!(!finds(&list, "localhost"));
    }

    #[test]
    fn domains() {
        let text = "example.com\n*.wild.org\n||adblock.net^\n@@||good.net^\nnot a list!\ncom\n";
        let list = Blocklist::parse(text, Names::Domains);
        for host in ["example.com", "a.b.example.com", "x.wild.org", "adblock.net"] {
            assert!(finds(&list, host), "{host}");
        }
        for host in ["badexample.com", "good.net", "other.com", "list"] {
            assert!(!finds(&list, host), "{host}");
        }
        let exact = Blocklist::parse("example.com", Names::Hosts);
        assert!(finds(&exact, "example.com") && !finds(&exact, "www.example.com"));
    }

    #[test]
    fn addresses() {
        let list = Blocklist::parse(
            "1.0.0.0-1.255.255.255\n1.2.0.0/16\n2.0.0.0/8 ; SBL1\n9.9.9.9\n2001:db8::/32\n",
            Names::Domains,
        );
        // The first three touch.
        assert_eq!((list.short.count, list.long.count), (2, 1));
        for (address, found) in [
            ("1.2.3.4", true),
            ("2.255.255.255", true),
            ("3.0.0.0", false),
            ("9.9.9.9", true),
            ("9.9.9.8", false),
            ("2001:db8::5", true),
            ("::1", false),
        ] {
            assert_eq!(list.find(None, address.parse().unwrap()).is_some(), found, "{address}");
        }
    }

    #[test]
    fn what_a_match_is() {
        let list = Blocklist::parse("0.0.0.0 a.example.com\nexample.com\n9.9.9.9", Names::Domains);
        let find = |host, address: &str| list.find(Some(host), address.parse().unwrap());
        assert_eq!(find("a.example.com", NOWHERE), Some(Match::Host));
        assert_eq!(find("b.a.example.com", NOWHERE), Some(Match::Domain(2)));
        assert_eq!(find("b.a.example.com", "9.9.9.9"), Some(Match::Address));
        assert_eq!(find("com", NOWHERE), None);
    }

    /// With enough names for both sizes of the index.
    #[test]
    fn large_ones_and_their_file() {
        for count in [300, 70_000] {
            let text: String = (0..count).map(|at| format!("n{at}.example\n")).collect();
            let list = Blocklist::read(text.as_bytes(), Names::Domains, "from here", None).unwrap();
            assert_eq!(list.len(), count);
            assert!(list.data().len() < count * 7 + 300_000);
            let mut again = Blocklist::open(list.data().into(), Names::Domains).unwrap();
            assert_eq!(again.source(), "from here");
            for at in (0..count).step_by(7) {
                assert!(finds(&again, &format!("n{at}.example")));
                assert!(finds(&again, &format!("www.n{at}.example")));
                assert!(!finds(&again, &format!("m{at}.example")));
            }
            again.set_names(Names::Hosts);
            assert!(finds(&again, "n1.example") && !finds(&again, "www.n1.example"));
            let same = Blocklist::read(text.as_bytes(), Names::Domains, "from here", Some(&list));
            assert_eq!(same.unwrap().data(), list.data());
        }
    }

    #[test]
    fn damaged_files() {
        let list = Blocklist::parse("a.example\nb.example\n1.2.3.4\n::1\n", Names::Domains);
        let open = |data: &[u8]| Blocklist::open(data.into(), Names::Domains);
        for length in 0..list.data().len() {
            assert!(open(&list.data()[..length]).is_err());
        }
        // Whatever it says then, it has to say something.
        for at in 0..list.data().len() {
            let mut data = list.data().to_vec();
            data[at] ^= 0xff;
            if let Ok(list) = open(&data) {
                let _ = (finds(&list, "a.example"), list.source());
                let _ = list.find(None, "1.2.3.4".parse().unwrap());
            }
        }
    }
}
