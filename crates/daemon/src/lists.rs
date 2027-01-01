//! Keeps block lists and groups of rules up to date.

use anyhow::{Context, Result, anyhow, ensure};
use snitch_core::blocklist::Blocklist;
pub use snitch_core::blocklist::check_url;
use snitch_core::group::Group;
use snitch_core::protocol::{ListInfo, ListKind};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

const LARGEST: u64 = 64 * 1024 * 1024;
/// Reading rules takes many times the memory of their text.
const LARGEST_GROUP: u64 = 16 * 1024 * 1024;

/// What is in the file of a list.
pub enum Content {
    Blocklist(Blocklist),
    Rules(Group),
}

/// Groups are kept as they came, block lists only as what is looked up.
fn file(folder: &Path, kind: ListKind, id: u64) -> PathBuf {
    let ending = match kind {
        ListKind::Blocklist => "list",
        ListKind::Rules => "txt",
    };
    folder.join("lists").join(format!("{id}.{ending}"))
}

fn rules(text: &[u8]) -> Result<Group> {
    Group::parse(text).map_err(|problem| anyhow!(problem))
}

pub fn read(folder: &Path, info: &ListInfo) -> Option<Content> {
    let data = std::fs::read(file(folder, info.kind, info.id)).ok()?;
    Some(match info.kind {
        ListKind::Blocklist => Content::Blocklist(Blocklist::open(data.into(), info.names).ok()?),
        ListKind::Rules => Content::Rules(rules(&data).ok()?),
    })
}

pub fn remove(folder: &Path, id: u64) {
    for kind in [ListKind::Blocklist, ListKind::Rules] {
        let _ = std::fs::remove_file(file(folder, kind, id));
    }
}

/// Keeps the old list if the new one is not usable. `None`: nothing is new.
pub fn download(folder: &Path, info: &ListInfo) -> Result<Option<Content>> {
    check_url(&info.url)?;
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(120)))
        // Also where it is redirected to.
        .https_only(true)
        .user_agent(concat!("linux-snitch/", env!("CARGO_PKG_VERSION")))
        .build()
        .new_agent();
    let old = match read(folder, info) {
        Some(Content::Blocklist(list)) => Some(list),
        _ => None,
    };
    let mut request = agent.get(&info.url);
    if let Some((name, value)) = old.as_ref().and_then(|old| condition(old.source(), &info.url)) {
        request = request.header(name, value);
    }
    let mut response = request.call().context("download")?;
    if response.status() == 304 && old.is_some() {
        return Ok(None);
    }
    let header = |name| response.headers().get(name).and_then(|value| value.to_str().ok());
    let source = source(&info.url, header("etag"), header("last-modified"));
    let body = response.body_mut().as_reader();
    match info.kind {
        ListKind::Blocklist => take_list(folder, info, (body, LARGEST), &source, old.as_ref()),
        ListKind::Rules => take_rules(folder, info, &read_all(body, LARGEST_GROUP)?),
    }
    .map(Some)
}

/// What to ask with the next time, so that the same list is not sent again.
fn source(url: &str, etag: Option<&str>, modified: Option<&str>) -> String {
    match (etag, modified) {
        (Some(etag), _) => format!("{url}\nif-none-match\n{etag}"),
        (None, Some(time)) => format!("{url}\nif-modified-since\n{time}"),
        (None, None) => url.to_owned(),
    }
}

fn condition<'a>(source: &'a str, url: &str) -> Option<(&'a str, &'a str)> {
    source.strip_prefix(url)?.strip_prefix('\n')?.split_once('\n')
}

/// Reads it line by line, so a large one is never in memory as a whole.
fn take_list(
    folder: &Path,
    info: &ListInfo,
    (from, largest): (impl Read, u64),
    source: &str,
    old: Option<&Blocklist>,
) -> Result<Content> {
    let mut from = from.take(largest + 1);
    let new =
        Blocklist::read(BufReader::new(&mut from), info.names, source, old).context("download")?;
    ensure!(from.limit() > 0, "it is larger than {} MiB", largest / 1024 / 1024);
    ensure!(!new.is_empty(), "there are no names or addresses in it");
    if old.is_none_or(|old| old.data() != new.data()) {
        write(folder, info, new.data())?;
    }
    Ok(Content::Blocklist(new))
}

fn write(folder: &Path, info: &ListInfo, data: &[u8]) -> Result<()> {
    std::fs::create_dir_all(folder.join("lists"))?;
    crate::store::write_file(&file(folder, info.kind, info.id), data)
}

/// The limit is for what comes out, as a small file can be packed from an endless one.
fn read_all(from: impl Read, largest: u64) -> Result<Vec<u8>> {
    let mut text = Vec::new();
    from.take(largest + 1).read_to_end(&mut text).context("download")?;
    ensure!(text.len() as u64 <= largest, "it is larger than {} MiB", largest / 1024 / 1024);
    Ok(text)
}

fn take_rules(folder: &Path, info: &ListInfo, text: &[u8]) -> Result<Content> {
    let new = rules(text)?;
    if new.is_empty()
        && let Some(Content::Rules(old)) = read(folder, info)
    {
        ensure!(old.is_empty(), "none of the rules in it can be used here any more");
    }
    write(folder, info, text)?;
    Ok(Content::Rules(new))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_broken_update_changes_nothing() {
        let folder = std::env::temp_dir().join(format!("snitchd-lists-{}", std::process::id()));
        let info = ListInfo { id: 7, kind: ListKind::Rules, ..ListInfo::default() };
        let size = || match read(&folder, &info) {
            Some(Content::Rules(group)) => Some(group.len()),
            _ => None,
        };
        let mac = br#"{"rules": [{"process": "/Applications/A.app", "remote": "any"}]}"#;
        // The first time it is taken, to say why nothing of it is used.
        assert!(take_rules(&folder, &info, mac).is_ok());
        assert_eq!(size(), Some(0));
        let good = br#"{"denied-remote-domains": ["a.example", "b.example"]}"#;
        assert!(take_rules(&folder, &info, good).is_ok());
        for broken in [&b"<html>Not found</html>"[..], b"", b"{}", mac, &good[..40]] {
            assert!(take_rules(&folder, &info, broken).is_err());
            assert_eq!(size(), Some(2));
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_block_list_and_its_file() {
        let folder = std::env::temp_dir().join(format!("snitchd-blocks-{}", std::process::id()));
        let info = ListInfo { id: 3, ..ListInfo::default() };
        let size = || match read(&folder, &info) {
            Some(Content::Blocklist(list)) => Some(list.len()),
            _ => None,
        };
        let take = |text: &[u8]| take_list(&folder, &info, (text, 100), "", None).map(|_| size());
        assert_eq!(take(b"a.example\nb.example\n1.2.3.4").unwrap(), Some(3));
        assert!(take(b"<html>Not found</html>").is_err());
        assert!(
            take_list(&folder, &info, (std::io::repeat(b'\n'), 100), "", None).is_err(),
            "endless"
        );
        assert_eq!(size(), Some(3));
        remove(&folder, 3);
        assert_eq!(size(), None);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// `cargo test -p snitchd -- --ignored from_the_internet`
    #[test]
    #[ignore = "needs the internet"]
    fn from_the_internet() {
        let folder = std::env::temp_dir().join(format!("snitchd-real-{}", std::process::id()));
        let url =
            "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt";
        let info = ListInfo { id: 3, url: url.into(), ..ListInfo::default() };
        let Some(Content::Blocklist(list)) = download(&folder, &info).unwrap() else { panic!() };
        assert!(list.len() > 50);
        assert!(download(&folder, &info).unwrap().is_none(), "the same is not sent again");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn only_what_is_new() {
        let url = "https://example.org/list";
        let time = Some("Fri, 01 Jan 2027 00:00:00 GMT");
        let known = source(url, Some("W/\"5\""), time);
        assert_eq!(condition(&known, url), Some(("if-none-match", "W/\"5\"")));
        assert_eq!(condition(&known, "https://example.org/other"), None);
        assert_eq!(condition(&known, "https://example.org/li"), None);
        assert_eq!(
            condition(&source(url, None, time), url),
            Some(("if-modified-since", "Fri, 01 Jan 2027 00:00:00 GMT"))
        );
        assert_eq!(condition(&source(url, None, None), url), None);
    }

    #[test]
    fn size_and_address() {
        assert_eq!(read_all(&b"12345"[..], 5).unwrap(), b"12345");
        assert!(read_all(std::io::repeat(b' '), 5).is_err());
        assert!(check_url("http://example.org").is_err());
    }
}
