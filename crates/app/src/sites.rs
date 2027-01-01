//! Icons of sites: which ones may be fetched, how, and where they are kept.
//!
//! They come from the site itself and nobody else, as asking a service for them would tell
//! it what this computer connects to. And only from a site that an app was allowed to
//! connect to, so that this program makes no connection that a rule is against.

use crate::filter::denied;
use crate::model::Item;
use anyhow::{Context, Result, bail, ensure};
use gtk::glib::{self, UriFlags};
use image::{ImageFormat, ImageReader, Limits, RgbaImage, imageops};
use snitch_core::net::{Direction, Zone, public_name, registered_domain, zone};
use std::collections::HashSet;
use std::fs;
use std::io::{Cursor, Read};
use std::net::IpAddr;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

const TIMEOUT: Duration = Duration::from_secs(5);
const LIMIT: u64 = 512 * 1024;
const REDIRECTS: usize = 3;
/// Pixels of what is kept: enough for the largest one shown, on a screen with many.
pub const SIZE: u32 = 64;
const LARGEST: u32 = 2048;
const DAY: u64 = 24 * 60 * 60;

// ---- Which ones

fn used(item: &Item) -> bool {
    let entry = &item.entry;
    entry.direction == Direction::Out
        && entry.allowed > 0
        && zone(entry.address) == Zone::Internet
        && entry.host.as_deref().is_some_and(public_name)
}

/// The domains of these that may be asked for their icon, and all that something is denied
/// to: not even a part of a page may come from those.
pub fn fetchable<'a>(
    items: impl Iterator<Item = &'a Item>,
    wanted: &[String],
) -> (HashSet<String>, HashSet<String>) {
    let (mut fine, mut against) = (HashSet::new(), HashSet::new());
    for item in items {
        if denied(item) {
            against.insert(item.domain.clone());
        } else if wanted.contains(&item.domain) && used(item) {
            fine.insert(item.domain.clone());
        }
    }
    fine.retain(|domain| !against.contains(domain));
    (fine, against)
}

/// An address that nobody on the internet has, and so may be a device here.
fn reachable_only_here(address: IpAddr) -> bool {
    let special = match address.to_canonical() {
        IpAddr::V4(address) => {
            let [a, b, c, _] = address.octets();
            matches!((a, b, c), (0 | 240.., ..) | (192, 0, 0) | (198, 18 | 19, _))
        }
        // These have an IPv4 address inside, which could be any.
        IpAddr::V6(address) => {
            matches!(address.segments(), [0x64, 0xff9b, ..] | [0x2002, ..] | [0, 0, ..])
        }
    };
    special || zone(address) != Zone::Internet
}

/// May something of the site come from this host: the site, or a domain named after it, such
/// as `githubassets.com` for `github.com`?
fn belongs(host: &str, site: &str) -> bool {
    let domain = registered_domain(host);
    let first = |name: &str| name.split('.').next().unwrap_or_default().to_owned();
    let name = first(site);
    public_name(host) && (domain == site || name.len() >= 4 && first(domain).starts_with(&name))
}

// ---- What a page says

#[derive(Debug, PartialEq, Eq)]
struct Link {
    address: String,
    pixels: u32,
}

/// The icons in the head of a page, with the best first.
fn links(page: &str) -> Vec<Link> {
    let mut found = Vec::new();
    // Only ASCII changes, so places in one are places in the other.
    let lower = page.to_ascii_lowercase();
    let mut at = 0;
    while let Some(start) = lower[at..].find('<').map(|next| at + next) {
        let rest = &lower[start..];
        let skip =
            |end: &str| rest.find(end).map_or(lower.len(), |end_at| start + end_at + end.len());
        if rest.starts_with("<!--") {
            at = skip("-->");
        } else if rest.starts_with("<script") {
            at = skip("</script");
        } else if rest.starts_with("<style") {
            at = skip("</style");
        } else if rest.starts_with("<body") {
            break;
        } else if rest.starts_with("<link")
            && rest[5..].starts_with(|c: char| c.is_whitespace() || c == '/')
        {
            let (attributes, length) = attributes(&page[start + 5..]);
            at = start + 5 + length;
            found.extend(link(&attributes));
        } else {
            at = start + 1;
        }
    }
    // The smallest that is large enough, else the largest.
    found.sort_by_key(|link| match link.pixels {
        pixels if pixels >= SIZE => (0, pixels),
        pixels => (1, u32::MAX - pixels),
    });
    found
}

fn link(attributes: &[(String, String)]) -> Option<Link> {
    let get = |name: &str| attributes.iter().find(|(key, _)| key == name).map(|(_, value)| value);
    let relations = get("rel")?.to_ascii_lowercase();
    let is = |name: &str| relations.split_ascii_whitespace().any(|word| word == name);
    let touch = is("apple-touch-icon") || is("apple-touch-icon-precomposed");
    let address = get("href")?.trim().replace("&amp;", "&");
    let path = address.split(['?', '#']).next().unwrap_or_default().to_ascii_lowercase();
    let drawing = path.ends_with(".svg") || get("type").is_some_and(|kind| kind.contains("svg"));
    if !(touch || is("icon")) || drawing || address.is_empty() || path.starts_with("data:") {
        return None;
    }
    let sizes = get("sizes").map(|sizes| sizes.to_ascii_lowercase()).unwrap_or_default();
    let pixels = sizes
        .split_ascii_whitespace()
        .filter_map(|size| size.split_once('x')?.0.parse().ok())
        .max()
        .unwrap_or(if touch { 180 } else { 32 });
    Some(Link { address, pixels })
}

/// Those of a tag, and where it ends.
fn attributes(text: &str) -> (Vec<(String, String)>, usize) {
    let mut list = Vec::new();
    let mut at = 0;
    let until = |from: usize, stop: &dyn Fn(char) -> bool| {
        text[from..].find(stop).map_or(text.len(), |next| from + next)
    };
    loop {
        at = until(at, &|c| !c.is_whitespace() && c != '/');
        if at >= text.len() || text[at..].starts_with('>') {
            return (list, at);
        }
        // A name may start with "=", but not go on with it.
        let end = until(at + text[at..].chars().next().map_or(1, char::len_utf8), &|c| {
            c.is_whitespace() || matches!(c, '=' | '>' | '/')
        });
        let name = text[at..end].to_ascii_lowercase();
        at = until(end, &|c| !c.is_whitespace());
        let mut value = "";
        if text[at..].starts_with('=') {
            at = until(at + 1, &|c| !c.is_whitespace());
            let quote = text[at..].chars().next().filter(|c| matches!(c, '"' | '\''));
            let end = match quote {
                Some(quote) => {
                    at += 1;
                    until(at, &|c| c == quote)
                }
                None => until(at, &|c| c.is_whitespace() || c == '>'),
            };
            value = &text[at..end];
            at = (end + usize::from(quote.is_some())).min(text.len());
        }
        list.push((name, value.to_owned()));
    }
}

// ---- Getting one

/// Names of sites can lead to addresses in this network, by mistake or to attack it.
#[derive(Debug, Default)]
struct OnlyInternet(DefaultResolver);

impl Resolver for OnlyInternet {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let found = self.0.resolve(uri, config, timeout)?;
        if found.iter().any(|address| reachable_only_here(address.ip())) {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(found)
    }
}

/// What one of the threads needs.
#[derive(Clone)]
pub struct Fetcher {
    agent: ureq::Agent,
    cache: Cache,
    /// May be turned off at any time.
    pub on: Arc<AtomicBool>,
}

pub struct Job {
    pub domain: String,
    /// Or only look whether it is kept already.
    pub fetch: bool,
    pub against: Arc<HashSet<String>>,
}

pub enum Found {
    /// As PNG.
    Icon(Vec<u8>),
    Nothing,
    /// It was not kept, and could not be fetched.
    Unknown,
}

impl Fetcher {
    pub fn new() -> Self {
        let config = ureq::Agent::config_builder()
            .https_only(true)
            .http_status_as_error(false)
            // Each is looked at first.
            .max_redirects(0)
            .max_redirects_will_error(false)
            // With one, its computer would look up the names.
            .proxy(None)
            .user_agent("Mozilla/5.0")
            .timeout_global(Some(TIMEOUT))
            .build();
        let agent =
            ureq::Agent::with_parts(config, DefaultConnector::default(), OnlyInternet::default());
        let folder = glib::user_cache_dir().join("linux-snitch/sites");
        Self { agent, cache: Cache { folder }, on: Arc::default() }
    }

    pub fn clean(&self) {
        self.cache.clean();
    }

    pub fn run(&self, job: &Job) -> Found {
        if !self.on.load(Ordering::Relaxed) {
            return Found::Unknown;
        }
        match self.cache.get(&job.domain) {
            Some(Some(icon)) => return Found::Icon(icon),
            Some(None) => return Found::Nothing,
            None if !job.fetch => return Found::Unknown,
            None => {}
        }
        // A picture from anywhere is read here: a mistake in that must not end the thread.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.fetch(job)));
        let icon = match result {
            Ok(Err(_)) if !self.on.load(Ordering::Relaxed) => return Found::Unknown,
            // Perhaps only this computer is offline: tried again when the program is.
            Ok(Err(problem)) if problem.is::<ureq::Error>() => return Found::Nothing,
            result => result.ok().and_then(Result::ok),
        };
        // Without a cache it is fetched again the next time.
        let _ = self.cache.put(&job.domain, icon.as_deref());
        icon.map_or(Found::Nothing, Found::Icon)
    }

    fn fetch(&self, job: &Job) -> Result<Vec<u8>> {
        let home = format!("https://{}/", job.domain);
        let mut places = Vec::new();
        let mut base = home.clone();
        // That the site did not answer says more than that there was no icon.
        let mut silent = None;
        let mut note = |problem: anyhow::Error| {
            if problem.is::<ureq::Error>() {
                silent = Some(problem);
            }
        };
        match self.get(&home, job, true) {
            Ok((address, page)) => {
                let page = String::from_utf8_lossy(&page);
                places.extend(links(&page).into_iter().take(2).map(|link| link.address));
                base = address;
            }
            Err(problem) => note(problem),
        }
        places.push("/favicon.ico".into());
        for place in places {
            let Ok(address) = glib::Uri::resolve_relative(Some(&base), &place, UriFlags::NONE)
            else {
                continue;
            };
            match self.get(&address, job, false) {
                Ok((_, bytes)) => {
                    if let Ok(icon) = picture(&bytes) {
                        return Ok(icon);
                    }
                }
                Err(problem) => note(problem),
            }
        }
        if let Some(problem) = silent {
            return Err(problem);
        }
        bail!("no icon")
    }

    /// Where it was in the end, and what was there. Of a page the start is enough.
    fn get(&self, address: &str, job: &Job, page: bool) -> Result<(String, Vec<u8>)> {
        let mut address = address.to_owned();
        for _ in 0..=REDIRECTS {
            ensure!(self.on.load(Ordering::Relaxed), "turned off");
            check(&address, job)?;
            let mut response = self.agent.get(&address).call()?;
            if response.status().is_redirection() {
                let next = response.headers().get("location").context("no location")?.to_str()?;
                address = glib::Uri::resolve_relative(Some(&address), next, UriFlags::NONE)?.into();
                continue;
            }
            ensure!(response.status().is_success(), "{}", response.status());
            let mut bytes = Vec::new();
            response
                .body_mut()
                .as_reader()
                .take(LIMIT + 1)
                .read_to_end(&mut bytes)
                .map_err(ureq::Error::from)?;
            ensure!(page || bytes.len() as u64 <= LIMIT, "too large");
            return Ok((address, bytes));
        }
        bail!("too many redirects")
    }
}

/// Before each request, also those after a redirect.
fn check(address: &str, job: &Job) -> Result<()> {
    let uri = glib::Uri::parse(address, UriFlags::NONE)?;
    let host = uri.host().context("no host")?.to_lowercase();
    ensure!(uri.scheme() == "https" && matches!(uri.port(), -1 | 443), "not plain HTTPS");
    ensure!(uri.userinfo().is_none(), "with a name");
    ensure!(belongs(&host, &job.domain), "another site");
    ensure!(!job.against.contains(registered_domain(&host)), "denied");
    Ok(())
}

/// As PNG, in our size.
fn picture(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut reader = ImageReader::new(Cursor::new(bytes)).with_guessed_format()?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(LARGEST);
    limits.max_image_height = Some(LARGEST);
    limits.max_alloc = Some(32 * 1024 * 1024);
    reader.limits(limits);
    let picture = reader.decode()?;
    ensure!(picture.width() > 1 && picture.height() > 1, "only a dot");
    let mut icon = picture.resize(SIZE, SIZE, imageops::FilterType::CatmullRom).into_rgba8();
    if dark_on_nothing(&icon) {
        icon = on_white(&icon);
    }
    let mut png = Cursor::new(Vec::new());
    icon.write_to(&mut png, ImageFormat::Png)?;
    Ok(png.into_inner())
}

/// Would it be lost on a dark window?
fn dark_on_nothing(icon: &RgbaImage) -> bool {
    let all = icon.pixels().len();
    let solid = icon.pixels().filter(|pixel| pixel[3] > 127);
    let (count, light) = solid.fold((0, 0), |(count, light), pixel| {
        let [red, green, blue, _] = pixel.0.map(usize::from);
        (count + 1, light + (3 * red + 6 * green + blue) / 10)
    });
    count > 0 && count * 10 < all * 9 && light / count < 64
}

fn on_white(icon: &RgbaImage) -> RgbaImage {
    let radius = f64::from(SIZE) * 0.2;
    let mut tile = RgbaImage::from_fn(SIZE, SIZE, |x, y| {
        let beyond = |at: u32| {
            let at = f64::from(at) + 0.5;
            (radius - at).max(at - (f64::from(SIZE) - radius)).max(0.0)
        };
        let cover = (radius - beyond(x).hypot(beyond(y)) + 0.5).clamp(0.0, 1.0);
        image::Rgba([255, 255, 255, (cover * 255.0) as u8])
    });
    let small = SIZE * 3 / 4;
    let (width, height) = (icon.width() * small / SIZE, icon.height() * small / SIZE);
    let icon =
        imageops::resize(icon, width.max(1), height.max(1), imageops::FilterType::CatmullRom);
    let middle = |length: u32| i64::from((SIZE - length) / 2);
    imageops::overlay(&mut tile, &icon, middle(icon.width()), middle(icon.height()));
    tile
}

// ---- Keeping them

#[derive(Clone)]
struct Cache {
    folder: PathBuf,
}

/// Is a file of this age still good? One without an icon is tried again sooner.
fn fresh(age: Option<Duration>, icon: bool) -> bool {
    // Without an age it is from the future: the clock was wrong.
    age.is_some_and(|age| age.as_secs() < if icon { 30 * DAY } else { 7 * DAY })
}

impl Cache {
    /// An empty file says that there is none. The name was checked: it has no slash.
    fn file(&self, domain: &str) -> PathBuf {
        self.folder.join(format!("{domain}.png"))
    }

    fn get(&self, domain: &str) -> Option<Option<Vec<u8>>> {
        let file = self.file(domain);
        let age = SystemTime::now().duration_since(fs::metadata(&file).ok()?.modified().ok()?);
        let bytes = fs::read(&file).ok()?;
        fresh(age.ok(), !bytes.is_empty()).then(|| Some(bytes).filter(|bytes| !bytes.is_empty()))
    }

    fn put(&self, domain: &str, icon: Option<&[u8]>) -> Result<()> {
        // For nobody else: it tells which sites were used.
        fs::DirBuilder::new().recursive(true).mode(0o700).create(&self.folder)?;
        let new = self.folder.join(format!("{domain}.new"));
        fs::write(&new, icon.unwrap_or_default())?;
        fs::rename(new, self.file(domain))?;
        Ok(())
    }

    /// Without those that are too old.
    fn clean(&self) {
        let Ok(files) = fs::read_dir(&self.folder) else { return };
        for file in files.flatten() {
            let Ok(about) = file.metadata() else { continue };
            let age = about.modified().ok().and_then(|time| time.elapsed().ok());
            if about.is_file() && !fresh(age, about.len() > 0) {
                let _ = fs::remove_file(file.path());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::tests::entry;
    use snitch_core::rules::{Action, Source};

    fn job(domain: &str, against: &[&str]) -> Job {
        let against = against.iter().map(|name| (*name).to_owned()).collect();
        Job { domain: domain.into(), fetch: true, against: Arc::new(against) }
    }

    #[test]
    fn icons_of_a_page() {
        let page = r#"<!DOCTYPE html><HTML><head><!-- <link rel=icon href=/comment.png> -->
            <script>"<link rel=icon href=/script.png>"</script>
            <LINK REL="Shortcut Icon" HREF='/small.ico?a=1&amp;b=2'>
            <link rel=stylesheet href=/style.css><linker rel=icon href=/no.png>
            <link href="https://cdn.example.com/big.png" sizes="16x16 512x512" rel="icon"/>
            <link rel=apple-touch-icon href=touch.png>
            <link rel="icon" type="image/svg+xml" href="/a.svg"><link rel="mask-icon" href="/m.png">
            <link rel="icon" href="data:image/png;base64,AAAA"><link rel="icon">
            </head><body><link rel=icon href=/body.png>"#;
        let found = links(page);
        let found: Vec<(&str, u32)> =
            found.iter().map(|link| (link.address.as_str(), link.pixels)).collect();
        assert_eq!(
            found,
            [
                ("touch.png", 180),
                ("https://cdn.example.com/big.png", 512),
                ("/small.ico?a=1&b=2", 32)
            ]
        );
        for broken in
            ["", "<", "<link", "<link ", "<link rel=", "<link rel='icon", "<!--", "<link =é/é"]
        {
            assert_eq!(links(broken), [], "{broken}");
        }
    }

    #[test]
    fn names_of_sites() {
        for name in ["example.com", "www.example.co.uk", "xn--mnchen-3ya.de"] {
            assert!(public_name(name), "{name}");
        }
        for name in [
            "localhost",
            "router",
            "nas.local",
            "a.home.arpa",
            "home.arpa",
            "db.internal",
            "1.2.3.4",
            "::1",
            "_dns.example.com",
            "../etc",
            "a/b.com",
            "Example.com",
            "",
        ] {
            assert!(!public_name(name), "{name}");
        }
    }

    #[test]
    fn who_may_be_asked() {
        let may = |change: &dyn Fn(&mut snitch_core::protocol::Entry)| {
            let mut entry = entry(1, "Brave", "www.site.com", 9);
            entry.address = "1.1.1.1".parse().unwrap();
            (entry.allowed, entry.denied, entry.direction) = (1, 0, Direction::Out);
            (entry.last_allowed, entry.last_denied, entry.decision) = (9, 0, None);
            change(&mut entry);
            let item = Item::new(entry);
            let wanted = [item.domain.clone()];
            !fetchable([&item].into_iter(), &wanted).0.is_empty()
        };
        assert!(may(&|_| {}));
        assert!(may(&|entry| entry.decision = Some((Action::Allow, Source::Rule(1)))));
        assert!(!may(&|entry| entry.allowed = 0));
        assert!(!may(&|entry| entry.direction = Direction::In));
        assert!(!may(&|entry| entry.decision = Some((Action::Deny, Source::Rule(1)))));
        assert!(!may(&|entry| entry.decision = Some((Action::Deny, Source::Blocklist(1)))));
        assert!(!may(&|entry| entry.last_denied = 10));
        assert!(!may(&|entry| entry.address = "192.168.1.1".parse().unwrap()));
        assert!(!may(&|entry| entry.host = None));
        assert!(!may(&|entry| entry.host = Some("nas.local".into())));
    }

    #[test]
    fn denied_once_is_denied() {
        let mut list: Vec<Item> = Vec::new();
        for (id, host) in [(1, "www.site.com"), (2, "ads.site.com"), (3, "other.net")] {
            let mut entry = entry(id, "Brave", host, 9);
            entry.address = "1.1.1.1".parse().unwrap();
            (entry.allowed, entry.direction) = (1, Direction::Out);
            entry.decision = Some((Action::Allow, Source::Rule(1)));
            list.push(Item::new(entry));
        }
        list[1].entry.decision = Some((Action::Deny, Source::Blocklist(1)));
        let wanted = ["site.com".to_owned(), "other.net".to_owned()];
        let (fine, against) = fetchable(list.iter(), &wanted);
        assert_eq!(fine, HashSet::from(["other.net".to_owned()]));
        assert_eq!(against, HashSet::from(["site.com".to_owned()]));
        assert!(fetchable(list.iter(), &[]).0.is_empty(), "nobody looks at them");
    }

    #[test]
    fn addresses_of_requests() {
        let site = job("github.com", &["githubads.com"]);
        for fine in [
            "https://github.com/",
            "https://www.github.com/a.png",
            "https://github.com:443/",
            "https://github.githubassets.com/favicon.png",
        ] {
            assert!(check(fine, &site).is_ok(), "{fine}");
        }
        for wrong in [
            "http://github.com/",
            "https://github.com:8443/",
            "https://a:b@github.com/",
            "https://www.google.com/s2/favicons?domain=github.com",
            "https://github.com.evil.net/",
            "https://githubads.com/a.png",
            "https://192.168.1.1/",
            "https://[::1]/",
            "file:///etc/passwd",
        ] {
            assert!(check(wrong, &site).is_err(), "{wrong}");
        }
        assert!(check("https://tv.net/", &job("t.co", &[])).is_err(), "too short to tell");
    }

    #[test]
    fn addresses_of_this_network() {
        for address in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "100.64.0.1",
            "::1",
            "fd00::1",
            "::ffff:192.168.1.1",
            "64:ff9b::c0a8:101",
            "2002:c0a8:101::1",
            "255.255.255.255",
        ] {
            assert!(reachable_only_here(address.parse().unwrap()), "{address}");
        }
        for address in ["1.1.1.1", "2606:4700::1111"] {
            assert!(!reachable_only_here(address.parse().unwrap()), "{address}");
        }
    }

    #[test]
    fn ages() {
        let days = |days: u64| Some(Duration::from_secs(days * DAY));
        assert!(fresh(days(29), true) && !fresh(days(30), true));
        assert!(fresh(days(6), false) && !fresh(days(7), false));
        assert!(!fresh(None, true));
    }

    #[test]
    fn kept() {
        let folder = glib::mkdtemp(std::env::temp_dir().join("snitch-sites-XXXXXX")).unwrap();
        let cache = Cache { folder: folder.join("sites") };
        assert_eq!(cache.get("a.com"), None);
        cache.put("a.com", Some(b"icon")).unwrap();
        cache.put("b.com", None).unwrap();
        assert_eq!(cache.get("a.com"), Some(Some(b"icon".to_vec())));
        assert_eq!(cache.get("b.com"), Some(None));
        let age = |domain: &str, days: u64| {
            let file = fs::File::options().write(true).open(cache.file(domain)).unwrap();
            file.set_modified(SystemTime::now() - Duration::from_secs(days * DAY)).unwrap();
        };
        age("a.com", 8);
        age("b.com", 8);
        assert!(cache.get("a.com").is_some());
        assert_eq!(cache.get("b.com"), None);
        cache.clean();
        assert!(cache.file("a.com").exists() && !cache.file("b.com").exists());
        fs::remove_dir_all(folder).unwrap();
    }

    /// With the real internet: `cargo test -p linux-snitch -- --ignored real --nocapture`.
    #[test]
    #[ignore = "needs the internet"]
    fn real_sites() {
        let folder = glib::mkdtemp(std::env::temp_dir().join("snitch-sites-XXXXXX")).unwrap();
        let fetcher = Fetcher { cache: Cache { folder: folder.clone() }, ..Fetcher::new() };
        fetcher.on.store(true, Ordering::Relaxed);
        for domain in ["github.com", "wikipedia.org", "gnome.org", "kernel.org"] {
            let home = fetcher.get(&format!("https://{domain}/"), &job(domain, &[]), true);
            println!("{domain}: {:?}", home.map(|(address, page)| (address, page.len())));
            let icon = fetcher.fetch(&job(domain, &[])).unwrap();
            let size = image::load_from_memory(&icon).unwrap().width();
            println!("{domain}: {} bytes, {size} pixels", icon.len());
        }
        let local = fetcher.run(&job("localtest.me", &[]));
        assert!(matches!(local, Found::Nothing), "its address is 127.0.0.1");
        assert!(fetcher.cache.get("localtest.me").is_none(), "no answer is not kept");
        fetcher.on.store(false, Ordering::Relaxed);
        assert!(matches!(fetcher.run(&job("github.com", &[])), Found::Unknown));
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn pictures() {
        let png = |width, height, color| {
            let mut bytes = Cursor::new(Vec::new());
            let picture = RgbaImage::from_fn(width, height, |x, _| {
                image::Rgba(if x < width / 2 { color } else { [0; 4] })
            });
            picture.write_to(&mut bytes, ImageFormat::Png).unwrap();
            bytes.into_inner()
        };
        let read = |bytes: &[u8]| image::load_from_memory(bytes).unwrap().into_rgba8();
        let blue = read(&picture(&png(16, 16, [30, 90, 250, 255])).unwrap());
        assert_eq!((blue.dimensions(), blue.get_pixel(60, 32)[3]), ((SIZE, SIZE), 0));
        let black = read(&picture(&png(16, 16, [0, 0, 0, 255])).unwrap());
        assert_eq!(black.get_pixel(60, 32).0, [255; 4], "black gets a tile");
        assert_eq!(black.get_pixel(0, 0)[3], 0, "with round corners");
        assert!(picture(&png(LARGEST + 1, 2, [0; 4])).is_err());
        assert!(picture(&png(1, 1, [0; 4])).is_err());
        assert!(picture(b"<html>").is_err());
    }
}
