//! What the search field and the buttons next to it let through.

use crate::model::{Item, app_name};
use snitch_core::identity::App;
use snitch_core::net::Direction;
use snitch_core::rules::Action;
use snitch_map::{city_name, country_name};
use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};

/// What a word of the search is compared with.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Scope {
    /// Programs and servers.
    #[default]
    Names,
    Program,
    Server,
    Address,
    Service,
    Country,
    City,
}

impl Scope {
    pub const ALL: [Self; 7] = [
        Self::Names,
        Self::Program,
        Self::Server,
        Self::Country,
        Self::City,
        Self::Address,
        Self::Service,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Self::Names => "scope-names",
            Self::Program => "scope-program",
            Self::Server => "scope-server",
            Self::Address => "scope-address",
            Self::Service => "scope-service",
            Self::Country => "scope-country",
            Self::City => "scope-city",
        }
    }

    /// One of our icons.
    pub fn icon(self) -> &'static str {
        match self {
            Self::Names => "search",
            Self::Program => "kind-app",
            Self::Server => "server",
            Self::Address => "address",
            Self::Service => "port",
            Self::Country => "country",
            Self::City => "city",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Token {
    pub scope: Scope,
    /// As it was written.
    pub text: String,
    lower: String,
    /// It was chosen from what there is, so names that only contain it do not fit.
    whole: bool,
}

impl PartialEq for Token {
    fn eq(&self, other: &Self) -> bool {
        (self.scope, &self.lower, self.whole) == (other.scope, &other.lower, other.whole)
    }
}

impl Token {
    pub fn new(scope: Scope, text: &str) -> Option<Self> {
        let text = text.trim();
        (!text.is_empty()).then(|| Self {
            scope,
            text: text.to_owned(),
            lower: text.to_lowercase(),
            whole: false,
        })
    }

    /// For a name that is known, such as one in a list.
    pub fn whole(scope: Scope, text: &str) -> Option<Self> {
        Self::new(scope, text).map(|token| Self { whole: true, ..token })
    }

    /// Compares the same words with something else.
    pub fn set_scope(&mut self, scope: Scope) {
        if self.scope != scope {
            self.scope = scope;
            self.whole = false;
        }
    }

    fn fits(&self, item: &Item) -> bool {
        let entry = &item.entry;
        let has = |text: &str| {
            if self.whole { text == self.lower } else { text.contains(&self.lower) }
        };
        let program = || has(&item.program) || self.whole && has(&entry.app.name.to_lowercase());
        let server = || {
            entry.host.as_deref().is_some_and(|host| {
                has(host)
                    || self.whole
                        && host.strip_suffix(&self.lower).is_some_and(|rest| rest.ends_with('.'))
            })
        };
        // In English, and as the window shows them.
        let place =
            |english: &str, shown: &str| has(&english.to_lowercase()) || has(&shown.to_lowercase());
        let address = || has(&entry.address.to_string());
        match self.scope {
            Scope::Names => program() || server() || entry.host.is_none() && address(),
            Scope::Program => program(),
            Scope::Server => server(),
            Scope::Address => address(),
            // `443`, `tcp` or `tcp 443`.
            Scope::Service => {
                self.lower.split([' ', '/', ':']).filter(|w| !w.is_empty()).all(|w| {
                    w == entry.port.to_string() || w.eq_ignore_ascii_case(entry.protocol.name())
                })
            }
            Scope::Country => {
                entry.place.as_ref().is_some_and(|at| place(&at.country, country_name(&at.country)))
            }
            Scope::City => {
                entry.place.as_ref().is_some_and(|at| place(&at.city, city_name(&at.city)))
            }
        }
    }
}

/// Something that fits what is being typed, and would become a token.
#[derive(Clone, Debug, PartialEq)]
pub struct Hint {
    pub token: Token,
    /// For its icon.
    pub app: Option<App>,
    pub country: String,
}

const HINTS: usize = 8;
/// So that one kind does not hide the others.
const HINTS_OF_A_KIND: usize = 3;

/// The best ones first: those that start with the text, then those used the most.
pub fn hints<'a>(items: impl Iterator<Item = &'a Item>, text: &str) -> Vec<Hint> {
    let text = text.trim().to_lowercase();
    if text.is_empty() {
        return Vec::new();
    }
    // 0 if it starts with the text, 1 if one of its words does, 2 if it only contains it.
    let rank = |name: &str| {
        let name = name.to_lowercase();
        let at = name.find(&text)?;
        let word = name.match_indices(&text).any(|(at, _)| {
            name[..at].chars().next_back().is_none_or(|before| !before.is_alphanumeric())
        });
        Some(if at == 0 { 0 } else { 2 - u8::from(word) })
    };
    let mut found: HashMap<(Scope, String), (u8, usize, &Item)> = HashMap::new();
    let mut add = |scope, name: &str, rank: Option<u8>, item| {
        if let Some(rank) = rank.filter(|_| !name.is_empty()) {
            let hint = found.entry((scope, name.to_owned())).or_insert((rank, 0, item));
            hint.0 = hint.0.min(rank);
            hint.1 += 1;
        }
    };
    let number = text.starts_with(|first: char| first.is_ascii_digit()) || text.contains(':');
    for item in items {
        let entry = &item.entry;
        let shown = app_name(&entry.app);
        let program = rank(&entry.app.name).into_iter().chain(rank(&shown)).min();
        add(Scope::Program, &entry.app.name, program, item);
        if let Some(host) = &entry.host {
            match rank(&item.domain) {
                None => add(Scope::Server, host, rank(host), item),
                rank => add(Scope::Server, &item.domain, rank, item),
            }
        }
        if let Some(place) = &entry.place {
            for (scope, english, shown) in [
                (Scope::Country, &place.country, country_name(&place.country)),
                (Scope::City, &place.city, city_name(&place.city)),
            ] {
                add(scope, shown, rank(english).into_iter().chain(rank(shown)).min(), item);
            }
        }
        // Numbers are in the middle of everything, so only from their start.
        if number {
            let start = |name: &str| rank(name).filter(|rank| *rank == 0);
            let (port, address) = (entry.port.to_string(), entry.address.to_string());
            add(Scope::Service, &port, start(&port), item);
            add(Scope::Address, &address, start(&address), item);
        }
    }
    let mut found: Vec<_> = found.into_iter().collect();
    found.sort_by(|((a, a_name), (a_rank, a_count, _)), ((b, b_name), (b_rank, b_count, _))| {
        (a_rank, Reverse(a_count), a_name, a.key()).cmp(&(
            b_rank,
            Reverse(b_count),
            b_name,
            b.key(),
        ))
    });
    let mut kinds: HashMap<Scope, usize> = HashMap::new();
    found
        .into_iter()
        .filter(|((scope, _), _)| {
            let count = kinds.entry(*scope).or_default();
            *count += 1;
            *count <= HINTS_OF_A_KIND
        })
        .filter_map(|((scope, name), (_, _, item))| {
            let entry = &item.entry;
            let country = entry.place.as_ref().filter(|_| scope == Scope::Country);
            Some(Hint {
                token: Token::whole(scope, &name)?,
                app: (scope == Scope::Program).then(|| entry.app.clone()),
                country: country.map_or_else(String::new, |place| place.code.clone()),
            })
        })
        .take(HINTS)
        .collect()
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Filter {
    pub tokens: Vec<Token>,
    /// What is being typed, which counts already.
    pub typing: Option<Token>,
    pub incoming: bool,
    pub denied: bool,
    /// Only what the mode decided, without a rule.
    pub unconfirmed: bool,
    /// Only what was used since then.
    pub since: Option<i64>,
    /// Only these: what was chosen on the map, or active in a part of the chart.
    pub chosen: Option<BTreeSet<u64>>,
    pub active: Option<BTreeSet<u64>>,
}

impl Filter {
    pub fn fits(&self, item: &Item) -> bool {
        let entry = &item.entry;
        (!self.incoming || entry.direction == Direction::In)
            && (!self.denied || denied(item))
            && (!self.unconfirmed || entry.unconfirmed)
            && self.since.is_none_or(|since| entry.last >= since)
            && self.chosen.as_ref().is_none_or(|ids| ids.contains(&entry.id))
            && self.active.as_ref().is_none_or(|ids| ids.contains(&entry.id))
            && self.tokens.iter().chain(&self.typing).all(|token| token.fits(item))
    }
}

/// By the rules of now, or by the mode the last time.
pub fn denied(item: &Item) -> bool {
    let entry = &item.entry;
    match entry.decision {
        Some((action, _)) => action == Action::Deny,
        None => entry.last_denied > entry.last_allowed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::tests::entry;

    fn fits(tokens: &[(Scope, &str)]) -> bool {
        let tokens = tokens.iter().filter_map(|(scope, text)| Token::new(*scope, text)).collect();
        let item = Item::new(entry(1, "Brave", "www.example.com", 10));
        Filter { tokens, ..Filter::default() }.fits(&item)
    }

    #[test]
    fn words() {
        assert!(fits(&[]));
        assert!(fits(&[(Scope::Names, "BRA"), (Scope::Names, "example")]));
        assert!(!fits(&[(Scope::Names, "brave"), (Scope::Names, "other")]));
        assert!(!fits(&[(Scope::Program, "example")]));
        assert!(fits(&[(Scope::Service, "tcp 443")]));
        assert!(!fits(&[(Scope::Service, "44")]));
        assert!(fits(&[(Scope::Address, "93.184")]));
        assert!(!fits(&[(Scope::Names, "93.184")]), "it has a name");
        assert!(fits(&[(Scope::Country, "germany")]));
        assert!(!fits(&[(Scope::City, "germany")]));
        assert!(fits(&[(Scope::City, "FRANK")]));
        assert_eq!(Token::new(Scope::Names, "  "), None);
    }

    #[test]
    fn chosen_names() {
        let item = Item::new(entry(1, "Brave", "www.example.com", 10));
        let fits = |scope, text| Token::whole(scope, text).unwrap().fits(&item);
        assert!(fits(Scope::Server, "example.com"));
        assert!(fits(Scope::Server, "www.example.com"));
        assert!(!fits(Scope::Server, "ample.com"));
        assert!(fits(Scope::Program, "Brave"));
        assert!(!fits(Scope::Program, "Bra"));
        assert!(fits(Scope::Country, "Germany"));
        let mut token = Token::whole(Scope::Server, "ample.com").unwrap();
        token.set_scope(Scope::Names);
        assert!(token.fits(&item), "now they are only words");
    }

    #[test]
    fn suggestions() {
        let items = [
            entry(1, "Brave", "www.example.com", 10),
            entry(2, "Brave", "api.example.com", 10),
            entry(3, "Free Games", "frames.net", 10),
        ]
        .map(Item::new);
        let found = |text: &str| -> Vec<(Scope, String)> {
            let hints = hints(items.iter(), text);
            hints.into_iter().map(|hint| (hint.token.scope, hint.token.text)).collect()
        };
        let named = |scope, text: &str| (scope, text.to_owned());
        assert_eq!(
            found("fr"),
            [
                named(Scope::City, "Frankfurt"),
                named(Scope::Program, "Free Games"),
                named(Scope::Server, "frames.net")
            ]
        );
        assert_eq!(found("games"), [named(Scope::Program, "Free Games")]);
        assert_eq!(found("api"), [named(Scope::Server, "api.example.com")]);
        assert_eq!(found("EXAMPLE"), [named(Scope::Server, "example.com")]);
        assert_eq!(found("44"), [named(Scope::Service, "443")]);
        assert_eq!(found("93.1"), [named(Scope::Address, "93.184.216.34")]);
        assert_eq!(found("  "), []);
        let many: Vec<_> =
            (0..9).map(|at| Item::new(entry(at, "Brave", &format!("a{at}.net"), 1))).collect();
        let servers = hints(many.iter(), "a");
        let servers = servers.iter().filter(|hint| hint.token.scope == Scope::Server);
        assert_eq!(servers.count(), HINTS_OF_A_KIND);
    }

    #[test]
    fn buttons() {
        let mut item = Item::new(entry(1, "Brave", "www.example.com", 10));
        let only = |filter: Filter, item: &Item| filter.fits(item);
        assert!(!only(Filter { incoming: true, ..Filter::default() }, &item));
        assert!(!only(Filter { denied: true, ..Filter::default() }, &item));
        assert!(only(Filter { since: Some(10), ..Filter::default() }, &item));
        assert!(!only(Filter { since: Some(11), ..Filter::default() }, &item));
        assert!(!only(Filter { chosen: Some([2].into()), ..Filter::default() }, &item));
        item.entry.decision = Some((Action::Deny, snitch_core::rules::Source::Rule(1)));
        assert!(only(Filter { denied: true, ..Filter::default() }, &item));
    }
}
