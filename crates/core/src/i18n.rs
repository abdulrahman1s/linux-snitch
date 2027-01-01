//! Texts in the language of the user, from `locales/<language>/*.ftl` (Fluent). They are
//! part of the program. To add a language: a folder like `locales/en`, and a line in
//! [`LANGUAGES`]. A text that is missing is shown in English.

pub use fluent_bundle::{FluentArgs, FluentValue};
use fluent_bundle::{FluentResource, concurrent::FluentBundle};
use std::sync::OnceLock;
use unic_langid::LanguageIdentifier;

pub struct Language {
    pub code: &'static str,
    /// In the language itself.
    pub name: &'static str,
    pub right_to_left: bool,
    files: &'static [(&'static str, &'static str)],
}

macro_rules! files {
    ($code:literal) => {
        &[
            ("core", include_str!(concat!("../../../locales/", $code, "/core.ftl"))),
            ("app", include_str!(concat!("../../../locales/", $code, "/app.ftl"))),
            ("manage", include_str!(concat!("../../../locales/", $code, "/manage.ftl"))),
            ("map", include_str!(concat!("../../../locales/", $code, "/map.ftl"))),
            ("about", include_str!(concat!("../../../locales/", $code, "/about.ftl"))),
            ("pause", include_str!(concat!("../../../locales/", $code, "/pause.ftl"))),
            ("limits", include_str!(concat!("../../../locales/", $code, "/limits.ftl"))),
            ("dns", include_str!(concat!("../../../locales/", $code, "/dns.ftl"))),
            ("cli", include_str!(concat!("../../../locales/", $code, "/cli.ftl"))),
            ("notices", include_str!(concat!("../../../locales/", $code, "/notices.ftl"))),
        ]
    };
}

/// The first one is complete, and used where another lacks a text.
pub const LANGUAGES: &[Language] = &[
    Language { code: "en", name: "English", right_to_left: false, files: files!("en") },
    Language { code: "ar", name: "العربية", right_to_left: true, files: files!("ar") },
];

type Bundle = FluentBundle<FluentResource>;

struct Chosen {
    language: &'static Language,
    bundles: Vec<Bundle>,
}

static CHOSEN: OnceLock<Chosen> = OnceLock::new();

/// Uses this language, if it is the first call. `None`: that of the environment.
pub fn start(code: Option<&str>) -> &'static Language {
    chosen(code).language
}

pub fn language() -> &'static Language {
    chosen(None).language
}

fn chosen(code: Option<&str>) -> &'static Chosen {
    CHOSEN.get_or_init(|| {
        let language = match code {
            Some(code) => find(code),
            None if cfg!(test) => None,
            None => environment(),
        };
        let english = &LANGUAGES[0];
        let language = language.unwrap_or(english);
        let mut bundles = vec![bundle(language)];
        if language.code != english.code {
            bundles.push(bundle(english));
        }
        Chosen { language, bundles }
    })
}

fn find(locale: &str) -> Option<&'static Language> {
    let code = locale.split(['_', '-', '.', '@']).next()?;
    LANGUAGES.iter().find(|language| language.code == code)
}

/// As gettext does it: `LANGUAGE` is a list, and has no meaning in the C locale.
fn environment() -> Option<&'static Language> {
    let value = |name| std::env::var(name).ok().filter(|value| !value.is_empty());
    let locale = ["LC_ALL", "LC_MESSAGES", "LANG"].into_iter().find_map(value)?;
    if matches!(locale.as_str(), "C" | "POSIX" | "C.UTF-8") {
        return None;
    }
    value("LANGUAGE").and_then(|list| list.split(':').find_map(find)).or_else(|| find(&locale))
}

fn bundle(language: &Language) -> Bundle {
    let id: LanguageIdentifier = language.code.parse().expect("a code of LANGUAGES");
    let mut bundle = Bundle::new_concurrent(vec![id]);
    // Marks around each gap, so that a Latin name does not turn the sentence around it.
    bundle.set_use_isolating(language.right_to_left);
    for (_, text) in language.files {
        // What is wrong in a file is left out. The tests find it.
        let resource = FluentResource::try_new((*text).to_owned());
        bundle.add_resource_overriding(resource.unwrap_or_else(|(resource, _)| resource));
    }
    bundle
}

fn format(bundle: &Bundle, key: &str, args: Option<&FluentArgs>) -> Option<String> {
    let pattern = bundle.get_message(key)?.value()?;
    Some(bundle.format_pattern(pattern, args, &mut Vec::new()).into_owned())
}

pub fn text(key: &str) -> String {
    with(key, None)
}

/// See [`tr!`](crate::tr).
pub fn with(key: &str, args: Option<&FluentArgs>) -> String {
    let bundles = &chosen(None).bundles;
    bundles.iter().find_map(|bundle| format(bundle, key, args)).unwrap_or_else(|| key.to_owned())
}

/// `tr!("key")`, or `tr!("key", count = 3, name = "x")` for a text with gaps.
#[macro_export]
macro_rules! tr {
    ($key:expr) => { $crate::i18n::text($key) };
    ($key:expr, $($name:ident = $value:expr),+ $(,)?) => {{
        let mut args = $crate::i18n::FluentArgs::new();
        $(args.set(stringify!($name), $value);)+
        $crate::i18n::with($key, Some(&args))
    }};
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    /// The key of each text, with its gaps.
    fn texts(language: &Language) -> BTreeMap<String, BTreeSet<String>> {
        let mut texts = BTreeMap::new();
        for (file, text) in language.files {
            let resource = FluentResource::try_new((*text).to_owned());
            let resource = resource.unwrap_or_else(|(_, problems)| {
                panic!("{}/{file}.ftl: {problems:?}", language.code)
            });
            drop(resource);
            let mut key = String::new();
            for line in text.lines().filter(|line| !line.starts_with('#')) {
                if let Some((name, _)) = line.split_once(" =").filter(|_| !line.starts_with(' ')) {
                    key = name.to_owned();
                    let again = texts.insert(key.clone(), BTreeSet::new());
                    assert!(again.is_none(), "{}: {key} is there twice", language.code);
                }
                for gap in line.split("$").skip(1) {
                    let end = gap.find(|c: char| !c.is_alphanumeric() && c != '_');
                    let gaps = texts.get_mut(&key).expect("a text before its gap");
                    gaps.insert(gap[..end.unwrap_or(gap.len())].to_owned());
                }
            }
        }
        texts
    }

    #[test]
    fn every_language_is_complete() {
        let english = texts(&LANGUAGES[0]);
        for language in &LANGUAGES[1..] {
            let other = texts(language);
            for (key, gaps) in &english {
                assert_eq!(Some(gaps), other.get(key), "{}: {key}", language.code);
            }
            for key in other.keys() {
                assert!(english.contains_key(key), "{}: {key} is not in English", language.code);
            }
        }
    }

    #[test]
    fn plurals_of_arabic() {
        let arabic = bundle(find("ar_EG.UTF-8").unwrap());
        let ago = |count: i64| {
            let mut args = FluentArgs::new();
            args.set("count", count);
            format(&arabic, "ago-minutes", Some(&args)).unwrap()
        };
        let forms: BTreeSet<String> =
            [1, 2, 3, 11].map(|count| ago(count).replace(|c: char| c.is_ascii_digit(), "")).into();
        assert_eq!(forms.len(), 4, "{forms:?}");
    }
}
