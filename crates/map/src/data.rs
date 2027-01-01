//! The files of `data/`, which `data/generate.py` makes.

use gtk::{gdk, gio, glib};
use snitch_core::i18n;
use std::collections::HashMap;
use std::sync::LazyLock;

/// The world is this wide and high in the files.
pub const WORLD: f64 = (1 << 20) as f64;
pub const PREFIX: &str = "/io/github/abdulrahman1s/linux-snitch/map";

pub struct Line {
    pub points: Vec<[i32; 2]>,
    /// Left, top, right, bottom.
    pub bounds: [i32; 4],
    /// A border that not all agree on.
    pub unclear: bool,
}

pub struct Shapes {
    pub land: Vec<Line>,
    pub lakes: Vec<Line>,
    pub borders: Vec<Line>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Country,
    Sea,
    Capital,
    City,
}

pub struct Label {
    pub kind: Kind,
    /// From 0 to 1.
    pub at: (f64, f64),
    /// Shown from here on.
    pub zoom: f64,
    pub text: String,
}

fn file(name: &str) -> glib::Bytes {
    static REGISTERED: std::sync::Once = std::sync::Once::new();
    REGISTERED.call_once(|| {
        gio::resources_register_include!("map.gresource").expect("part of this program");
    });
    gio::resources_lookup_data(&format!("{PREFIX}/{name}"), gio::ResourceLookupFlags::NONE)
        .expect("part of this program")
}

pub fn image(name: &str) -> Option<gdk::Texture> {
    gdk::Texture::from_bytes(&file(name)).ok()
}

pub fn style() -> String {
    String::from_utf8_lossy(&file("style.css")).into_owned()
}

pub static SHAPES: LazyLock<Shapes> = LazyLock::new(|| {
    let bytes = file("shapes.bin");
    let mut reader = Reader(&bytes);
    Shapes { land: reader.layer(), lakes: reader.layer(), borders: reader.layer() }
});

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    /// The opposite of `number` in `generate.py`.
    fn number(&mut self) -> i32 {
        let (mut value, mut shift) = (0u32, 0);
        while let [byte, rest @ ..] = self.0 {
            self.0 = rest;
            value |= u32::from(byte & 0x7f) << shift;
            shift += 7;
            if byte & 0x80 == 0 || shift > 28 {
                break;
            }
        }
        (value >> 1) as i32 ^ -((value & 1) as i32)
    }

    fn layer(&mut self) -> Vec<Line> {
        (0..self.number())
            .map(|_| {
                let unclear = self.number() == 1;
                let mut at = [0, 0];
                let mut bounds = [i32::MAX, i32::MAX, i32::MIN, i32::MIN];
                let points = (0..self.number())
                    .map(|_| {
                        at = [at[0] + self.number(), at[1] + self.number()];
                        bounds = [
                            bounds[0].min(at[0]),
                            bounds[1].min(at[1]),
                            bounds[2].max(at[0]),
                            bounds[3].max(at[1]),
                        ];
                        at
                    })
                    .collect();
                Line { points, bounds, unclear }
            })
            .collect()
    }
}

/// The important ones first.
pub static LABELS: LazyLock<Vec<Label>> = LazyLock::new(|| {
    let bytes = file("labels.tsv");
    let arabic = i18n::language().code == "ar";
    String::from_utf8_lossy(&bytes).lines().filter_map(|line| label(line, arabic)).collect()
});

/// The name of a city in the language of the user. Databases of places have it in English.
pub fn city(english: &str) -> &str {
    if i18n::language().code == "ar" { arabic_city(english).unwrap_or(english) } else { english }
}

/// The same for a country.
pub fn country(english: &str) -> &str {
    if i18n::language().code == "ar" { arabic_country(english).unwrap_or(english) } else { english }
}

#[derive(Default)]
struct Names {
    countries: HashMap<String, String>,
    cities: HashMap<String, String>,
}

/// From English to Arabic.
static NAMES: LazyLock<Names> = LazyLock::new(|| {
    let bytes = file("labels.tsv");
    let text = String::from_utf8_lossy(&bytes);
    let mut names = Names::default();
    for line in text.lines() {
        if let [kind, _, _, _, english, arabic] = line.split('\t').collect::<Vec<_>>()[..]
            && !arabic.is_empty()
        {
            let list = match kind {
                "country" => &mut names.countries,
                "capital" | "city" => &mut names.cities,
                _ => continue,
            };
            // The most important one of that name.
            list.entry(simple(english)).or_insert_with(|| arabic.to_owned());
        }
    }
    for (english, ours) in SAME {
        if let Some(arabic) = names.countries.get(&simple(ours)).cloned() {
            names.countries.insert(simple(english), arabic);
        }
    }
    let more = |list: &mut HashMap<String, String>, names: &[(&str, &str)]| {
        for (english, arabic) in names {
            list.entry(simple(english)).or_insert_with(|| (*arabic).to_owned());
        }
    };
    more(&mut names.countries, MORE_COUNTRIES);
    more(&mut names.cities, MORE_CITIES);
    names
});

fn arabic_country(english: &str) -> Option<&'static str> {
    NAMES.countries.get(&simple(english)).map(String::as_str)
}

fn arabic_city(english: &str) -> Option<&'static str> {
    // Some have a part of the city behind it: "San Jose (Downtown)".
    let whole = english.split(" (").next().unwrap_or(english);
    NAMES.cities.get(&simple(whole)).map(String::as_str)
}

/// Not every database writes the accents.
fn simple(name: &str) -> String {
    glib::normalize(name, glib::NormalizeMode::All)
        .chars()
        .filter(|letter| !('\u{300}'..='\u{36f}').contains(letter))
        .map(|letter| match letter {
            '’' => '\'',
            '-' => ' ',
            letter => letter,
        })
        .collect::<String>()
        .trim()
        .to_lowercase()
}

/// How the databases of DB-IP and MaxMind call a country, and how `labels.tsv` does.
const SAME: &[(&str, &str)] = &[
    ("Brunei", "Brunei Darussalam"),
    ("Cabo Verde", "Republic of Cabo Verde"),
    ("Congo Republic", "Republic of the Congo"),
    ("Czechia", "Czech Republic"),
    ("DR Congo", "Democratic Republic of the Congo"),
    ("Eswatini", "Kingdom of eSwatini"),
    ("Falkland Islands", "Falkland Islands / Malvinas"),
    ("Faroe Islands", "Faeroe Islands"),
    ("French Southern Territories", "French Southern and Antarctic Lands"),
    ("Gambia", "The Gambia"),
    ("Hashemite Kingdom of Jordan", "Jordan"),
    ("Heard Island and McDonald Islands", "Heard I. and McDonald Islands"),
    ("Ivory Coast", "Côte d'Ivoire"),
    ("Laos", "Lao PDR"),
    ("Micronesia", "Federated States of Micronesia"),
    ("North Korea", "Dem. Rep. Korea"),
    ("Palestinian Territory", "Palestine"),
    ("Pitcairn", "Pitcairn Islands"),
    ("Republic of Lithuania", "Lithuania"),
    ("Republic of Moldova", "Moldova"),
    ("Russia", "Russian Federation"),
    ("South Georgia and the South Sandwich Islands", "South Georgia and the Islands"),
    ("South Korea", "Republic of Korea"),
    ("St Kitts and Nevis", "Saint Kitts and Nevis"),
    ("The Netherlands", "Netherlands"),
    ("Türkiye", "Turkey"),
    ("U.S. Virgin Islands", "United States Virgin Islands"),
    ("Vatican City", "Vatican"),
    ("Wallis and Futuna", "Wallis and Futuna Islands"),
];

/// Those that the map has as a part of another one.
const MORE_COUNTRIES: &[(&str, &str)] = &[
    ("Bonaire, Saint Eustatius and Saba", "بونير وسينت أوستاتيوس وسابا"),
    ("Bouvet Island", "جزيرة بوفيه"),
    ("Christmas Island", "جزيرة الكريسماس"),
    ("Cocos Islands", "جزر كوكوس"),
    ("French Guiana", "غويانا الفرنسية"),
    ("Gibraltar", "جبل طارق"),
    ("Guadeloupe", "غوادلوب"),
    ("Martinique", "مارتينيك"),
    ("Mayotte", "مايوت"),
    ("Reunion", "لا ريونيون"),
    ("Svalbard and Jan Mayen", "سفالبارد ويان ماين"),
    ("Tokelau", "توكيلاو"),
    ("United States Minor Outlying Islands", "جزر الولايات المتحدة الصغيرة النائية"),
];

/// Small towns with large data centres.
const MORE_CITIES: &[(&str, &str)] = &[
    ("Ashburn", "أشبورن"),
    ("Boardman", "بوردمان"),
    ("Council Bluffs", "كاونسل بلافس"),
    ("Falkenstein", "فالكنشتاين"),
    ("Frankfurt am Main", "فرانكفورت"),
    ("Gravelines", "غرافلين"),
    ("Hillsboro", "هيلزبورو"),
    ("Mountain View", "ماونتن فيو"),
    ("Roubaix", "روبيه"),
];

fn label(line: &str, arabic: bool) -> Option<Label> {
    let mut parts = line.split('\t');
    let kind = match parts.next()? {
        "country" => Kind::Country,
        "sea" => Kind::Sea,
        "capital" => Kind::Capital,
        _ => Kind::City,
    };
    let x: f64 = parts.next()?.parse().ok()?;
    let y: f64 = parts.next()?.parse().ok()?;
    let zoom = parts.next()?.parse().ok()?;
    let english = parts.next()?;
    let other = parts.next().filter(|text| arabic && !text.is_empty());
    let text = match (other, kind) {
        (Some(text), _) => text.to_owned(),
        (None, Kind::Country) => english.to_uppercase(),
        _ => english.to_owned(),
    };
    Some(Label { kind, at: (x / WORLD, y / WORLD), zoom, text })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_are_whole() {
        let shapes = &*SHAPES;
        assert!(shapes.land.len() > 1000 && shapes.lakes.len() > 100 && shapes.borders.len() > 300);
        let inside = |line: &Line| line.bounds.iter().all(|at| (0..=1 << 20).contains(at));
        for line in shapes.land.iter().chain(&shapes.lakes).chain(&shapes.borders) {
            assert!(inside(line) && line.points.len() > 1);
        }
        assert!(LABELS.len() > 5000);
        assert!(LABELS.iter().any(|label| label.text == "GERMANY" && label.kind == Kind::Country));
        assert!(image("sea.jpg").is_some() && image("land/1-7-7.jpg").is_some());
    }

    #[test]
    fn arabic_names() {
        let line = "country\t524288\t524288\t2.0\tEgypt\tمصر";
        assert_eq!(label(line, true).unwrap().text, "مصر");
        assert_eq!(label(line, false).unwrap().text, "EGYPT");
        assert_eq!(label("city\t1\t1\t2.0\tTanta\t", true).unwrap().text, "Tanta");
    }

    #[test]
    fn names_of_databases() {
        let country = |name| arabic_country(name).unwrap_or_default();
        assert_eq!(country("Germany"), "ألمانيا");
        assert_eq!(country("United States"), "الولايات المتحدة");
        assert_eq!(country("Curacao"), country("Curaçao"));
        assert_eq!(country("Reunion"), country("Réunion"));
        for (english, ours) in SAME {
            assert!(!country(ours).is_empty(), "{ours} is not in labels.tsv");
            assert_eq!(country(english), country(ours));
        }
        // All that DB-IP writes in another way than labels.tsv, as of November 2026.
        for english in [
            "Aland Islands",
            "Bonaire, Saint Eustatius and Saba ",
            "Bouvet Island",
            "Brunei",
            "Cabo Verde",
            "Christmas Island",
            "Cocos Islands",
            "Curacao",
            "Czechia",
            "Eswatini",
            "Falkland Islands",
            "Faroe Islands",
            "French Guiana",
            "French Southern Territories",
            "Gambia",
            "Gibraltar",
            "Guadeloupe",
            "Heard Island and McDonald Islands",
            "Ivory Coast",
            "Laos",
            "Martinique",
            "Mayotte",
            "Micronesia",
            "North Korea",
            "Palestinian Territory",
            "Pitcairn",
            "Reunion",
            "Russia",
            "Saint Barthelemy",
            "Saint Martin",
            "Sao Tome and Principe",
            "South Korea",
            "Svalbard and Jan Mayen",
            "South Georgia and the South Sandwich Islands",
            "The Netherlands",
            "Timor Leste",
            "Tokelau",
            "U.S. Virgin Islands",
            "United States Minor Outlying Islands",
            "Wallis and Futuna",
        ] {
            assert!(arabic_country(english).is_some(), "{english}");
        }
        assert_eq!(arabic_country("Undefined"), None);
        assert_eq!(arabic_city("Zurich"), Some("زيورخ"));
        assert_eq!(arabic_city("San Jose (Downtown)"), arabic_city("San Jose"));
        assert_eq!(arabic_city("Ashburn"), Some("أشبورن"));
        assert_eq!(arabic_city("Nowhere at all"), None);
    }
}
