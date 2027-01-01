//! Files of the user: what was set up, and answers, so that the same question is not sent
//! again. Other users cannot read them, as they tell which apps and servers are used.

use super::answer::Answer;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const DAY: i64 = 24 * 60 * 60;
/// What people say about servers changes slowly, and models even less.
const LONGEST: i64 = 30 * DAY;
const MOST: usize = 300;

/// Not in the service, which has nothing to do with it, and so not in backups. The key is
/// in the [keyring](super::keyring).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Setup {
    pub on: bool,
    pub address: String,
    pub model: String,
    /// Servers about which the user was told what they get, by their origin.
    pub told: Vec<String>,
}

impl Setup {
    pub fn read(file: &Path) -> Self {
        let text = fs::read(file).ok();
        text.and_then(|text| serde_json::from_slice(&text).ok()).unwrap_or_default()
    }

    pub fn write(&self, file: &Path) -> io::Result<()> {
        write(file, &serde_json::to_vec_pretty(self)?)
    }
}

pub(crate) fn write(file: &Path, text: &[u8]) -> io::Result<()> {
    if let Some(folder) = file.parent() {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(folder)?;
    }
    let new = file.with_extension("new");
    let mut options = fs::OpenOptions::new();
    let options = options.write(true).create(true).truncate(true).mode(0o600);
    io::Write::write_all(&mut options.open(&new)?, text)?;
    fs::rename(new, file)
}

#[derive(Serialize, Deserialize)]
struct Known {
    question: String,
    time: i64,
    answer: Answer,
}

pub struct Answers {
    pub file: PathBuf,
}

impl Answers {
    fn read(&self, now: i64) -> Vec<Known> {
        let text = fs::read(&self.file).ok();
        let known = text.and_then(|text| serde_json::from_slice::<Vec<Known>>(&text).ok());
        let mut known = known.unwrap_or_default();
        // One from the future is from a time when the clock was wrong.
        known.retain(|known| (0..LONGEST).contains(&(now - known.time)));
        known
    }

    /// With when it was given.
    pub fn get(&self, question: &str, now: i64) -> Option<(Answer, i64)> {
        let found = self.read(now).into_iter().find(|known| known.question == question)?;
        Some((found.answer, found.time))
    }

    pub fn put(&self, question: &str, answer: &Answer, now: i64) -> io::Result<()> {
        let mut known = self.read(now);
        known.retain(|known| known.question != question);
        known.push(Known { question: question.to_owned(), time: now, answer: answer.clone() });
        let old = known.len().saturating_sub(MOST);
        known.drain(..old);
        write(&self.file, &serde_json::to_vec(&known)?)
    }

    pub fn forget(&self) {
        let _ = fs::remove_file(&self.file);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn folder(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("snitch-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        folder
    }

    #[test]
    fn a_setup() {
        let folder = folder("setup");
        let file = folder.join("linux-snitch/ask.json");
        assert_eq!(Setup::read(&file), Setup::default());
        assert!(!Setup::default().on);
        let setup = Setup { on: true, address: "a".into(), ..Setup::default() };
        setup.write(&file).unwrap();
        assert_eq!(Setup::read(&file), setup);
        assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        fs::write(&file, r#"{"on": true, "later": 1}"#).unwrap();
        assert!(Setup::read(&file).on);
        fs::write(&file, "broken").unwrap();
        assert!(!Setup::read(&file).on);
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn answers_for_some_time() {
        let folder = folder("answers");
        let answers = Answers { file: folder.join("answers.json") };
        let answer = |text: &str| Answer { what: text.into(), ..Answer::default() };
        let now = 100 * DAY;
        assert_eq!(answers.get("a", now), None);
        answers.put("a", &answer("1"), now).unwrap();
        answers.put("b", &answer("2"), now).unwrap();
        answers.put("a", &answer("3"), now + 1).unwrap();
        assert_eq!(answers.get("a", now + 5), Some((answer("3"), now + 1)));
        assert_eq!(answers.get("b", now + LONGEST), None);
        assert_eq!(answers.get("b", now - DAY), None);
        for at in 0..MOST {
            answers.put(&at.to_string(), &answer("4"), now).unwrap();
        }
        assert_eq!(answers.get("b", now), None, "the oldest goes");
        answers.forget();
        assert_eq!(answers.get("1", now), None);
        fs::remove_dir_all(folder).unwrap();
    }
}
