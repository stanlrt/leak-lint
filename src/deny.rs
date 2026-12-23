//! The hashed denylist. The list holds truncated SHA-256 hashes, so it can be
//! stored where people read it without showing the names it guards.

use std::collections::{BTreeSet, HashSet};
use std::sync::LazyLock;

use regex::Regex;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

use crate::text::{is_space, trim, units};

const MAX_NAME_WORDS: usize = 4;
const MIN_KEY_UNITS: usize = 6;
/// Most consecutive delimiter-separated parts joined into one raw candidate.
const MAX_RAW_SPAN: usize = 8;
/// Hex characters kept from each SHA-256.
const HASH_HEX_LENGTH: usize = 16;

static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})").expect("valid pattern")
});
static MARKS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\p{M}+").expect("valid pattern"));
static NOT_WORDS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^\p{L}\p{N}]+").expect("valid pattern"));

/// Every email address in `text`, with its domain.
pub fn emails(text: &str) -> impl Iterator<Item = (&str, &str)> {
    EMAIL.captures_iter(text).map(|found| {
        let (address, [domain]) = found.extract();
        (address, domain)
    })
}

/// Lowercase words without diacritics, joined by single spaces.
pub fn name_key(text: &str) -> String {
    if text.is_ascii() {
        let mut key = String::with_capacity(text.len());
        for word in text
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|word| !word.is_empty())
        {
            if !key.is_empty() {
                key.push(' ');
            }
            key.extend(word.chars().map(|c| c.to_ascii_lowercase()));
        }
        return key;
    }
    let decomposed: String = text.nfkd().collect();
    let plain = MARKS.replace_all(&decomposed, "").to_lowercase();
    NOT_WORDS.replace_all(&plain, " ").trim().to_owned()
}

fn is_raw_delimiter(byte: u8) -> bool {
    b"/=:;,?&#@|\\()[]{}<>".contains(&byte)
}

fn is_raw_edge(c: char) -> bool {
    "()[]{}<>,;:.".contains(c)
}

fn hash(kind: &[u8], key: &str) -> u64 {
    let digest = Sha256::new()
        .chain_update(kind)
        .chain_update(key.as_bytes())
        .finalize();
    u64::from_be_bytes(digest[..8].try_into().expect("a SHA-256 has 32 bytes"))
}

fn name_hash(form: &str) -> Option<u64> {
    let key = name_key(form);
    (units(&key) >= MIN_KEY_UNITS && key.split(' ').count() <= MAX_NAME_WORDS)
        .then(|| hash(b"name:", &key))
}

/// As typed, first-last, last-first and surname alone.
fn name_forms(name: &str) -> Vec<String> {
    let words: Vec<&str> = name
        .split(is_space)
        .filter(|word| !word.is_empty())
        .collect();
    let (Some(first), Some(last)) = (words.first(), words.last()) else {
        return Vec::new();
    };
    vec![
        name.to_owned(),
        format!("{first} {last}"),
        format!("{last} {first}"),
        (*last).to_owned(),
    ]
}

/// The hashes that find one private entry: a name in both word orders, an
/// email address or a token. Empty when the scan could never find it.
fn entry_hashes(entry: &str) -> Vec<u64> {
    let entry = trim(entry);
    let mut hashes: Vec<u64> = name_hash(entry).into_iter().collect();
    let words: Vec<&str> = entry
        .split(is_space)
        .filter(|word| !word.is_empty())
        .collect();
    if let [first @ .., last] = words.as_slice()
        && !first.is_empty()
    {
        hashes.extend(name_hash(&format!("{last} {}", first.join(" "))));
    }
    let is_token = !entry.contains(|c| is_space(c) || matches!(c, '"' | '\'' | '`'));
    if is_token && units(entry) >= MIN_KEY_UNITS {
        hashes.push(hash(b"raw:", entry));
    }
    let keys = emails(entry).map(|(address, _)| hash(b"email:", &address.to_ascii_lowercase()));
    hashes.extend(keys);
    hashes
}

/// The hashes of a list of private entries, and the lines that no scan can find.
#[derive(Debug, Default)]
pub struct Hashed {
    hashes: BTreeSet<u64>,
    pub useless_lines: Vec<usize>,
}

impl Hashed {
    /// Reads one entry per line; blank lines are dropped.
    pub fn new(list: &str) -> Self {
        let mut hashed = Self::default();
        for (index, line) in list.split('\n').enumerate() {
            if trim(line).is_empty() {
                continue;
            }
            let entry = entry_hashes(line);
            if entry.is_empty() {
                hashed.useless_lines.push(index + 1);
            }
            hashed.hashes.extend(entry);
        }
        hashed
    }

    /// The text of a denylist: one hash per line.
    pub fn to_text(&self) -> String {
        self.hashes
            .iter()
            .map(|hash| format!("{hash:016x}\n"))
            .collect()
    }
}

#[derive(Debug, Clone)]
pub struct Denylist(HashSet<u64>);

impl Denylist {
    /// One truncated hash per line; blank lines are dropped. Any other line,
    /// or an empty list, is an error that does not repeat the line.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let mut hashes = HashSet::new();
        for line in raw.split('\n').map(trim).filter(|line| !line.is_empty()) {
            let is_hash = line.len() == HASH_HEX_LENGTH
                && line.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
            let parsed = is_hash
                .then(|| u64::from_str_radix(line, 16).ok())
                .flatten();
            hashes.insert(parsed.ok_or("The denylist has a line that is no hash. Make the list with `hash`, or pass the names themselves with --names.")?);
        }
        if hashes.is_empty() {
            return Err("The denylist is empty.".to_owned());
        }
        Ok(Self(hashes))
    }

    /// The denylist of a list of private entries.
    pub fn from_entries(entries: &Hashed) -> Result<Self, String> {
        if entries.hashes.is_empty() {
            return Err("The list of names is empty.".to_owned());
        }
        Ok(Self(entries.hashes.iter().copied().collect()))
    }

    pub fn merge(&mut self, other: Self) {
        self.0.extend(other.0);
    }

    /// Drops every hash that a form of these names produces.
    pub fn allow_names(&mut self, names: &[String]) {
        for form in names.iter().flat_map(|name| name_forms(name)) {
            for hash in entry_hashes(&form) {
                self.0.remove(&hash);
            }
        }
    }

    /// True when a name, email or token in `text` is on the list.
    pub fn matches(&self, text: &str) -> bool {
        !self.0.is_empty() && (self.has_name(text) || self.has_email(text) || self.has_token(text))
    }

    fn has(&self, kind: &[u8], key: &str) -> bool {
        self.0.contains(&hash(kind, key))
    }

    fn has_name(&self, text: &str) -> bool {
        let key = name_key(text);
        let mut starts = vec![0];
        starts.extend(key.match_indices(' ').map(|(at, _)| at + 1));
        let ends: Vec<usize> = starts[1..]
            .iter()
            .map(|start| start - 1)
            .chain([key.len()])
            .collect();
        starts.iter().enumerate().any(|(first, &from)| {
            ends[first..].iter().take(MAX_NAME_WORDS).any(|&to| {
                let window = &key[from..to];
                units(window) >= MIN_KEY_UNITS && self.has(b"name:", window)
            })
        })
    }

    fn has_email(&self, text: &str) -> bool {
        text.contains('@')
            && emails(text).any(|(address, _)| self.has(b"email:", &address.to_ascii_lowercase()))
    }

    fn has_token(&self, text: &str) -> bool {
        text.split(|c| is_space(c) || matches!(c, '"' | '\'' | '`'))
            .filter(|run| units(run) >= MIN_KEY_UNITS)
            .any(|run| self.has_raw_run(run))
    }

    fn has_raw_run(&self, run: &str) -> bool {
        if self.has_raw(run) {
            return true;
        }
        let mut starts = vec![0];
        let mut ends = Vec::new();
        for (index, _) in run
            .bytes()
            .enumerate()
            .filter(|&(_, b)| is_raw_delimiter(b))
        {
            ends.push(index);
            starts.push(index + 1);
        }
        ends.push(run.len());
        starts.iter().enumerate().any(|(first, &from)| {
            ends[first..]
                .iter()
                .take(MAX_RAW_SPAN)
                .any(|&to| self.has_raw(&run[from..to]))
        })
    }

    fn has_raw(&self, value: &str) -> bool {
        if units(value) < MIN_KEY_UNITS {
            return false;
        }
        if self.has(b"raw:", value) {
            return true;
        }
        let stripped = value.trim_matches(is_raw_edge);
        stripped.len() != value.len()
            && units(stripped) >= MIN_KEY_UNITS
            && self.has(b"raw:", stripped)
    }
}
