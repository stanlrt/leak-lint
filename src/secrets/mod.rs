//! API keys, tokens and passwords.
//!
//! The rules in `gitleaks.toml` are an unchanged copy from gitleaks 8.30.1
//! (MIT, see `LICENSE-gitleaks`), and the matching follows gitleaks. It is
//! stricter in two places: a file is read whole, not in chunks, and an
//! allowlist for lines sees one line, also at the end of a file.

mod decode;
mod rules;

use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickKind};
use regex::bytes::Regex;

use decode::{Decoded, Span};
use rules::{Allowlist, Rule, RuleSet, compile};

/// How many times encoded text inside encoded text is decoded.
const MAX_DECODE_DEPTH: usize = 5;

/// The line of a secret and the rule that found it. Line 0 is the path.
pub type Secret = (usize, String);

pub struct Secrets {
    rules: Vec<Rule>,
    /// Compiled when a file first needs it: most files need few rules.
    regexes: Vec<OnceLock<Result<Regex, String>>>,
    global: Vec<Allowlist>,
    allowed: Vec<Regex>,
    keywords: AhoCorasick,
    /// The rules of each keyword in `keywords`.
    rules_of: Vec<Vec<usize>>,
    always: Vec<usize>,
}

struct Match {
    line: usize,
    rule: usize,
    secret: Vec<u8>,
}

impl Secrets {
    /// `ignored_rules` do not run. `ignored_values` holds regexes for values
    /// that are no finding.
    pub fn new(ignored_rules: &[String], ignored_values: &[String]) -> Result<Self, String> {
        let RuleSet { mut rules, global } = RuleSet::built_in()?;
        if let Some(unknown) = ignored_rules
            .iter()
            .find(|id| !rules.iter().any(|r| r.id == **id))
        {
            return Err(format!("There is no secret rule named {unknown}."));
        }
        rules.retain(|rule| !ignored_rules.contains(&rule.id));
        let mut words: Vec<String> = Vec::new();
        let mut rules_of: Vec<Vec<usize>> = Vec::new();
        let mut index: HashMap<String, usize> = HashMap::new();
        for (at, rule) in rules.iter().enumerate() {
            for keyword in &rule.keywords {
                let word = *index
                    .entry(keyword.to_lowercase())
                    .or_insert_with_key(|key| {
                        words.push(key.clone());
                        rules_of.push(Vec::new());
                        words.len() - 1
                    });
                rules_of[word].push(at);
            }
        }
        let keywords = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .kind(Some(AhoCorasickKind::DFA))
            .build(&words)
            .map_err(|error| error.to_string())?;
        Ok(Self {
            regexes: rules.iter().map(|_| OnceLock::new()).collect(),
            always: (0..rules.len())
                .filter(|&at| rules[at].keywords.is_empty())
                .collect(),
            allowed: ignored_values
                .iter()
                .map(|text| compile(text))
                .collect::<Result<_, _>>()?,
            rules,
            global,
            keywords,
            rules_of,
        })
    }

    /// The secrets in one file.
    pub fn find(&self, path: &str, raw: &[u8]) -> Result<BTreeSet<Secret>, String> {
        if self.global.iter().any(|list| list.allows_path(path)) {
            return Ok(BTreeSet::new());
        }
        let mut matches = Vec::new();
        let mut decoded = Decoded::plain(raw);
        for depth in 0..=MAX_DECODE_DEPTH {
            for rule in self.candidates(&decoded.text) {
                self.run(rule, path, raw, &decoded, &mut matches)?;
            }
            if depth == MAX_DECODE_DEPTH {
                break;
            }
            match decoded.decode() {
                Some(next) => decoded = next,
                None => break,
            }
        }
        Ok(self.without_generic_repeats(&matches))
    }

    /// The rules that have a keyword in `text`, or no keyword at all.
    fn candidates(&self, text: &[u8]) -> BTreeSet<usize> {
        let mut found: BTreeSet<usize> = self.always.iter().copied().collect();
        let mut seen = vec![false; self.rules_of.len()];
        for hit in self.keywords.find_overlapping_iter(text) {
            let word = hit.pattern().as_usize();
            if !std::mem::replace(&mut seen[word], true) {
                found.extend(&self.rules_of[word]);
            }
        }
        found
    }

    fn regex(&self, at: usize, pattern: &str) -> Result<&Regex, String> {
        self.regexes[at]
            .get_or_init(|| compile(pattern))
            .as_ref()
            .map_err(Clone::clone)
    }

    fn run(
        &self,
        at: usize,
        path: &str,
        raw: &[u8],
        decoded: &Decoded,
        matches: &mut Vec<Match>,
    ) -> Result<(), String> {
        let rule = &self.rules[at];
        if rule.allowlists.iter().any(|list| list.allows_path(path))
            || rule
                .path
                .as_ref()
                .is_some_and(|regex| !regex.is_match(path.as_bytes()))
        {
            return Ok(());
        }
        let Some(pattern) = &rule.regex else {
            if decoded.is_plain() {
                matches.push(Match {
                    line: 0,
                    rule: at,
                    secret: Vec::new(),
                });
            }
            return Ok(());
        };
        let regex = self.regex(at, pattern)?;
        for found in regex.find_iter(&decoded.text) {
            let span = Span {
                start: found.start(),
                end: found.end(),
            };
            let Some(start) = decoded.original_start(span) else {
                continue;
            };
            let whole = trim_newlines(found.as_bytes());
            let secret = secret_of(regex, whole, rule.secret_group);
            let line = decoded.line_around(span);
            let is_allowed = |list: &Allowlist| list.allows(path, secret, whole, line);
            if rule.entropy.is_some_and(|least| entropy(secret) <= least)
                || self.global.iter().any(is_allowed)
                || rule.allowlists.iter().any(is_allowed)
                || self.allowed.iter().any(|regex| regex.is_match(secret))
            {
                continue;
            }
            matches.push(Match {
                line: 1 + raw[..=start.min(raw.len() - 1)]
                    .iter()
                    .filter(|&&b| b == b'\n')
                    .count(),
                rule: at,
                secret: secret.to_vec(),
            });
        }
        Ok(())
    }

    /// Drops a generic match when a specific rule found the same secret.
    fn without_generic_repeats(&self, matches: &[Match]) -> BTreeSet<Secret> {
        let is_generic = |found: &Match| self.rules[found.rule].id.contains("generic");
        let is_repeat = |found: &Match| {
            matches.iter().any(|other| {
                other.line == found.line
                    && !is_generic(other)
                    && contains(&other.secret, &found.secret)
            })
        };
        matches
            .iter()
            .filter(|found| !(is_generic(found) && is_repeat(found)))
            .map(|found| (found.line, self.rules[found.rule].id.clone()))
            .collect()
    }
}

fn contains(text: &[u8], part: &[u8]) -> bool {
    part.is_empty() || text.windows(part.len()).any(|window| window == part)
}

fn trim_newlines(mut text: &[u8]) -> &[u8] {
    while let [b'\n', rest @ ..] | [rest @ .., b'\n'] = text {
        text = rest;
    }
    text
}

/// The named group, else the first group that is not empty, else the match.
fn secret_of<'a>(regex: &Regex, whole: &'a [u8], group: Option<usize>) -> &'a [u8] {
    let Some(groups) = regex.captures(whole) else {
        return whole;
    };
    let text = |at: usize| groups.get(at).map(|found| found.as_bytes());
    match group {
        Some(at) => text(at).unwrap_or_default(),
        None => (1..groups.len())
            .filter_map(text)
            .find(|text| !text.is_empty())
            .unwrap_or(whole),
    }
}

/// Shannon entropy in bits per character.
#[allow(clippy::cast_precision_loss)] // A secret is far shorter than 2^52 bytes.
fn entropy(secret: &[u8]) -> f64 {
    let mut counts: HashMap<char, usize> = HashMap::new();
    for c in String::from_utf8_lossy(secret).chars() {
        *counts.entry(c).or_default() += 1;
    }
    let length = secret.len() as f64;
    -counts
        .values()
        .map(|&count| count as f64 / length)
        .map(|share| share * share.log2())
        .sum::<f64>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_readme_lists_every_rule() {
        let readme = include_str!("../../README.md");
        let secrets = Secrets::new(&[], &[]).unwrap();
        let names: Vec<String> = secrets
            .rules
            .iter()
            .map(|rule| format!("`{}`", rule.id))
            .collect();
        let list = readme
            .split("<!-- rules -->")
            .nth(1)
            .expect("a list of rules");
        let listed: Vec<&str> = list
            .split_whitespace()
            .map(|name| name.trim_end_matches(','))
            .collect();
        assert_eq!(listed, names);
    }

    #[test]
    fn every_rule_compiles() {
        let secrets = Secrets::new(&[], &[]).unwrap();
        assert_eq!(secrets.rules.len(), 222);
        for (at, rule) in secrets.rules.iter().enumerate() {
            if let Some(pattern) = &rule.regex {
                secrets.regex(at, pattern).unwrap();
            }
        }
    }
}
