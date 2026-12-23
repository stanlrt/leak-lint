//! Reads the gitleaks rule file.

use aho_corasick::AhoCorasick;
use regex::bytes::{Regex, RegexBuilder};
use serde::Deserialize;

const RULES: &str = include_str!("gitleaks.toml");
const REGEX_SIZE_LIMIT: usize = 200 << 20;

/// Compiles a pattern written for Go, where classes such as `\w` are ASCII
/// and a `{` that starts no repetition is a plain character.
pub fn compile(pattern: &str) -> Result<Regex, String> {
    RegexBuilder::new(&escape_plain_braces(pattern))
        .unicode(false)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|error| format!("A secret pattern is not valid: {error}"))
}

fn escape_plain_braces(pattern: &str) -> String {
    let mut text = String::with_capacity(pattern.len());
    let mut in_class = false;
    let mut chars = pattern.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' => {
                text.push(c);
                if let Some((_, escaped)) = chars.next() {
                    text.push(escaped);
                    // `\x{..}` and `\p{..}` own their braces.
                    if matches!(escaped, 'x' | 'p' | 'P') && chars.next_if(|n| n.1 == '{').is_some()
                    {
                        text.push('{');
                    }
                }
                continue;
            }
            '[' if !in_class => {
                in_class = true;
                text.push(c);
                // A `]` that comes first belongs to the class.
                text.extend(chars.next_if(|next| next.1 == '^').map(|next| next.1));
                text.extend(chars.next_if(|next| next.1 == ']').map(|next| next.1));
                continue;
            }
            ']' => in_class = false,
            '{' if !in_class => {
                let has_target = at > 0 && !pattern[..at].ends_with(['(', '|', '^']);
                if !(has_target && starts_with_count(&pattern[at + 1..])) {
                    text.push('\\');
                }
            }
            _ => {}
        }
        text.push(c);
    }
    text
}

/// True for the rest of `{2}`, `{2,}` and `{2,5}`.
fn starts_with_count(rest: &str) -> bool {
    rest.split_once('}').is_some_and(|(count, _)| {
        let (least, most) = count.split_once(',').unwrap_or((count, ""));
        let is_number = |text: &str| text.bytes().all(|b| b.is_ascii_digit());
        !least.is_empty() && is_number(least) && is_number(most)
    })
}

#[derive(Deserialize)]
struct File {
    allowlist: RawAllowlist,
    rules: Vec<RawRule>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawRule {
    id: String,
    regex: Option<String>,
    path: Option<String>,
    entropy: Option<f64>,
    secret_group: Option<usize>,
    #[serde(default)]
    keywords: Vec<String>,
    #[serde(default)]
    allowlists: Vec<RawAllowlist>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct RawAllowlist {
    condition: Option<String>,
    paths: Vec<String>,
    regex_target: Option<String>,
    regexes: Vec<String>,
    stopwords: Vec<String>,
}

pub struct RuleSet {
    pub rules: Vec<Rule>,
    pub global: Vec<Allowlist>,
}

pub struct Rule {
    pub id: String,
    pub regex: Option<String>,
    pub path: Option<Regex>,
    pub entropy: Option<f64>,
    pub secret_group: Option<usize>,
    pub keywords: Vec<String>,
    pub allowlists: Vec<Allowlist>,
}

impl RuleSet {
    pub fn built_in() -> Result<Self, String> {
        let file: File = toml::from_str(RULES).map_err(|error| error.to_string())?;
        let rules = file.rules.into_iter().map(|raw| {
            Ok(Rule {
                id: raw.id,
                regex: raw.regex,
                path: raw.path.as_deref().map(compile).transpose()?,
                entropy: raw.entropy.filter(|&least| least != 0.0),
                secret_group: raw.secret_group.filter(|&group| group > 0),
                keywords: raw.keywords,
                allowlists: raw
                    .allowlists
                    .into_iter()
                    .map(Allowlist::new)
                    .collect::<Result<_, String>>()?,
            })
        });
        Ok(Self {
            rules: rules.collect::<Result<_, String>>()?,
            global: vec![Allowlist::new(file.allowlist)?],
        })
    }
}

#[derive(Clone, Copy)]
enum Target {
    Secret,
    Match,
    Line,
}

pub struct Allowlist {
    needs_all: bool,
    paths: Vec<Regex>,
    target: Target,
    regexes: Vec<Regex>,
    stopwords: Option<AhoCorasick>,
}

impl Allowlist {
    fn new(raw: RawAllowlist) -> Result<Self, String> {
        let compile_all = |patterns: &[String]| -> Result<Vec<Regex>, String> {
            patterns.iter().map(|pattern| compile(pattern)).collect()
        };
        let stopwords = (!raw.stopwords.is_empty())
            .then(|| {
                AhoCorasick::builder()
                    .ascii_case_insensitive(true)
                    .build(&raw.stopwords)
            })
            .transpose()
            .map_err(|error| error.to_string())?;
        Ok(Self {
            needs_all: raw.condition.as_deref() == Some("AND"),
            paths: compile_all(&raw.paths)?,
            target: match raw.regex_target.as_deref() {
                None | Some("secret") => Target::Secret,
                Some("match") => Target::Match,
                Some("line") => Target::Line,
                Some(other) => return Err(format!("Unknown regexTarget: {other}")),
            },
            regexes: compile_all(&raw.regexes)?,
            stopwords,
        })
    }

    fn has_path(&self, path: &str) -> bool {
        self.paths
            .iter()
            .any(|regex| regex.is_match(path.as_bytes()))
    }

    /// True when the path alone is enough to skip the file.
    pub fn allows_path(&self, path: &str) -> bool {
        let needs_more = self.needs_all && !(self.regexes.is_empty() && self.stopwords.is_none());
        !needs_more && self.has_path(path)
    }

    pub fn allows(&self, path: &str, secret: &[u8], whole: &[u8], line: &[u8]) -> bool {
        let target = match self.target {
            Target::Secret => secret,
            Target::Match => whole,
            Target::Line => line,
        };
        let by_regex = || !target.is_empty() && self.regexes.iter().any(|r| r.is_match(target));
        let by_word = || {
            self.stopwords
                .as_ref()
                .is_some_and(|words| words.is_match(secret))
        };
        if self.needs_all {
            (self.paths.is_empty() || self.has_path(path))
                && (self.regexes.is_empty() || by_regex())
                && (self.stopwords.is_none() || by_word())
        } else {
            by_regex() || by_word()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_braces_without_a_count_are_escaped() {
        for (pattern, expected) in [
            (r"a{2}b{2,}c{2,5}", r"a{2}b{2,}c{2,5}"),
            (r"\$(?:\d+|{\d+})", r"\$(?:\d+|\{\d+})"),
            (r"\$?{{[^}]+}}", r"\$?\{\{[^}]+}}"),
            (r"[]{}]{3}\x{41}\{", r"[]{}]{3}\x{41}\{"),
        ] {
            assert_eq!(escape_plain_braces(pattern), expected);
        }
    }
}
