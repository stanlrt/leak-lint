//! The shape layers: values that look like personal data, whoever they
//! belong to. All of them read one line at a time.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use fancy_regex::{Regex, RegexBuilder};
use regex::Regex as FastRegex;

use crate::config::{Config, DeniedUrl};
use crate::deny::emails;

const PHONE_PLACEHOLDER_ZEROS: usize = 7;
const MIN_BLOB_LENGTH: usize = 24;
const MIN_PREFIX_HEXTETS: usize = 4;
const HEXTETS: usize = 8;
/// 2000-01-01 and 2100-01-01, UTC.
const TIMESTAMPS_MS: std::ops::Range<u64> = 946_684_800_000..4_102_444_800_000;

fn compile(pattern: &str) -> Result<Regex, String> {
    RegexBuilder::new(pattern)
        .backtrack_limit(100_000_000)
        .build()
        .map_err(|error| format!("A pattern is not valid: {error}"))
}

fn built_in(pattern: &str) -> Regex {
    compile(pattern).expect("valid pattern")
}

fn fast(pattern: &str) -> FastRegex {
    FastRegex::new(pattern).expect("valid pattern")
}

// Each `MAYBE_` pattern matches every line its layer can match, and more. It
// needs no lookaround, so it rules most lines out quickly.
static MAYBE_IPV4: LazyLock<FastRegex> =
    LazyLock::new(|| fast(r"[0-9]\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]"));
static MAYBE_IPV6: LazyLock<FastRegex> =
    LazyLock::new(|| fast(r"[0-9a-fA-F]:(?:[0-9a-fA-F]{1,4})?:"));
static MAYBE_NUMERIC_ID: LazyLock<FastRegex> = LazyLock::new(|| fast(r"[0-9]{9}"));

/// A pattern from the config: linear time unless it needs lookaround.
enum Rule {
    Fast(FastRegex),
    Lookaround(Regex),
}

impl Rule {
    fn new(pattern: &str) -> Result<Self, String> {
        FastRegex::new(pattern).map_or_else(
            |_| compile(pattern).map(Self::Lookaround),
            |regex| Ok(Self::Fast(regex)),
        )
    }

    fn is_match(&self, text: &str) -> Check {
        match self {
            Self::Fast(regex) => Ok(regex.is_match(text)),
            Self::Lookaround(regex) => regex.is_match(text).map_err(|error| gave_up(&error)),
        }
    }

    fn any_match(&self, line: &str, mut test: impl FnMut(&str) -> Check) -> Check {
        match self {
            Self::Fast(regex) => {
                for found in regex.find_iter(line) {
                    if test(found.as_str())? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Self::Lookaround(regex) => any_match(regex, line, |text, _| test(text)),
        }
    }
}

static IPV4: LazyLock<Regex> = LazyLock::new(|| {
    built_in(
        r"(?<![0-9])(?<![0-9]\.)([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})(?![0-9])(?!\.[0-9])",
    )
});
static IPV6: LazyLock<Regex> = LazyLock::new(|| {
    built_in(
        r"(?<![0-9a-fA-F:])[0-9a-fA-F]{1,4}(?:(?::[0-9a-fA-F]{1,4}){2,7}|(?::[0-9a-fA-F]{1,4}){0,6}::(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,5})?)(?![0-9a-fA-F:])",
    )
});
static PHONE: LazyLock<Regex> =
    LazyLock::new(|| built_in(r"(?<![A-Za-z0-9])\+[0-9](?:[ -]{0,2}[0-9]){7,14}"));
static URL: LazyLock<Regex> = LazyLock::new(|| {
    built_in(
        r#"(?:(?<=//)|(?<![0-9A-Za-z_.@/-]))((?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,})(?![a-zA-Z0-9-])(?::[0-9]+)?(/[^\t\n\x0B\x0C\r \x{A0}\x{1680}\x{2000}-\x{200A}\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}\x{FEFF}"'`<>()\[\]{}\\]*)?"#,
    )
});
static NUMERIC_ID: LazyLock<Regex> =
    LazyLock::new(|| built_in(r"(?<![0-9A-Za-z_.])[0-9]{9,13}(?![0-9A-Za-z_]|\.[0-9])"));

type Check = Result<bool, String>;

fn gave_up(error: &fancy_regex::Error) -> String {
    format!("A pattern gave up on a line: {error}")
}

/// True when a match of `regex` passes `test`.
fn any_match(regex: &Regex, line: &str, mut test: impl FnMut(&str, usize) -> Check) -> Check {
    for found in regex.find_iter(line) {
        let found = found.map_err(|error| gave_up(&error))?;
        if test(found.as_str(), found.start())? {
            return Ok(true);
        }
    }
    Ok(false)
}

struct UrlRule {
    host: String,
    path: Option<Rule>,
    phone_path: bool,
}

impl UrlRule {
    fn new(rule: &DeniedUrl) -> Result<Self, String> {
        Ok(Self {
            host: rule.host.clone(),
            path: rule.path.as_deref().map(Rule::new).transpose()?,
            phone_path: rule.phone_path,
        })
    }

    fn denies(&self, host: &str, path: &str) -> Check {
        let is_host = match self.host.strip_prefix('*') {
            Some(suffix) => host.ends_with(suffix),
            None => host == self.host,
        };
        if !is_host {
            return Ok(false);
        }
        let is_path = match &self.path {
            Some(rule) => rule.is_match(path)?,
            None => path.len() > 1,
        };
        let first = path.split('/').nth(1).unwrap_or("");
        Ok(is_path && !(self.phone_path && is_placeholder_phone(&digits(first))))
    }
}

struct PatternLayer {
    layer: String,
    any: Vec<Rule>,
    require: Vec<Rule>,
    skip_ignored: bool,
}

impl PatternLayer {
    fn finds(&self, line: &str) -> Check {
        for rule in &self.any {
            let found = rule.any_match(line, |text| {
                for needed in &self.require {
                    if !needed.is_match(text)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            })?;
            if found {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// The shape layers with one repository's allowlists.
pub struct Shapes {
    email_domains: Vec<String>,
    emails: Vec<String>,
    ipv4: Vec<(u32, u32)>,
    ipv6: Vec<(u128, u32)>,
    mac_prefixes: Vec<String>,
    allowed_urls: Vec<String>,
    denied_urls: Vec<UrlRule>,
    /// Matches any denied host, so other lines are ruled out quickly.
    maybe_denied_url: Option<FastRegex>,
    patterns: Vec<PatternLayer>,
}

fn any_host(rules: &[DeniedUrl]) -> Result<Option<FastRegex>, String> {
    if rules.is_empty() {
        return Ok(None);
    }
    let hosts: Vec<String> = rules
        .iter()
        .map(|rule| regex::escape(rule.host.trim_start_matches('*')))
        .collect();
    FastRegex::new(&format!("(?i-u:{})", hosts.join("|")))
        .map(Some)
        .map_err(|error| format!("A denied host is not valid: {error}"))
}

fn compile_all(patterns: &[String]) -> Result<Vec<Rule>, String> {
    patterns.iter().map(|pattern| Rule::new(pattern)).collect()
}

fn cidr(text: &str) -> Option<(&str, u32)> {
    let (address, bits) = text.split_once('/')?;
    Some((address, bits.parse().ok()?))
}

fn ipv4_range(text: &str) -> Result<(u32, u32), String> {
    let range = cidr(text).and_then(|(address, bits)| {
        let address: Ipv4Addr = address.parse().ok()?;
        let mask = u32::MAX.checked_shl(32_u32.checked_sub(bits)?).unwrap_or(0);
        Some((u32::from(address) & mask, mask))
    });
    range.ok_or_else(|| format!("Not an IPv4 range: {text}"))
}

fn ipv6_range(text: &str) -> Result<(u128, u32), String> {
    let range = cidr(text).and_then(|(address, bits)| {
        let address: Ipv6Addr = address.parse().ok()?;
        let shift = 128_u32.checked_sub(bits)?;
        Some((u128::from(address).checked_shr(shift).unwrap_or(0), shift))
    });
    range.ok_or_else(|| format!("Not an IPv6 range: {text}"))
}

impl Shapes {
    pub fn new(config: &Config) -> Result<Self, String> {
        let allow = &config.allow;
        let lower = |values: &[String]| values.iter().map(|v| v.to_lowercase()).collect();
        let patterns = config.patterns.iter().map(|pattern| {
            Ok(PatternLayer {
                layer: pattern.layer.clone(),
                any: compile_all(&pattern.any)?,
                require: compile_all(&pattern.require)?,
                skip_ignored: pattern.skip_ignored,
            })
        });
        Ok(Self {
            email_domains: lower(&allow.email_domains),
            emails: lower(&allow.emails),
            ipv4: allow
                .ipv4
                .iter()
                .map(|r| ipv4_range(r))
                .collect::<Result<_, _>>()?,
            ipv6: allow
                .ipv6
                .iter()
                .map(|r| ipv6_range(r))
                .collect::<Result<_, _>>()?,
            mac_prefixes: allow
                .mac_prefixes
                .iter()
                .map(|prefix| format!("{}:", prefix.to_lowercase()))
                .collect(),
            allowed_urls: allow
                .urls
                .iter()
                .map(|url| {
                    let bare = url.strip_prefix("https://").or(url.strip_prefix("http://"));
                    bare.unwrap_or(url).to_owned()
                })
                .collect(),
            denied_urls: config
                .denied_urls
                .iter()
                .map(UrlRule::new)
                .collect::<Result<_, _>>()?,
            maybe_denied_url: any_host(&config.denied_urls)?,
            patterns: patterns.collect::<Result<_, String>>()?,
        })
    }

    /// The layers `line` trips. Ignored files skip numeric IDs and the
    /// patterns that ask for it.
    pub fn layers(&self, line: &str, is_ignored: bool) -> Result<Vec<&str>, String> {
        let mut layers = Vec::new();
        if line.contains('@') && self.has_email(line) {
            layers.push("email");
        }
        if MAYBE_IPV4.is_match(line) && self.has_public_ipv4(line)? {
            layers.push("ipv4");
        }
        if MAYBE_IPV6.is_match(line) && self.has_global_ipv6(line)? {
            layers.push("ipv6");
        }
        if self.has_real_mac(line) {
            layers.push("mac");
        }
        if line.contains('+') && has_phone(line)? {
            layers.push("phone");
        }
        for pattern in &self.patterns {
            if !(is_ignored && pattern.skip_ignored) && pattern.finds(line)? {
                layers.push(&pattern.layer);
            }
        }
        let may_have_url = self
            .maybe_denied_url
            .as_ref()
            .is_some_and(|hosts| hosts.is_match(line));
        if may_have_url && self.has_denied_url(line)? {
            layers.push("url");
        }
        if !is_ignored && MAYBE_NUMERIC_ID.is_match(line) && has_numeric_id(line)? {
            layers.push("numeric-id");
        }
        Ok(layers)
    }

    fn has_email(&self, line: &str) -> bool {
        emails(line).any(|(address, domain)| {
            let domain = domain.to_ascii_lowercase();
            let is_allowed_domain = self.email_domains.iter().any(|allowed| {
                domain
                    .strip_suffix(allowed.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
            });
            !is_allowed_domain && !self.emails.contains(&address.to_ascii_lowercase())
        })
    }

    fn has_public_ipv4(&self, line: &str) -> Check {
        for found in IPV4.captures_iter(line) {
            let found = found.map_err(|error| gave_up(&error))?;
            let octets: Option<Vec<u8>> = (1..=4)
                .map(|group| found.get(group)?.as_str().parse().ok())
                .collect();
            let Some(&[a, b, c, d]) = octets.as_deref() else {
                continue;
            };
            let value = u32::from_be_bytes([a, b, c, d]);
            let is_version = [b, c, d] == [0, 0, 0];
            if !is_version && !self.ipv4.iter().any(|&(base, mask)| value & mask == base) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn has_global_ipv6(&self, line: &str) -> Check {
        any_match(&IPV6, line, |text, _| {
            Ok(ipv6_value(text).is_some_and(|value| {
                value >> 125 == 1
                    && !self
                        .ipv6
                        .iter()
                        .any(|&(prefix, shift)| value.checked_shr(shift).unwrap_or(0) == prefix)
            }))
        })
    }

    fn has_real_mac(&self, line: &str) -> bool {
        let is_real = |mac: String| {
            mac != "00:00:00:00:00:00"
                && mac != "ff:ff:ff:ff:ff:ff"
                && !self
                    .mac_prefixes
                    .iter()
                    .any(|prefix| mac.starts_with(prefix))
        };
        let bytes = line.as_bytes();
        macs(bytes, separated_mac).any(is_real) || macs(bytes, dotted_mac).any(is_real)
    }

    fn has_denied_url(&self, line: &str) -> Check {
        for found in URL.captures_iter(line) {
            let found = found.map_err(|error| gave_up(&error))?;
            let host = found.get(1).map_or("", |m| m.as_str()).to_ascii_lowercase();
            let path = found.get(2).map_or("", |m| m.as_str());
            if self.allowed_urls.contains(&format!("{host}{path}")) {
                continue;
            }
            for rule in &self.denied_urls {
                if rule.denies(&host, path)? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
}

/// An address, or a bare prefix written as its first 4 to 7 hextets.
fn ipv6_value(text: &str) -> Option<u128> {
    if let Ok(address) = text.parse::<Ipv6Addr>() {
        return Some(address.into());
    }
    let groups = text.split(':').count();
    if text.contains("::") || !(MIN_PREFIX_HEXTETS..HEXTETS).contains(&groups) {
        return None;
    }
    let zeros = ":0".repeat(HEXTETS - groups);
    format!("{text}{zeros}")
        .parse::<Ipv6Addr>()
        .ok()
        .map(Into::into)
}

const SEPARATORS: [&[u8]; 4] = [b":", b"-", b"%3a", b"%253a"];

fn starts_with(bytes: &[u8], at: usize, token: &[u8]) -> bool {
    bytes
        .get(at..at + token.len())
        .is_some_and(|part| part.eq_ignore_ascii_case(token))
}

fn is_hex_at(bytes: &[u8], at: usize) -> bool {
    bytes.get(at).is_some_and(u8::is_ascii_hexdigit)
}

fn are_hex(bytes: &[u8], at: usize, count: usize) -> bool {
    (at..at + count).all(|index| is_hex_at(bytes, index))
}

/// The byte `back` places before `at`.
fn before(bytes: &[u8], at: usize, back: usize) -> Option<u8> {
    bytes.get(at.checked_sub(back)?).copied()
}

/// A hex digit before `at` that is not the end of a percent escape.
fn follows_hex(bytes: &[u8], at: usize) -> bool {
    let is_hex = |back| before(bytes, at, back).is_some_and(|b| b.is_ascii_hexdigit());
    is_hex(1) && !(is_hex(2) && before(bytes, at, 3) == Some(b'%'))
}

/// A standalone group of 1 to 4 hex digits and a separator end at `at`, so
/// what follows is the tail of something longer than a MAC address.
fn follows_group(bytes: &[u8], at: usize) -> bool {
    SEPARATORS.iter().any(|separator| {
        let Some(end) = at.checked_sub(separator.len()) else {
            return false;
        };
        starts_with(bytes, end, separator)
            && (1..=4).any(|length| {
                end.checked_sub(length).is_some_and(|start| {
                    are_hex(bytes, start, length)
                        && !before(bytes, start, 1).is_some_and(|b| b.is_ascii_alphanumeric())
                })
            })
    })
}

/// The end of a MAC address of six separated pairs that starts at `at`.
fn separated_mac(bytes: &[u8], at: usize) -> Option<usize> {
    if !are_hex(bytes, at, 2) {
        return None;
    }
    let separator = SEPARATORS.iter().find(|s| starts_with(bytes, at + 2, s))?;
    let step = separator.len() + 2;
    let is_pair = |index: usize| {
        starts_with(bytes, index, separator) && are_hex(bytes, index + separator.len(), 2)
    };
    let end = at + 2 + 5 * step;
    let is_mac = (0..5).all(|pair| is_pair(at + 2 + pair * step))
        && !is_hex_at(bytes, end)
        && !(is_pair(end) && !bytes.get(end + step).is_some_and(u8::is_ascii_alphanumeric))
        && before(bytes, at, 1) != Some(b'%')
        && !(before(bytes, at, 1) == Some(b':') && before(bytes, at, 2) == Some(b':'))
        && !follows_group(bytes, at)
        && !follows_hex(bytes, at);
    is_mac.then_some(end)
}

/// The end of a MAC address of three dotted groups that starts at `at`.
fn dotted_mac(bytes: &[u8], at: usize) -> Option<usize> {
    let end = at + 14;
    let is_mac = are_hex(bytes, at, 4)
        && bytes.get(at + 4) == Some(&b'.')
        && are_hex(bytes, at + 5, 4)
        && bytes.get(at + 9) == Some(&b'.')
        && are_hex(bytes, at + 10, 4)
        && !is_hex_at(bytes, end)
        && !(bytes.get(end) == Some(&b'.') && is_hex_at(bytes, end + 1))
        && !follows_hex(bytes, at)
        && !(before(bytes, at, 1) == Some(b'.')
            && before(bytes, at, 2).is_some_and(|b| b.is_ascii_hexdigit()));
    is_mac.then_some(end)
}

/// Every MAC address `find` sees, as lowercase colon-separated pairs.
fn macs<'a>(
    bytes: &'a [u8],
    find: impl Fn(&[u8], usize) -> Option<usize> + 'a,
) -> impl Iterator<Item = String> + 'a {
    let mut at = 0;
    std::iter::from_fn(move || {
        while at < bytes.len() {
            if let Some(end) = find(bytes, at) {
                let mac = normalize_mac(&bytes[at..end]);
                at = end;
                return Some(mac);
            }
            at += 1;
        }
        None
    })
}

fn normalize_mac(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes).to_ascii_lowercase();
    let hex = text
        .replace("%253a", "")
        .replace("%3a", "")
        .replace([':', '.', '-'], "");
    let pairs: Vec<&str> = (0..hex.len())
        .step_by(2)
        .map(|at| &hex[at..at + 2])
        .collect();
    pairs.join(":")
}

fn digits(text: &str) -> String {
    text.chars().filter(char::is_ascii_digit).collect()
}

/// A number in the fictional +1 555 01xx range, or one that ends in zeros.
fn is_placeholder_phone(digits: &str) -> bool {
    let is_fictional = digits.len() == 8 && digits.starts_with("155501");
    let tail = &digits[digits.len().saturating_sub(PHONE_PLACEHOLDER_ZEROS)..];
    is_fictional || (!tail.is_empty() && tail.bytes().all(|b| b == b'0'))
}

fn has_phone(line: &str) -> Check {
    any_match(&PHONE, line, |text, _| {
        Ok(!is_placeholder_phone(&digits(text)))
    })
}

fn is_timestamp(digits: &str) -> bool {
    let Ok(value) = digits.parse::<u64>() else {
        return false;
    };
    match digits.len() {
        13 => TIMESTAMPS_MS.contains(&value),
        10 => TIMESTAMPS_MS.contains(&(value * 1000)),
        _ => false,
    }
}

/// Length of the base64-like run around `start..end`.
fn blob_length(bytes: &[u8], start: usize, end: usize) -> usize {
    let is_blob = |b: &&u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'=');
    let left = bytes[..start].iter().rev().take_while(is_blob).count();
    let right = bytes[end..].iter().take_while(is_blob).count();
    left + (end - start) + right
}

fn has_numeric_id(line: &str) -> Check {
    any_match(&NUMERIC_ID, line, |text, start| {
        let length = blob_length(line.as_bytes(), start, start + text.len());
        Ok(length < MIN_BLOB_LENGTH && !is_timestamp(text))
    })
}
