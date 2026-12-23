//! Decodes percent, `\u`, hex and base64 text, and keeps track of where each
//! decoded part came from.

use std::rc::Rc;
use std::sync::LazyLock;

use base64::Engine;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use regex::bytes::{Regex, RegexBuilder};

const fn lenient(padding: DecodePaddingMode) -> GeneralPurposeConfig {
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(padding)
}

const STANDARD: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    lenient(DecodePaddingMode::RequireCanonical),
);
const URL_SAFE: GeneralPurpose =
    GeneralPurpose::new(&alphabet::URL_SAFE, lenient(DecodePaddingMode::RequireNone));

/// One group for each encoding, the most specific first.
static ENCODED: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new(concat!(
        r"(%[0-9A-Fa-f]{2}(?:.*%[0-9A-Fa-f]{2})?)",
        r"|((?:(?:U\+[a-fA-F0-9]{4}(?:\s|$))+|(?i)(?:\\{1,2}u[a-fA-F0-9]{4})+))",
        r"|([0-9A-Fa-f]{32,})",
        r"|([\w/+-]{16,}={0,2})",
    ))
    .unicode(false)
    .build()
    .expect("valid pattern")
});
static CODE_POINT: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new(r"(?i)(?:U\+|\\{1,2}u)([a-f0-9]{4})")
        .unicode(false)
        .build()
        .expect("valid pattern")
});

type Decoder = fn(&[u8]) -> Option<Vec<u8>>;
const DECODERS: [Decoder; 4] = [percent, code_points, hex, base64];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    /// Spans that only touch count too.
    fn overlaps(self, other: Self) -> bool {
        other.start <= self.end && other.end >= self.start
    }

    fn contains(self, other: Self) -> bool {
        self.start <= other.start && other.end <= self.end
    }

    fn merge(self, other: Self) -> Self {
        Self {
            start: self.start.min(other.start),
            end: self.end.max(other.end),
        }
    }
}

struct Segment {
    /// In the file.
    original: Span,
    /// In the text it was decoded from.
    encoded: Span,
    /// In the text it was decoded into.
    decoded: Span,
}

/// The segments of one decoding, and those of the text before it.
#[derive(Default)]
struct Layer {
    segments: Vec<Segment>,
    previous: Option<Rc<Layer>>,
}

impl Layer {
    fn original(&self, span: Span) -> Span {
        let mut encoded: Option<Span> = None;
        for segment in self.segments.iter().filter(|s| s.decoded.overlaps(span)) {
            if segment.decoded.contains(span) {
                return segment.original;
            }
            // What sticks out of the segment is the same length on both sides.
            let part = Span {
                start: segment.encoded.start - segment.decoded.start.saturating_sub(span.start),
                end: segment.encoded.end + span.end.saturating_sub(segment.decoded.end),
            };
            encoded = Some(encoded.map_or(part, |all| all.merge(part)));
        }
        match (encoded, &self.previous) {
            (Some(encoded), Some(previous)) => previous.original(encoded),
            (Some(encoded), None) => encoded,
            (None, _) => span,
        }
    }
}

/// A file's text after zero or more decodings.
pub struct Decoded {
    pub text: Vec<u8>,
    layer: Option<Rc<Layer>>,
}

impl Decoded {
    pub fn plain(raw: &[u8]) -> Self {
        Self {
            text: raw.to_vec(),
            layer: None,
        }
    }

    pub fn is_plain(&self) -> bool {
        self.layer.is_none()
    }

    /// Where a match starts in the file. None when it touches no decoded
    /// text: an earlier pass has seen it already.
    pub fn original_start(&self, span: Span) -> Option<usize> {
        let Some(layer) = &self.layer else {
            return Some(span.start);
        };
        let is_new = layer
            .segments
            .iter()
            .any(|segment| segment.decoded.overlaps(span));
        is_new.then(|| layer.original(span).start)
    }

    /// The lines around a match and the decoded text it touches.
    pub fn line_around(&self, span: Span) -> &[u8] {
        let around = self.layer.iter().flat_map(|layer| &layer.segments);
        let whole = around
            .map(|segment| segment.decoded)
            .filter(|decoded| decoded.overlaps(span))
            .fold(span, Span::merge);
        let is_newline = |&byte: &u8| byte == b'\n';
        let start = self.text[..whole.start]
            .iter()
            .rposition(is_newline)
            .unwrap_or(0);
        let end = self.text[whole.end..].iter().position(is_newline);
        &self.text[start..end.map_or(self.text.len(), |at| whole.end + at)]
    }

    /// Decodes every encoded part once. None when there is none.
    pub fn decode(&self) -> Option<Self> {
        let mut text = Vec::with_capacity(self.text.len());
        let mut segments = Vec::new();
        let mut copied = 0;
        for (span, decoder) in encoded_parts(&self.text) {
            let value = decoder(&self.text[span.start..span.end]);
            let Some(value) = value.filter(|value| !value.is_empty()) else {
                continue;
            };
            text.extend_from_slice(&self.text[copied..span.start]);
            let start = text.len();
            text.extend_from_slice(&value);
            copied = span.end;
            segments.push(Segment {
                original: self
                    .layer
                    .as_ref()
                    .map_or(span, |layer| layer.original(span)),
                encoded: span,
                decoded: Span {
                    start,
                    end: text.len(),
                },
            });
        }
        if segments.is_empty() {
            return None;
        }
        text.extend_from_slice(&self.text[copied..]);
        let layer = Layer {
            segments,
            previous: self.layer.clone(),
        };
        Some(Self {
            text,
            layer: Some(Rc::new(layer)),
        })
    }
}

/// Where two parts touch, only the more specific encoding is kept.
fn encoded_parts(text: &[u8]) -> Vec<(Span, Decoder)> {
    let all: Vec<(Span, usize)> = ENCODED
        .captures_iter(text)
        .filter_map(|groups| {
            (0..DECODERS.len()).find_map(|kind| {
                let found = groups.get(kind + 1)?;
                Some((
                    Span {
                        start: found.start(),
                        end: found.end(),
                    },
                    kind,
                ))
            })
        })
        .collect();
    let loses_to = |(span, kind): (Span, usize), other: Option<&(Span, usize)>| {
        other.is_some_and(|&(near, near_kind)| span.overlaps(near) && near_kind < kind)
    };
    all.iter()
        .enumerate()
        .filter(|&(at, &part)| {
            !loses_to(part, at.checked_sub(1).and_then(|before| all.get(before)))
                && !loses_to(part, all.get(at + 1))
        })
        .map(|(_, &(span, kind))| (span, DECODERS[kind]))
        .collect()
}

fn is_printable(byte: u8) -> bool {
    (b'\t'..b'\x7f').contains(&byte)
}

fn hex_pair(pair: &[u8]) -> Option<u8> {
    let digit = |byte: u8| char::from(byte).to_digit(16);
    u8::try_from(digit(*pair.first()?)? * 16 + digit(*pair.get(1)?)?).ok()
}

fn percent(text: &[u8]) -> Option<Vec<u8>> {
    let mut value = Vec::with_capacity(text.len());
    let mut at = 0;
    while at < text.len() {
        let escaped = (text[at] == b'%')
            .then(|| hex_pair(&text[at + 1..]))
            .flatten();
        if let Some(byte) = escaped {
            if !is_printable(byte) {
                return None;
            }
            value.push(byte);
            at += 3;
        } else {
            value.push(text[at]);
            at += 1;
        }
    }
    Some(value)
}

#[allow(clippy::unnecessary_wraps)] // It has the type of the other decoders.
fn code_points(text: &[u8]) -> Option<Vec<u8>> {
    let value: String = CODE_POINT
        .captures_iter(text)
        .map(|groups| {
            let digits = &groups[1];
            let code = digits.iter().fold(0, |code, &digit| {
                code * 16 + char::from(digit).to_digit(16).unwrap_or(0)
            });
            char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER)
        })
        .collect();
    Some(value.into_bytes())
}

fn hex(text: &[u8]) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.iter().any(u8::is_ascii_digit) {
        return None;
    }
    let value: Vec<u8> = text.chunks(2).map(hex_pair).collect::<Option<_>>()?;
    value
        .iter()
        .all(|&byte| is_printable(byte))
        .then_some(value)
}

fn base64(text: &[u8]) -> Option<Vec<u8>> {
    let is_likely = |&byte: &u8| byte.is_ascii_digit() || b"+/-_".contains(&byte);
    if !text.iter().any(is_likely) {
        return None;
    }
    let printable = |engine: GeneralPurpose| {
        engine
            .decode(text)
            .ok()
            .filter(|value| value.iter().all(|&byte| is_printable(byte)))
    };
    printable(STANDARD).or_else(|| printable(URL_SAFE))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoded(text: &str) -> String {
        let decoded = Decoded::plain(text.as_bytes()).decode().unwrap();
        String::from_utf8(decoded.text).unwrap()
    }

    #[test]
    fn each_encoding() {
        assert_eq!(decoded("a %68%69 b"), "a hi b");
        assert_eq!(decoded(r"\u0068\u0069"), "hi");
        assert_eq!(decoded("U+0068 U+0069"), "hi");
        assert_eq!(decoded(&"6869".repeat(8)), "hi".repeat(8));
        assert_eq!(
            decoded("x = 'aGVsbG8gd29ybGQgMTIzNDU2'"),
            "x = 'hello world 123456'"
        );
    }

    #[test]
    fn plain_text_is_not_decoded() {
        assert!(
            Decoded::plain(b"hello, an ordinary sentence")
                .decode()
                .is_none()
        );
    }

    #[test]
    fn a_match_maps_back_through_two_decodings() {
        let inner = STANDARD.encode("the secret value 42");
        let outer = STANDARD.encode(format!("key {inner} end"));
        let text = format!("one\ntwo {outer}\n");
        let twice = Decoded::plain(text.as_bytes())
            .decode()
            .unwrap()
            .decode()
            .unwrap();
        let start = twice
            .text
            .windows(6)
            .position(|part| part == b"secret")
            .unwrap();
        let span = Span {
            start,
            end: start + 6,
        };
        assert_eq!(twice.original_start(span), Some(8));
        assert_eq!(twice.original_start(Span { start: 0, end: 2 }), None);
    }
}
