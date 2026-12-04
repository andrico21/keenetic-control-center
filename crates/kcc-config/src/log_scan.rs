//! Finds the secret values in one formatted log record.
//!
//! A record is the text of one event as `tracing` formatted it: fields as `name=value`,
//! `Debug` text such as `arguments: Some({"secret": String("x")})`, or JSON.
//!
//! The scan is by member name and never guesses a value. It finds every `name` followed by
//! `:` or `=` and hides the value after it when the name is a secret
//! ([`is_secret`]), when it is the word `ns3` before its payload, or when it sits
//! inside the `arguments` of an MCP request and is not one of
//! [`SHOWN_ARGUMENTS`](crate::log_mask::SHOWN_ARGUMENTS) or a number or a flag. A scope that
//! is not an object is hidden whole. A quoted string that is configuration text with a
//! secret the registry knows is hidden line by line, and so is the string a `serde` error
//! quotes after `string`. A record above [`MAX_RECORD`] bytes is scanned up to it and hidden
//! after it.
//!
//! Text inside an escaped string (`\"password\": \"x\"`, as `Debug` prints a JSON answer)
//! is scanned in a decoded view of the record that remembers where each byte came from, so
//! the value is hidden in the record as it was written.

use alloc::borrow::Cow;
use core::ops::Range;

use crate::{
    log_mask::SHOWN_ARGUMENTS,
    log_names::{is_echoed, is_header, is_scope, is_secret, is_typed},
    log_values::{
        byte_at, is_name_byte, run_end, skip_blank, string_end, string_inner, string_rest_end,
        value_end,
    },
    log_view::View,
    mask::redact_text_with,
    secrets::REDACTED,
};

/// Value starts that are numbers or flags: JSON text and `serde_json::Value`'s `Debug`.
const SCALARS: [&[u8]; 6] = [b"true", b"false", b"null", b"Null", b"Bool(", b"Number("];

/// How many levels of escaped quotes are looked into.
const MAX_DECODES: usize = 4;

/// The longest record, in bytes, that is scanned; what follows is hidden whole.
pub(crate) const MAX_RECORD: usize = 256 * 1024;

/// What the lines of the MCP library's own targets (`rmcp::service`, ...) contain.
const LIBRARY_TARGET: &str = "rmcp::";

/// A value to hide: its bytes, and whether the marker is written as a JSON string, so a
/// JSON record stays JSON when the value was a number or an object.
struct Hidden {
    /// The bytes to replace.
    range: Range<usize>,
    /// Whether the marker goes between quotes.
    quoted: bool,
}

/// The record `record` with every secret value in it replaced by `<redacted>`.
///
/// A record above [`MAX_RECORD`] bytes is masked up to that size and what follows is hidden,
/// so the cost of one line is bounded and nothing past the cap can leak.
pub(crate) fn mask(record: &str) -> Cow<'_, str> {
    if record.len() <= MAX_RECORD {
        return scan(record);
    }
    let head = record
        .get(..record.floor_char_boundary(MAX_RECORD))
        .unwrap_or_default();
    let mut masked = scan(head).into_owned();
    masked.push_str(REDACTED);
    if record.ends_with('\n') {
        masked.push('\n');
    }
    Cow::Owned(masked)
}

/// The record `record`, not above the cap, with every secret value in it replaced.
fn scan(record: &str) -> Cow<'_, str> {
    let strict = record.contains(LIBRARY_TARGET);
    let mut spans = value_spans(record, true, strict);
    let mut view: Option<View> = None;
    for _ in 0..MAX_DECODES {
        let decoded = view.as_ref().map_or_else(
            || View::decode(record, None),
            |held| View::decode(held.text(), Some(held.origin())),
        );
        let Some(deeper) = decoded else { break };
        spans.extend(
            value_spans(deeper.text(), false, strict)
                .into_iter()
                .map(|found| Hidden {
                    range: deeper.original(found.range),
                    quoted: false,
                }),
        );
        view = Some(deeper);
    }
    if spans.is_empty() {
        return Cow::Borrowed(record);
    }
    Cow::Owned(replace(record, spans))
}

/// `record` with each of `spans` replaced by the marker; the spans may overlap.
fn replace(record: &str, mut spans: Vec<Hidden>) -> String {
    spans.sort_by_key(|span| span.range.start);
    let mut masked = String::with_capacity(record.len());
    let mut kept = 0_usize;
    for span in spans {
        if span.range.end <= kept {
            continue;
        }
        let start = span.range.start.max(kept);
        masked.push_str(record.get(kept..start).unwrap_or_default());
        if span.quoted {
            masked.push('"');
            masked.push_str(REDACTED);
            masked.push('"');
        } else {
            masked.push_str(REDACTED);
        }
        kept = span.range.end;
    }
    masked.push_str(record.get(kept..).unwrap_or_default());
    masked
}

/// The values of `text` to hide.
///
/// `top` says `text` is the record itself, not a decoded view of it: only there can a quoted
/// member name belong to a JSON structure. `strict` says the record is a line of the MCP
/// library's own targets.
fn value_spans(text: &str, top: bool, strict: bool) -> Vec<Hidden> {
    let bytes = text.as_bytes();
    let mut scan = Scan {
        bytes,
        top,
        strict,
        spans: Vec::new(),
        scope_end: 0,
    };
    let mut index = 0_usize;
    while index < bytes.len() {
        if is_name_byte(byte_at(bytes, index)) {
            let end = run_end(bytes, index, is_name_byte);
            index = scan.member(text.get(index..end).unwrap_or_default(), index, end);
        } else {
            index = index.saturating_add(1);
        }
    }
    scan.quoted_lines(text);
    scan.spans
}

/// The state of one scan of a text.
struct Scan<'text> {
    /// The scanned text.
    bytes: &'text [u8],
    /// Whether the scanned text is the record itself.
    top: bool,
    /// Whether the record is a line of the MCP library's own targets.
    strict: bool,
    /// The values found so far.
    spans: Vec<Hidden>,
    /// The end of the `arguments` value the scan is inside, or zero.
    scope_end: usize,
}

impl Scan<'_> {
    /// Looks at the name `name` that ends at `end`; returns where the scan goes on.
    fn member(&mut self, name: &str, start: usize, end: usize) -> usize {
        if name == "string"
            && let Some(value) = self.quoted_after(end)
        {
            let stop = string_end(self.bytes, value);
            self.hide(end, value, stop);
            return stop;
        }
        let Some((value, separator)) = self.value_start(name, end) else {
            return end;
        };
        let inside = start < self.scope_end;
        let scope = !inside && is_scope(name);
        let hidden = is_secret(name)
            || is_echoed(name)
            || (is_typed(name) && (self.strict || (separator == b':' && !self.json_member(end))))
            || (scope && !self.holds_members_or_nothing(value))
            || (inside
                && !SHOWN_ARGUMENTS
                    .iter()
                    .any(|shown| name.eq_ignore_ascii_case(shown))
                && !self.scalar_at(value));
        if hidden {
            let stop = self.hidden_end(name, (end, value), separator);
            if stop > value {
                self.hide(end, value, stop);
                return stop;
            }
            return end;
        }
        if scope {
            self.scope_end = value_end(self.bytes, value, separator);
        }
        end
    }

    /// Whether the member name that ends at `end` is a JSON member of the record itself.
    fn json_member(&self, end: usize) -> bool {
        self.top && byte_at(self.bytes, end) == b'"'
    }

    /// Where the hidden value of `name`, whose name ends at `end` and value starts at `value`,
    /// ends: with the member, or for an HTTP header written as bare text, with its line; in
    /// a JSON record, with the string that holds the header, so the record stays JSON.
    fn hidden_end(&self, name: &str, (end, value): (usize, usize), separator: u8) -> usize {
        let stop = value_end(self.bytes, value, separator);
        if !is_header(name) {
            return stop;
        }
        let opens = matches!(byte_at(self.bytes, value), b'"' | b'(' | b'{' | b'[');
        if byte_at(self.bytes, 0) == b'{' {
            return if opens || byte_at(self.bytes, end) == b'"' {
                stop
            } else {
                string_rest_end(self.bytes, value)
            };
        }
        let bare = self.bytes.get(value..stop).is_some_and(|text| {
            !text
                .iter()
                .any(|byte| matches!(byte, b'"' | b'(' | b'{' | b'['))
        });
        if bare {
            run_end(self.bytes, stop, |byte| !matches!(byte, b'\n' | b'\r'))
        } else {
            stop
        }
    }

    /// Whether the value of a scope that starts at `start` is an object (JSON, or as `Debug`
    /// writes it: `Some({..})`, `Object {..}`) or holds nothing to hide: `None`, a number or
    /// a flag. Any other value has no member names to read, so it is hidden whole.
    fn holds_members_or_nothing(&self, start: usize) -> bool {
        let mut at = start;
        while self
            .bytes
            .get(at..)
            .is_some_and(|rest| rest.starts_with(b"Some("))
        {
            at = skip_blank(self.bytes, at.saturating_add(5));
        }
        let word = run_end(self.bytes, at, |byte| {
            byte.is_ascii_alphanumeric() || byte == b'_'
        });
        byte_at(self.bytes, at) == b'{'
            || (word > at && byte_at(self.bytes, skip_blank(self.bytes, word)) == b'{')
            || self.scalar_at(at)
            || self
                .bytes
                .get(at..)
                .is_some_and(|rest| rest.starts_with(b"None"))
    }

    /// Hides the value from `value` to `stop` of the member whose name ends at `key_end`:
    /// the inside of a string, so its quotes stay, else the whole value.
    fn hide(&mut self, key_end: usize, value: usize, stop: usize) {
        if byte_at(self.bytes, value) == b'"' {
            self.spans.push(Hidden {
                range: string_inner(self.bytes, value, stop),
                quoted: false,
            });
        } else {
            self.spans.push(Hidden {
                range: value..stop,
                quoted: self.top && byte_at(self.bytes, key_end) == b'"',
            });
        }
    }

    /// Where the value of the member `name` ending at `end` starts, and the separator.
    ///
    /// `None` when `name` is not followed by `:` or `=`; the payload of `ns3` follows it
    /// after a blank.
    fn value_start(&self, name: &str, end: usize) -> Option<(usize, u8)> {
        let mut index = end;
        if byte_at(self.bytes, index) == b'"' {
            index = index.saturating_add(1);
        }
        index = run_end(self.bytes, index, |byte| matches!(byte, b' ' | b'\t'));
        let following = byte_at(self.bytes, index.saturating_add(1));
        match (byte_at(self.bytes, index), following) {
            (b':', b':') | (b'=', b'=' | b'>') => None,
            (separator @ (b':' | b'='), _) => {
                Some((skip_blank(self.bytes, index.saturating_add(1)), separator))
            }
            _ => (name == "ns3" && byte_at(self.bytes, end).is_ascii_whitespace())
                .then(|| (skip_blank(self.bytes, end), b'=')),
        }
    }

    /// The string a `serde` error quotes after the word `string` that ends at `end`, as in
    /// `invalid type: string "x", expected a boolean`.
    fn quoted_after(&self, end: usize) -> Option<usize> {
        let payload = skip_blank(self.bytes, end);
        (byte_at(self.bytes, end) == b' ' && byte_at(self.bytes, payload) == b'"')
            .then_some(payload)
    }

    /// Whether the value at `start` is a number or a flag.
    fn scalar_at(&self, start: usize) -> bool {
        let rest = self.bytes.get(start..).unwrap_or_default();
        let number = rest.first().is_some_and(u8::is_ascii_digit)
            || (rest.first() == Some(&b'-') && rest.get(1).is_some_and(u8::is_ascii_digit));
        number || SCALARS.iter().any(|scalar| rest.starts_with(scalar))
    }

    /// Hides every line of a quoted string of `text` that holds a registered secret.
    ///
    /// A string with an escape in it is left to the decoded view, where its line breaks are
    /// line breaks.
    fn quoted_lines(&mut self, text: &str) {
        let mut index = 0_usize;
        while index < self.bytes.len() {
            if byte_at(self.bytes, index) != b'"' {
                index = index.saturating_add(1);
                continue;
            }
            let end = string_end(self.bytes, index);
            let inner = string_inner(self.bytes, index, end);
            if let Some(content) = text
                .get(inner.clone())
                .filter(|held| held.contains(' ') && !held.contains('\\'))
            {
                self.secret_lines(content, inner.start);
            }
            index = end;
        }
    }

    /// Hides the lines of `content`, which starts at `offset`, that the registry changes.
    fn secret_lines(&mut self, content: &str, offset: usize) {
        let redacted = redact_text_with(content, REDACTED);
        if redacted == content {
            return;
        }
        let mut start = offset;
        for (line, shown) in content
            .split_inclusive('\n')
            .zip(redacted.split_inclusive('\n'))
        {
            let text = line.trim_end_matches(['\n', '\r']);
            let first = text.len().saturating_sub(text.trim_start().len());
            if line != shown {
                self.spans.push(Hidden {
                    range: start.saturating_add(first)..start.saturating_add(text.len()),
                    quoted: false,
                });
            }
            start = start.saturating_add(line.len());
        }
    }
}
