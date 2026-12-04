//! Finds the secret values in one formatted log record.
//!
//! A record is the text of one event as `tracing` formatted it: fields as `name=value`,
//! `Debug` text such as `arguments: Some({"secret": String("x")})`, or JSON.
//!
//! The scan is by member name and never guesses a value. It finds every `name` followed by
//! `:` or `=` and hides the value after it when the name is a secret
//! ([`is_secret_name`]), when it is the word `ns3` before its payload, or when it sits
//! inside the `arguments` of an MCP request and is not one of
//! [`SHOWN_ARGUMENTS`](crate::log_mask::SHOWN_ARGUMENTS) or a number or a flag. A quoted
//! string that is configuration text with a secret the registry knows is hidden line by
//! line, and so is the string a `serde` error quotes after `string`.
//!
//! Text inside an escaped string (`\"password\": \"x\"`, as `Debug` prints a JSON answer)
//! is scanned in a decoded view of the record that remembers where each byte came from, so
//! the value is hidden in the record as it was written.

use alloc::borrow::Cow;
use core::ops::Range;

use crate::{
    log_mask::SHOWN_ARGUMENTS,
    log_values::{
        byte_at, is_name_byte, run_end, skip_blank, string_end, string_inner, unescaped, value_end,
    },
    mask::{is_secret_name, redact_text_with},
    secrets::REDACTED,
};

/// Members whose value is typed by the client of an MCP request.
///
/// They are a tool call's `arguments` and `input_responses`, a completion request's
/// `argument`, and the free-form `meta` of any request.
const ARGUMENT_SCOPES: [&str; 5] = ["arguments", "argument", "input_responses", "meta", "_meta"];

/// Members that carry or repeat text the client typed, outside the scopes above.
///
/// They are the word of a line being completed, which kcc's answer repeats (`partial`), and
/// the opaque state a client sends back (`request_state`). Hidden wherever they appear.
const ECHOED_MEMBERS: [&str; 2] = ["partial", "request_state"];

/// Value starts that are numbers or flags: JSON text and `serde_json::Value`'s `Debug`.
const SCALARS: [&[u8]; 6] = [b"true", b"false", b"null", b"Null", b"Bool(", b"Number("];

/// How many levels of escaped quotes are looked into.
const MAX_DECODES: usize = 4;

/// A value to hide: its bytes, and whether the marker is written as a JSON string, so a
/// JSON record stays JSON when the value was a number or an object.
struct Hidden {
    /// The bytes to replace.
    range: Range<usize>,
    /// Whether the marker goes between quotes.
    quoted: bool,
}

/// The record `record` with every secret value in it replaced by `<redacted>`.
pub(crate) fn mask(record: &str) -> Cow<'_, str> {
    let mut spans = value_spans(record, true);
    let mut view: Option<View> = None;
    for _ in 0..MAX_DECODES {
        let decoded = view.as_ref().map_or_else(
            || View::decode(record, None),
            |held| View::decode(&held.text, Some(&held.origin)),
        );
        let Some(deeper) = decoded else { break };
        spans.extend(
            value_spans(&deeper.text, false)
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

/// One decoding of a record: its text, and for each byte of it (and one past the end) the
/// offset in the original record that byte was read from.
struct View {
    /// The decoded text.
    text: String,
    /// The offset in the original record of each byte of `text`, and of its end.
    origin: Vec<usize>,
}

impl View {
    /// `text` with its escaped quotes, backslashes and line breaks read, or `None` when it
    /// holds none. `origin` maps `text` to the original record when `text` is a view
    /// already.
    fn decode(text: &str, origin: Option<&[usize]>) -> Option<Self> {
        if !text.contains('\\') {
            return None;
        }
        let bytes = text.as_bytes();
        let source =
            |index: usize| origin.map_or(index, |held| held.get(index).copied().unwrap_or(index));
        let mut decoded = Vec::with_capacity(bytes.len());
        let mut offsets = Vec::with_capacity(bytes.len().saturating_add(1));
        let mut index = 0_usize;
        while index < bytes.len() {
            offsets.push(source(index));
            let byte = byte_at(bytes, index);
            let plain = if byte == b'\\' {
                unescaped(byte_at(bytes, index.saturating_add(1)))
            } else {
                None
            };
            if let Some(read) = plain {
                decoded.push(read);
                index = index.saturating_add(2);
            } else {
                decoded.push(byte);
                index = index.saturating_add(1);
            }
        }
        offsets.push(source(bytes.len()));
        if decoded.len() == bytes.len() {
            return None;
        }
        String::from_utf8(decoded).ok().map(|plain| Self {
            text: plain,
            origin: offsets,
        })
    }

    /// The range of the original record that `span` of this view was read from.
    fn original(&self, span: Range<usize>) -> Range<usize> {
        let at = |index: usize| self.origin.get(index).copied().unwrap_or(usize::MAX);
        at(span.start)..at(span.end)
    }
}

/// The values of `text` to hide. `top` says `text` is the record itself, not a decoded view
/// of it: only there can a quoted member name belong to a JSON structure.
fn value_spans(text: &str, top: bool) -> Vec<Hidden> {
    let bytes = text.as_bytes();
    let mut scan = Scan {
        bytes,
        top,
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
        let hidden = is_secret_name(name)
            || ECHOED_MEMBERS
                .iter()
                .any(|echoed| name.eq_ignore_ascii_case(echoed))
            || (inside
                && !SHOWN_ARGUMENTS
                    .iter()
                    .any(|shown| name.eq_ignore_ascii_case(shown))
                && !self.scalar_at(value));
        if hidden {
            let stop = value_end(self.bytes, value, separator);
            if stop > value {
                self.hide(end, value, stop);
                return stop;
            }
            return end;
        }
        if !inside
            && ARGUMENT_SCOPES
                .iter()
                .any(|scope| name.eq_ignore_ascii_case(scope))
        {
            self.scope_end = value_end(self.bytes, value, separator);
        }
        end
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
