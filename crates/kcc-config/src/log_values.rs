//! Where a value starts and ends in log text, and what an escape stands for.
//!
//! The helpers read bytes: every boundary they return is next to an ASCII byte, so it is
//! also a boundary of the text.

use core::ops::Range;

/// The byte at `index`, or zero past the end.
pub(crate) fn byte_at(bytes: &[u8], index: usize) -> u8 {
    bytes.get(index).copied().unwrap_or(0)
}

/// Whether `byte` can be part of a member name.
pub(crate) const fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
}

/// The offset where the run of bytes from `start` that satisfy `keep` ends.
pub(crate) fn run_end<F>(bytes: &[u8], start: usize, keep: F) -> usize
where
    F: Fn(u8) -> bool,
{
    let mut index = start;
    while index < bytes.len() && keep(byte_at(bytes, index)) {
        index = index.saturating_add(1);
    }
    index
}

/// The offset of the first byte from `start` that is not white space.
pub(crate) fn skip_blank(bytes: &[u8], start: usize) -> usize {
    run_end(bytes, start, |byte| byte.is_ascii_whitespace())
}

/// The end of the value that starts at `start`.
///
/// It is a quoted string, a bracketed group, a word with the group that follows it
/// (`Some(..)`, `String("..")`, `Object {..}`) or a bare token; `separator` says what ends a
/// bare token.
pub(crate) fn value_end(bytes: &[u8], start: usize, separator: u8) -> usize {
    match byte_at(bytes, start) {
        _ if start >= bytes.len() => start,
        b'"' => string_end(bytes, start),
        b'{' | b'[' | b'(' => group_end(bytes, start),
        _ => {
            let word = run_end(bytes, start, |byte| {
                byte.is_ascii_alphanumeric() || byte == b'_'
            });
            let after = if byte_at(bytes, word) == b' ' {
                word.saturating_add(1)
            } else {
                word
            };
            if word > start && matches!(byte_at(bytes, after), b'{' | b'[' | b'(') {
                return group_end(bytes, after);
            }
            run_end(bytes, start, |byte| {
                !(byte.is_ascii_whitespace()
                    || (separator == b':' && matches!(byte, b',' | b'}' | b']' | b')')))
            })
        }
    }
}

/// The offset after the string that starts with the quote at `start`, or the end of the
/// text when it is not closed.
pub(crate) fn string_end(bytes: &[u8], start: usize) -> usize {
    let mut index = start.saturating_add(1);
    while index < bytes.len() {
        match byte_at(bytes, index) {
            b'\\' => index = index.saturating_add(2),
            b'"' => return index.saturating_add(1),
            _ => index = index.saturating_add(1),
        }
    }
    bytes.len()
}

/// The offset where the string that holds the byte at `from` ends: its closing quote, the end
/// of the line, or the end of the text when it is not closed.
pub(crate) fn string_rest_end(bytes: &[u8], from: usize) -> usize {
    let mut index = from;
    while index < bytes.len() {
        match byte_at(bytes, index) {
            b'\\' => index = index.saturating_add(2),
            b'"' | b'\n' | b'\r' => return index,
            _ => index = index.saturating_add(1),
        }
    }
    bytes.len()
}

/// The range of the text inside the string that starts with the quote at `start` and ends
/// at `end` (what [`string_end`] returned).
pub(crate) fn string_inner(bytes: &[u8], start: usize, end: usize) -> Range<usize> {
    let closed = end > start.saturating_add(1) && byte_at(bytes, end.saturating_sub(1)) == b'"';
    start.saturating_add(1)..if closed { end.saturating_sub(1) } else { end }
}

/// The offset after the bracketed group that starts at `start`, or the end of the text.
///
/// An escaped character is not read: text with escapes is scanned again, decoded.
fn group_end(bytes: &[u8], start: usize) -> usize {
    let mut depth = 0_usize;
    let mut index = start;
    while index < bytes.len() {
        match byte_at(bytes, index) {
            b'\\' => {
                index = index.saturating_add(2);
                continue;
            }
            b'"' => {
                index = string_end(bytes, index);
                continue;
            }
            b'{' | b'[' | b'(' => depth = depth.saturating_add(1),
            b'}' | b']' | b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return index.saturating_add(1);
                }
            }
            _ => {}
        }
        index = index.saturating_add(1);
    }
    bytes.len()
}

/// The byte an escape `\<byte>` stands for.
pub(crate) const fn unescaped(byte: u8) -> Option<u8> {
    match byte {
        b'"' => Some(b'"'),
        b'\\' => Some(b'\\'),
        b'n' => Some(b'\n'),
        b'r' => Some(b'\r'),
        b't' => Some(b'\t'),
        _ => None,
    }
}
