//! A decoded reading of a log record, for the text that `Debug` and JSON escaped.

use core::ops::Range;

use crate::log_values::{byte_at, unescaped};

/// One decoding of a record: its text, and for each byte of it (and one past the end) the
/// offset in the original record that byte was read from.
pub(crate) struct View {
    /// The decoded text.
    text: String,
    /// The offset in the original record of each byte of `text`, and of its end.
    origin: Vec<usize>,
}

impl View {
    /// `text` with its escaped quotes, backslashes and line breaks read, or `None` when it
    /// holds none. `origin` maps `text` to the original record when `text` is a view
    /// already.
    pub(crate) fn decode(text: &str, origin: Option<&[usize]>) -> Option<Self> {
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

    /// The decoded text.
    pub(crate) fn text(&self) -> &str {
        &self.text
    }

    /// The offset in the original record of each byte of the decoded text, and of its end.
    pub(crate) fn origin(&self) -> &[usize] {
        &self.origin
    }

    /// The range of the original record that `span` of this view was read from.
    pub(crate) fn original(&self, span: Range<usize>) -> Range<usize> {
        let at = |index: usize| self.origin.get(index).copied().unwrap_or(usize::MAX);
        at(span.start)..at(span.end)
    }
}
