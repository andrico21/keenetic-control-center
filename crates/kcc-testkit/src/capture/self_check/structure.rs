//! The keys of a written JSON file that belong to the firmware, not to the owner.
//!
//! A short generic name an owner chose (an interface description of four letters) can be
//! spelled like a key of the command tree the router answers with (`show rc` subtrees, the
//! whole configuration), and the anonymizer can neither rename that key nor should: it is not
//! the owner's. The self-check therefore blanks every key that is, in exactly its spelling, a
//! word of the firmware's command language before it looks for such a name, and so finds it only
//! as a value or as a key no command has, which may be a name the owner gave (a profile, a list).

use alloc::collections::BTreeSet;
use std::path::Path;

use serde_json::Value;

use crate::capture::fidelity::keyed::command_words;

/// The JSON whitespace that may stand between a key and its colon.
const SPACE: [char; 4] = [' ', '\t', '\r', '\n'];

/// Whether the written file `name` is a JSON file whose text `written` is valid JSON.
pub(super) fn is_json(name: &str, written: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
        && serde_json::from_str::<Value>(written).is_ok()
}

/// `written`, the file `name`, with the keys of the firmware blanked.
///
/// Every key that is a word of the firmware's command language is replaced by NUL bytes of the
/// same length, so that a byte range of the result is the same range of the file; `written` itself
/// when it is not a JSON file.
pub(super) fn data_of(name: &str, written: &str) -> String {
    if is_json(name, written) {
        blank_keys(written, command_words())
    } else {
        written.to_owned()
    }
}

/// One string of a JSON text: the byte indexes of its quotes and whether it is an object key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Quoted {
    /// The byte index of the opening quote.
    pub open: usize,
    /// The byte index of the closing quote.
    pub close: usize,
    /// Whether a colon follows it: it is the key of an object member.
    pub key: bool,
}

impl Quoted {
    /// The string's content as written, without its quotes.
    pub(super) fn written(self, json: &str) -> &str {
        json.get(self.open.saturating_add(1)..self.close)
            .unwrap_or_default()
    }

    /// The string's text, its escapes decoded.
    pub(super) fn decoded(self, json: &str) -> Option<String> {
        let token = json.get(self.open..=self.close)?;
        serde_json::from_str::<String>(token).ok()
    }
}

/// Every string of `json`, a valid JSON text, in order.
pub(super) fn quoted(json: &str) -> Vec<Quoted> {
    let mut found = Vec::new();
    let mut position = 0_usize;
    while let Some(open) = json
        .get(position..)
        .and_then(|rest| rest.find('"'))
        .map(|offset| position.saturating_add(offset))
    {
        let Some(close) = string_end(json, open) else {
            break;
        };
        position = close.saturating_add(1);
        let key = json
            .get(position..)
            .is_some_and(|rest| rest.trim_start_matches(SPACE).starts_with(':'));
        found.push(Quoted { open, close, key });
    }
    found
}

/// `json`, a valid JSON text, with the content of every key in `words` replaced by NUL bytes.
fn blank_keys(json: &str, words: &BTreeSet<String>) -> String {
    let mut output = String::with_capacity(json.len());
    let mut copied = 0_usize;
    for string in quoted(json) {
        if string.key && string.decoded(json).is_some_and(|key| words.contains(&key)) {
            output.push_str(json.get(copied..=string.open).unwrap_or_default());
            output.push_str(&"\0".repeat(string.written(json).len()));
            copied = string.close;
        }
    }
    output.push_str(json.get(copied..).unwrap_or_default());
    output
}

/// The byte index of the quote that closes the JSON string opened at `open`.
fn string_end(json: &str, open: usize) -> Option<usize> {
    let start = open.saturating_add(1);
    let mut escaped = false;
    json.get(start..)?
        .char_indices()
        .find_map(|(offset, character)| {
            let closes = !escaped && character == '"';
            escaped = !escaped && character == '\\';
            closes.then(|| start.saturating_add(offset))
        })
}
