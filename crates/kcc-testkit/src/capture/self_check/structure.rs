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

/// `written`, the file `name`, with the keys of the firmware blanked.
///
/// Every key that is a word of the firmware's command language is replaced by NUL bytes of the
/// same length, so that a byte range of the result is the same range of the file; `written` itself
/// when it is not a JSON file.
pub(super) fn data_of(name: &str, written: &str) -> String {
    let json = Path::new(name)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
        && serde_json::from_str::<Value>(written).is_ok();
    if json {
        blank_keys(written, command_words())
    } else {
        written.to_owned()
    }
}

/// `json`, a valid JSON text, with the content of every key in `words` replaced by NUL bytes.
fn blank_keys(json: &str, words: &BTreeSet<String>) -> String {
    let mut output = String::with_capacity(json.len());
    let mut copied = 0_usize;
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
        let content = json.get(open.saturating_add(1)..close).unwrap_or_default();
        let is_key = json
            .get(position..)
            .is_some_and(|rest| rest.trim_start_matches(SPACE).starts_with(':'));
        let is_word = is_key
            && json
                .get(open..position)
                .and_then(|token| serde_json::from_str::<String>(token).ok())
                .is_some_and(|key| words.contains(&key));
        if is_word {
            output.push_str(json.get(copied..=open).unwrap_or_default());
            output.push_str(&"\0".repeat(content.len()));
            copied = close;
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
