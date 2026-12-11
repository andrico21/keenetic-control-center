//! Simulator grammar of the telephony commands: SIP lines and their options, the settings SIP
//! lines share, phone ports, the DECT base and its handsets, and the station's families.
//!
//! A SIP line, a phone port and a handset are contexts of their own (`nvox sip <id>`,
//! `nvox fxs port <id>`, `nvox dect handset <ipui>`), so that creating one again enters it and
//! keeps what it holds, and removing it takes every line of it away. The other families are one
//! context each (`nvox sip-common`, `nvox fxs`, `nvox dect base`, `nvox call-history`, ...). Where
//! a router prints the lines nested differently, the flattened lines are the same. Credentials
//! are stored encoded, like every simulated secret.

use super::{engine::Shape, tokens::starts_with};

/// The families of the phone station that are one context of two words (`nvox <family>`).
const FAMILIES: &[&str] = &["call-history", "phonebook", "parallel", "phone", "postdial"];

/// The options of a SIP line that keep a row per value: the row is named by its first value.
const ROWS: &[&str] = &["codec", "cadence-rule"];

/// Classifies one `nvox` command (without a leading `no`).
pub(super) fn shape(command: &[String]) -> Option<Shape> {
    if !starts_with(command, &["nvox"]) {
        return None;
    }
    let words: Vec<&str> = command.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["nvox", "sip", _] => Some(row(3, 0)),
        ["nvox", "sip", _, option, ..] => Some(row(3, if ROWS.contains(option) { 2 } else { 1 })),
        ["nvox", "fxs", "port", _] | ["nvox", "dect", "handset", _] => Some(row(4, 0)),
        ["nvox", "fxs", "port", _, ..] | ["nvox", "dect", "handset", _, ..] => Some(row(4, 1)),
        ["nvox", "dect", "base", _, ..] => Some(row(3, 1)),
        ["nvox", "sip-common", "sdp", _, ..] => Some(row(2, 2)),
        ["nvox", "sip-common" | "fxs", _, ..] => Some(row(2, 1)),
        ["nvox", family, _, ..] if FAMILIES.contains(family) => Some(row(2, 1)),
        _ => None,
    }
}

/// A row under a context of `context_words`, replaced by its first `identity_words`.
const fn row(context_words: usize, identity_words: usize) -> Shape {
    Shape {
        context_words,
        identity_words,
        exact_removal: false,
    }
}
