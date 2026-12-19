//! The strings of a written JSON file that hold a refused hit's learned value, with the key
//! path to each: the facts a `Place` is made of.

use core::iter;

use super::{
    place::{Holder, KeyPath, Role, Step},
    structure::{Quoted, quoted},
};
use crate::capture::{detector::Finding, fidelity::keyed::command_words};

/// One open container of a JSON text and where the walk is in it.
enum Frame {
    /// An object and the step of the key the walk is at, once it has met one.
    Object(Option<Step>),
    /// An array and the index of the element the walk is at.
    Array(usize),
}

impl Frame {
    /// The step this container contributes to the path of what is inside it.
    const fn step(&self) -> Option<Step> {
        match self {
            Self::Object(key) => *key,
            Self::Array(index) => Some(Step::Index(*index)),
        }
    }
}

/// The step of a key: the catalog's own word when the key is exactly one, else [`Step::Data`].
fn step_of(decoded: Option<String>) -> Step {
    decoded
        .and_then(|word| command_words().get(&word))
        .map_or(Step::Data, |word| Step::Word(word.as_str()))
}

/// Calls `visit` for every string of `json`, a valid JSON text, with the containers around it.
fn walk(json: &str, mut visit: impl FnMut(Quoted, &[Frame])) {
    let mut frames: Vec<Frame> = Vec::new();
    let mut cursor = 0_usize;
    for string in quoted(json) {
        for byte in json.get(cursor..string.open).unwrap_or_default().bytes() {
            match byte {
                b'{' => frames.push(Frame::Object(None)),
                b'[' => frames.push(Frame::Array(0)),
                b'}' | b']' => drop(frames.pop()),
                b',' => {
                    if let Some(Frame::Array(index)) = frames.last_mut() {
                        *index = index.saturating_add(1);
                    }
                }
                _ => {}
            }
        }
        cursor = string.close.saturating_add(1);
        if string.key
            && let Some(Frame::Object(current)) = frames.last_mut()
        {
            *current = Some(step_of(string.decoded(json)));
        }
        visit(string, &frames);
    }
}

/// The byte index at which each line of `text` starts.
fn line_starts(text: &str) -> Vec<usize> {
    iter::once(0)
        .chain(
            text.match_indices('\n')
                .map(|(index, _)| index.saturating_add(1)),
        )
        .collect()
}

/// The strings of every leaking line in `found` (a 0-based line index, ascending, and what the
/// line leaks) of `text`, a valid JSON text, that `holds` says hold what the line leaks.
pub(super) fn holders(
    text: &str,
    found: &[(usize, Finding)],
    holds: impl Fn(&str, Finding) -> bool,
) -> Vec<Vec<Holder>> {
    let starts = line_starts(text);
    let mut held: Vec<Vec<Holder>> = found.iter().map(|_| Vec::new()).collect();
    walk(text, |string, frames| {
        let line = starts
            .partition_point(|start| *start <= string.open)
            .saturating_sub(1);
        let Some(slot) = found.iter().position(|(index, _)| *index == line) else {
            return;
        };
        let holding = found
            .get(slot)
            .is_some_and(|(_, finding)| holds(string.written(text), *finding));
        if let (true, Some(holders)) = (holding, held.get_mut(slot)) {
            let role = if string.key {
                Role::Key {
                    firmware: matches!(frames.last(), Some(Frame::Object(Some(Step::Word(_))))),
                }
            } else {
                Role::Value
            };
            holders.push(Holder {
                role,
                path: KeyPath::new(frames.iter().filter_map(Frame::step)),
            });
        }
    });
    held
}
