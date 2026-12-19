//! Value-free diagnostics of a refused self-check: where each hit is, what kind of learned
//! value matched, where that value was learned, how long the match is and where in its file
//! it sits (see [`Place`]).

use alloc::collections::BTreeSet;
use core::fmt;

use serde_json::Value;

use super::{
    place::{Place, Within},
    structure, trace,
};
use crate::{
    anonymize::IdentifierKind,
    capture::{
        Rendered,
        detector::{Detector, Finding},
        sources::value_class,
    },
};

/// Most hits reported per file.
pub(super) const MAX_HITS_PER_FILE: usize = 10;

/// Stands for the matched text in a shown manifest string.
const MATCH: &str = "<MATCH>";

/// Shown instead of a manifest string whose rest is not made of fixed words.
const REDACTED: &str = "<redacted>";

/// One place where the self-check found a learned or foreign identifier. Every field is
/// value-free: fixed words, positions, kinds and lengths.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct LeakHit {
    /// The written file.
    pub file: String,
    /// The place in it: `$.items[<n>].<key>`, `key of $.items[<n>]`, `line <n>` or
    /// `whole file`.
    pub location: String,
    /// The kind of identifier.
    pub kind: IdentifierKind,
    /// Where the matched value was learned (`<item>[<n>].<key>`), or `unlearned`.
    pub source: String,
    /// The learned value's length and character class (`len<n>/<class>`), or `-`.
    pub class: String,
    /// The length of the matched text in characters, when one place could be isolated.
    pub length: Option<usize>,
    /// For the manifest: the matched string with the match as `<MATCH>` when the rest is
    /// made of fixed words and separators, else `<redacted>`.
    pub shown: Option<String>,
    /// Where the match sits in its file and why no exemption applied.
    pub place: Place,
}

impl LeakHit {
    /// This hit at `place`.
    fn placed(self, place: Place) -> Self {
        Self { place, ..self }
    }
}

impl fmt::Display for LeakHit {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "file={} at={} kind={} source={} value={} matched-len=",
            self.file, self.location, self.kind, self.source, self.class
        )?;
        match self.length {
            Some(length) => write!(f, "{length}")?,
            None => f.write_str("?")?,
        }
        if let Some(shown) = &self.shown {
            write!(f, " text={shown}")?;
        }
        write!(f, " {}", self.place)
    }
}

/// What the diagnostics of one file need.
pub(super) struct Explain<'run> {
    /// The written file's name.
    file: &'run str,
    /// The leak rule.
    detector: &'run Detector<'run>,
    /// The run's identifiers and their sources.
    rendered: &'run Rendered,
}

impl<'run> Explain<'run> {
    /// The diagnostics of `file` under `detector`, with `rendered`'s sources.
    pub(super) const fn new(
        file: &'run str,
        detector: &'run Detector<'run>,
        rendered: &'run Rendered,
    ) -> Self {
        Self {
            file,
            detector,
            rendered,
        }
    }

    /// The hits of the manifest: every router-decided key or string (not in `fixed`) that
    /// leaks, at its JSON path, shown masked when the rest is made of `tokens`.
    pub(super) fn in_manifest(
        &self,
        manifest: &Value,
        fixed: &BTreeSet<String>,
        tokens: &BTreeSet<String>,
    ) -> Vec<LeakHit> {
        let mut hits = Vec::new();
        let mut pending = vec![("$".to_owned(), manifest)];
        while let Some((path, value)) = pending.pop() {
            match value {
                Value::Object(object) => {
                    for (key, member) in object.iter().rev() {
                        let shown = if fixed.contains(key) {
                            key.as_str()
                        } else {
                            "*"
                        };
                        pending.push((format!("{path}.{shown}"), member));
                    }
                    for key in object.keys().filter(|key| !fixed.contains(*key)) {
                        hits.extend(
                            self.word(&format!("key of {path}"), key, tokens)
                                .map(|hit| hit.placed(Place::manifest(Within::Key))),
                        );
                    }
                }
                Value::Array(members) => pending.extend(
                    members
                        .iter()
                        .enumerate()
                        .rev()
                        .map(|(index, member)| (format!("{path}[{index}]"), member)),
                ),
                Value::String(word) if !fixed.contains(word) => {
                    hits.extend(
                        self.word(&path, word, tokens)
                            .map(|hit| hit.placed(Place::manifest(Within::Value))),
                    );
                }
                Value::String(_) | Value::Null | Value::Bool(_) | Value::Number(_) => {}
            }
            if hits.len() >= MAX_HITS_PER_FILE {
                break;
            }
        }
        hits.truncate(MAX_HITS_PER_FILE);
        hits
    }

    /// The hits of a data file, one per leaking line (1-based); its lines are never shown.
    /// `data` is `text` with the keys of the firmware blanked, line for line.
    pub(super) fn in_lines(&self, text: &str, data: &str) -> Vec<LeakHit> {
        let pairs: Vec<(&str, &str)> = text.lines().zip(data.lines()).collect();
        let found: Vec<(usize, Finding)> = pairs
            .iter()
            .enumerate()
            .filter_map(|(index, (line, blanked))| {
                Some((index, self.detector.finding_in(line, blanked)?))
            })
            .take(MAX_HITS_PER_FILE)
            .collect();
        let places = self.places(text, &found);
        found
            .into_iter()
            .zip(places)
            .filter_map(|((index, (kind, learned)), place)| {
                let (line, blanked) = *pairs.get(index)?;
                let (start, end) = self.span((line, blanked));
                let length = line.get(start..end).map(|matched| matched.chars().count());
                let location = format!("line {}", index.saturating_add(1));
                Some(
                    self.hit(location, kind, learned, length, None)
                        .placed(place),
                )
            })
            .collect()
    }

    /// The place of every leaking line of `text` in `found`: its learned identifier, and for a
    /// JSON file the strings of the line that hold it.
    fn places(&self, text: &str, found: &[(usize, Finding)]) -> Vec<Place> {
        let identifiers = &self.rendered.identifiers;
        let learned =
            |(_, (_, learned)): &(usize, Finding)| learned.and_then(|index| identifiers.get(index));
        if structure::is_json(self.file, text) {
            let held = trace::holders(text, found, |string, finding| {
                self.detector.holds(string, finding)
            });
            return found
                .iter()
                .zip(held)
                .map(|(line, holders)| Place::json(&holders, learned(line)))
                .collect();
        }
        found
            .iter()
            .map(|line| Place::text(learned(line)))
            .collect()
    }

    /// The hit for a file that leaks as a whole although no single place does.
    pub(super) fn whole_file(&self, kind: IdentifierKind) -> LeakHit {
        self.hit("whole file".to_owned(), kind, None, None, None)
    }

    /// The hit of one manifest word at `location`, if it leaks.
    fn word(&self, location: &str, word: &str, tokens: &BTreeSet<String>) -> Option<LeakHit> {
        let (kind, learned) = self.detector.finding(word)?;
        let (start, end) = self.span((word, word));
        let length = word.get(start..end).map(|matched| matched.chars().count());
        let shown = masked(word, start, end, tokens);
        Some(self.hit(location.to_owned(), kind, learned, length, Some(shown)))
    }

    /// A hit with the source and class of the learned identifier at `learned`.
    fn hit(
        &self,
        location: String,
        kind: IdentifierKind,
        learned: Option<usize>,
        length: Option<usize>,
        shown: Option<String>,
    ) -> LeakHit {
        let identifiers = &self.rendered.identifiers;
        let source = learned
            .and_then(|index| self.rendered.sources.get(index))
            .map_or_else(|| "unlearned".to_owned(), Clone::clone);
        let class = learned
            .and_then(|index| identifiers.get(index))
            .map_or_else(
                || "-".to_owned(),
                |identifier| value_class(&identifier.value),
            );
        LeakHit {
            file: self.file.to_owned(),
            location,
            kind,
            source,
            class,
            length,
            shown,
            place: Place::none(),
        }
    }

    /// The byte range of a shortest leaking part of `text` (which leaks; `data` is `text` with
    /// the keys of the firmware blanked, so a byte range of one is the same range of the
    /// other), found by dropping characters from the start and then from the end while the rest
    /// still leaks.
    fn span(&self, (text, data): (&str, &str)) -> (usize, usize) {
        let leaks = |from: usize, to: usize| match (text.get(from..to), data.get(from..to)) {
            (Some(part), Some(blanked)) => self.detector.finding_in(part, blanked).is_some(),
            _ => false,
        };
        let mut start = 0_usize;
        let mut end = text.len();
        while let Some(next) = text.get(start..end).and_then(|rest| rest.chars().next()) {
            let shorter = start.saturating_add(next.len_utf8());
            if !leaks(shorter, end) {
                break;
            }
            start = shorter;
        }
        while let Some(last) = text
            .get(start..end)
            .and_then(|rest| rest.chars().next_back())
        {
            let shorter = end.saturating_sub(last.len_utf8());
            if !leaks(start, shorter) {
                break;
            }
            end = shorter;
        }
        (start, end)
    }
}

/// `word` with `start..end` as [`MATCH`] when every other part between the separators
/// `-`, `_`, `.` and `/` is one of `tokens`; [`REDACTED`] otherwise.
fn masked(word: &str, start: usize, end: usize, tokens: &BTreeSet<String>) -> String {
    let (Some(before), Some(after)) = (word.get(..start), word.get(end..)) else {
        return REDACTED.to_owned();
    };
    let fixed = [before, after].into_iter().all(|rest| {
        rest.split(['-', '_', '.', '/'])
            .all(|part| part.is_empty() || tokens.contains(part))
    });
    if fixed {
        format!("{before}{MATCH}{after}")
    } else {
        REDACTED.to_owned()
    }
}
