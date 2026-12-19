//! Where a refused hit sits in its file and why the exemption of a firmware key did not apply,
//! value-free by construction.
//!
//! Every part is a closed type: an enum, a flag, or a key path whose steps are a word of the
//! offline command catalog (the catalog's own text), the fixed `<data>` or an array index. No
//! constructor takes a string the router or the owner decided, so none of it can carry a value.

use core::fmt;

use crate::{
    anonymize::Identifier,
    capture::detector::{Strict, strict_because},
};

/// Most steps of a key path shown; a longer path ends with `...`.
const DEPTH: usize = 12;

/// Where the matched value is on its line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Within {
    /// In the text of a JSON key.
    Key,
    /// In the text of a JSON string value.
    Value,
    /// In both, on the same line.
    KeyAndValue,
    /// In no JSON string: in the text of a file that is not JSON, or outside the strings of one.
    Text,
}

impl fmt::Display for Within {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Key => "key",
            Self::Value => "value",
            Self::KeyAndValue => "key-and-value",
            Self::Text => "text",
        })
    }
}

/// Why the exemption of a short generic name in a firmware key did not apply: the first
/// reason that holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Reason {
    /// The learned value is not a name an owner chooses (a secret, a serial, a MAC, an address).
    NotNameKind,
    /// The learned name has six or more characters.
    TooLong,
    /// The learned name holds a character that is not an ASCII letter.
    NotAsciiLetters,
    /// The file is not a JSON file, or its text is not valid JSON: it is read as written.
    FileNotJson,
    /// The match is in a key that is no word of the offline command catalog.
    NotACatalogWord,
    /// The match is in a string value.
    InValue,
    /// The match is outside every JSON string of the file.
    OutsideString,
    /// The hit is in the manifest, which is read as written.
    InManifest,
    /// The hit is no learned name: a foreign address, a shape survivor or a withheld item.
    NotLearned,
}

impl From<Strict> for Reason {
    #[inline]
    fn from(strict: Strict) -> Self {
        match strict {
            Strict::NotName => Self::NotNameKind,
            Strict::TooLong => Self::TooLong,
            Strict::NotLetters => Self::NotAsciiLetters,
        }
    }
}

impl fmt::Display for Reason {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotNameKind => "not_name_kind",
            Self::TooLong => "too_long",
            Self::NotAsciiLetters => "not_ascii_letters",
            Self::FileNotJson => "file_not_json",
            Self::NotACatalogWord => "not_a_catalog_word",
            Self::InValue => "in_value",
            Self::OutsideString => "outside_string",
            Self::InManifest => "in_manifest",
            Self::NotLearned => "not_learned",
        })
    }
}

/// One step of a key path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Step {
    /// A key that is a word of the offline command catalog, the catalog's own text.
    Word(&'static str),
    /// Any other key: shown as `<data>`, never as itself.
    Data,
    /// An array index.
    Index(usize),
}

/// The JSON path from the file root to a hit, at most twelve steps.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyPath {
    /// The first steps.
    steps: Vec<Step>,
    /// Whether there were more.
    truncated: bool,
}

impl KeyPath {
    /// The path of `steps`, cut after [`DEPTH`] of them.
    pub(super) fn new(steps: impl IntoIterator<Item = Step>) -> Self {
        let mut taken: Vec<Step> = steps.into_iter().take(DEPTH.saturating_add(1)).collect();
        let truncated = taken.len() > DEPTH;
        taken.truncate(DEPTH);
        Self {
            steps: taken,
            truncated,
        }
    }
}

impl fmt::Display for KeyPath {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("$")?;
        for step in &self.steps {
            match step {
                Step::Word(word) => write!(f, ".{word}")?,
                Step::Data => f.write_str(".<data>")?,
                Step::Index(index) => write!(f, "[{index}]")?,
            }
        }
        if self.truncated {
            f.write_str("...")?;
        }
        Ok(())
    }
}

/// What a string of a JSON file is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Role {
    /// A string value.
    Value,
    /// An object key, and whether it is exactly a word of the offline command catalog.
    Key {
        /// Whether the key is such a word.
        firmware: bool,
    },
}

/// A string of a JSON file that holds the matched value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Holder {
    /// What it is.
    pub role: Role,
    /// Where it is.
    pub path: KeyPath,
}

/// Where a hit is and why it is no exempt firmware key; every field is value-free.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Place {
    /// Where the matched value is on its line, `None` when the hit has no such place.
    pub within: Option<Within>,
    /// The key path to the first string that refuses, `None` when no string does.
    pub path: Option<KeyPath>,
    /// For a match in a key: whether every such key is a word of the offline command catalog.
    pub firmware_key: Option<bool>,
    /// Why the exemption did not apply.
    pub reason: Reason,
}

impl Place {
    /// A hit that has no place of this kind.
    #[inline]
    #[must_use]
    pub const fn none() -> Self {
        Self {
            within: None,
            path: None,
            firmware_key: None,
            reason: Reason::NotLearned,
        }
    }

    /// A hit of the manifest, at a key or at a string.
    pub(super) const fn manifest(within: Within) -> Self {
        Self {
            within: Some(within),
            path: None,
            firmware_key: None,
            reason: Reason::InManifest,
        }
    }

    /// A hit in the text of a file that is no valid JSON file, of the identifier `learned`.
    pub(super) fn text(learned: Option<&Identifier>) -> Self {
        Self {
            within: Some(Within::Text),
            path: None,
            firmware_key: None,
            reason: gate(learned).unwrap_or(Reason::FileNotJson),
        }
    }

    /// A hit in a valid JSON file, of the identifier `learned`, held by `held`.
    pub(super) fn json(held: &[Holder], learned: Option<&Identifier>) -> Self {
        let keys = held
            .iter()
            .any(|holder| matches!(holder.role, Role::Key { firmware: _ }));
        let values = held.iter().any(|holder| holder.role == Role::Value);
        let within = match (keys, values) {
            (true, true) => Within::KeyAndValue,
            (true, false) => Within::Key,
            (false, true) => Within::Value,
            (false, false) => Within::Text,
        };
        let strict = gate(learned);
        let data_key = held
            .iter()
            .any(|holder| holder.role == Role::Key { firmware: false });
        let reason = strict.unwrap_or(match (data_key, values) {
            (true, _) => Reason::NotACatalogWord,
            (false, true) => Reason::InValue,
            (false, false) => Reason::OutsideString,
        });
        let refusing = held
            .iter()
            .find(|holder| strict.is_some() || holder.role != Role::Key { firmware: true })
            .or_else(|| held.first());
        Self {
            within: Some(within),
            path: refusing.map(|holder| holder.path.clone()),
            firmware_key: keys.then_some(!data_key),
            reason,
        }
    }
}

/// Why `learned` is never exempt, whatever its place: it is no learned name, or a strict one.
fn gate(learned: Option<&Identifier>) -> Option<Reason> {
    learned.map_or(Some(Reason::NotLearned), |identifier| {
        strict_because(identifier).map(Reason::from)
    })
}

impl fmt::Display for Place {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.within {
            Some(within) => write!(f, "where={within}")?,
            None => f.write_str("where=-")?,
        }
        match &self.path {
            Some(path) => write!(f, " path={path}")?,
            None => f.write_str(" path=-")?,
        }
        match self.firmware_key {
            Some(true) => f.write_str(" firmware_key=yes")?,
            Some(false) => f.write_str(" firmware_key=no")?,
            None => f.write_str(" firmware_key=-")?,
        }
        write!(f, " exempt_reason={}", self.reason)
    }
}
