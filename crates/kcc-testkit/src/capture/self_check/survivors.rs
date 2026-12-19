//! Secrets that survived anonymization, found by the anonymizer's own rules.
//!
//! The leak scan looks for the values a run learned. A credential under a name nobody
//! listed, or a secret shape in a value nobody learned, is in no such list. This scan reads
//! every written file as the anonymizer does and refuses it when a rule would still change
//! something: a credential member that holds anything but the marker, an identity member
//! that holds a name that is neither an alias nor a firmware word, or a string, key or text
//! line that the shape rules (a PEM block, URL userinfo, a token) would replace again. Its
//! hits name the place, the rule and the length of the value, never the value.

use std::{fs, path::Path};

use serde_json::Value;

use super::{
    hits::{LeakHit, MAX_HITS_PER_FILE},
    place::Place as HitPlace,
};
use crate::{
    anonymize::{
        IdentifierKind, PLACEHOLDER, identity_key, is_synthetic,
        names::is_published_id,
        shapes::{Tokens, redact},
        vocabulary::Vocabulary,
    },
    capture::{
        CaptureError, Rendered,
        detector::Detector,
        fidelity::holder::Holder,
        sources::{firmware_style, value_class},
    },
};

/// The header line that states the digest of the written body: derived from the anonymized
/// text, so it is no secret although it is a hexadecimal run.
const CHECKSUM_HEADER: &str = "! $$$ Md5 checksum: ";

/// Where a value sits: its path, the member label it is read under and what holds it.
struct Place<'value> {
    /// The path, router-chosen keys as `*`.
    location: String,
    /// The key the value is a member of; `None` for a name-keyed map's entry.
    label: Option<&'value str>,
    /// What holds the value.
    holder: Holder<'value>,
}

/// The survivors of one written file.
struct Survivors<'run> {
    /// The written file.
    file: &'run str,
    /// The firmware's words, which an identity member may hold.
    vocabulary: &'run Vocabulary,
    /// The learned identifiers, so no key that holds one is shown.
    detector: &'run Detector<'run>,
    /// The hits so far, at most [`MAX_HITS_PER_FILE`].
    hits: Vec<LeakHit>,
}

/// Fails when a written file of `rendered` in `directory` holds a credential, an identity
/// or a secret shape the anonymizer should have replaced.
///
/// # Errors
///
/// [`CaptureError::IdentifierLeaked`] naming the first such file, with a hit per place;
/// [`CaptureError::Io`] when reading a file fails. A file that is not JSON is read line by
/// line.
pub(super) fn scan(directory: &Path, rendered: &Rendered) -> Result<(), CaptureError> {
    let detector = Detector::new(&rendered.identifiers);
    for name in rendered.files.keys() {
        let written = fs::read_to_string(directory.join(name))?;
        let mut survivors = Survivors {
            file: name,
            vocabulary: &rendered.vocabulary,
            detector: &detector,
            hits: Vec::new(),
        };
        match serde_json::from_str::<Value>(&written) {
            Ok(parsed) if is_json(name) => {
                let root = Place {
                    location: "$".to_owned(),
                    label: None,
                    holder: Holder::element(false),
                };
                survivors.json(&parsed, &root);
            }
            Ok(_) | Err(_) => survivors.lines(&written),
        }
        let first_kind = survivors.hits.first().map(|hit| hit.kind);
        if let Some(kind) = first_kind {
            return Err(CaptureError::IdentifierLeaked {
                item: name.clone(),
                kind,
                hits: survivors.hits,
            });
        }
    }
    Ok(())
}

/// Whether the written file `name` is a JSON file.
fn is_json(name: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
}

impl Survivors<'_> {
    /// Records a survivor of `rule` at `location`, holding `text`.
    fn hit(&mut self, location: &str, kind: IdentifierKind, found: (&str, &str)) {
        if self.hits.len() < MAX_HITS_PER_FILE {
            let (rule, text) = found;
            self.hits.push(LeakHit {
                file: self.file.to_owned(),
                location: location.to_owned(),
                kind,
                source: format!("unlearned ({rule})"),
                class: value_class(text),
                length: Some(text.chars().count()),
                shown: None,
                place: HitPlace::none(),
            });
        }
    }

    /// Records a survivor when the shape rules would still change `text`.
    fn shaped(&mut self, location: &str, text: &str, tokens: Tokens) {
        if redact(text, tokens) != text {
            self.hit(location, IdentifierKind::Secret, ("secret shape", text));
        }
    }

    /// The survivors in a data file's text, line by line.
    fn lines(&mut self, written: &str) {
        for (index, line) in written.lines().enumerate() {
            if !line.starts_with(CHECKSUM_HEADER) {
                let location = format!("line {}", index.saturating_add(1));
                self.shaped(&location, line, Tokens::Redact);
            }
        }
    }

    /// The survivors in `value`, which sits at `place`.
    fn json<'value>(&mut self, value: &'value Value, place: &Place<'value>) {
        match value {
            Value::Object(object) => {
                for (key, member) in object {
                    let named = place.holder.is_name_keyed();
                    let plain =
                        !named && firmware_style(key) && self.detector.finding(key).is_none();
                    let shown = if plain { key.as_str() } else { "*" };
                    let inner = Place {
                        location: format!("{}.{shown}", place.location),
                        label: (!named).then_some(key.as_str()),
                        holder: place.holder.below(key, member),
                    };
                    self.shaped(&inner.location, key, Tokens::Redact);
                    self.json(member, &inner);
                }
            }
            Value::Array(members) => {
                for member in members {
                    let inner = Place {
                        location: format!("{}[]", place.location),
                        label: place.label,
                        holder: Holder::element(place.holder.is_secret()),
                    };
                    self.json(member, &inner);
                }
            }
            Value::String(text) => self.string(text, place),
            Value::Number(number) => {
                if place.holder.is_secret() && number.as_u64() != Some(0) {
                    let text = number.to_string();
                    self.hit(
                        &place.location,
                        IdentifierKind::Secret,
                        ("credential member", &text),
                    );
                }
            }
            Value::Null | Value::Bool(_) => {}
        }
    }

    /// The survivors in the string `text` at `place`.
    fn string(&mut self, text: &str, place: &Place<'_>) {
        if place.holder.is_secret() {
            if !text.is_empty() && text != PLACEHOLDER {
                self.hit(
                    &place.location,
                    IdentifierKind::Secret,
                    ("credential member", text),
                );
            }
        } else if place.label.is_some_and(identity_key)
            && !text.is_empty()
            && !is_synthetic(text)
            && !self.vocabulary.holds(text)
        {
            self.hit(
                &place.location,
                IdentifierKind::User,
                ("identity member", text),
            );
        } else {
            let tokens = if place.label.is_some_and(is_published_id) {
                Tokens::Keep
            } else {
                Tokens::Redact
            };
            self.shaped(&place.location, text, tokens);
        }
    }
}
