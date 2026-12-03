//! The router's command completion: the `help` query its own command line page sends.
//!
//! `help` is a pure query: it lists what may follow a prefix of a command line and never
//! runs one, so it is a read, sent as one root item with a list of prefixes and never
//! through `parse`. The answer is read leniently (every member is optional, an unknown
//! one is ignored); a member of another kind is a typed error that names where, never
//! what the router said.

use alloc::collections::BTreeMap;
use core::fmt;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::{DecodeDetail, DecodeProblem, RciClient, RciError, ValidationError, decode_value};

/// Most prefixes one request may carry.
pub const MAX_PREFIXES: usize = 8;

/// Longest prefix, in bytes.
pub const MAX_PREFIX_BYTES: usize = 256;

/// kcc's words for the answer in a failure.
const RESOURCE: &str = "help";

/// A prefix of a command line to complete: at most [`MAX_PREFIX_BYTES`] bytes and no
/// control character. A trailing space asks for the word after the last one typed, the
/// empty prefix for the first word.
///
/// Callers send command words only, never an argument value; the type bounds what is
/// sent, and its `Debug` text shows its length, not its words.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct Prefix(String);

impl Prefix {
    /// A prefix of `text`.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] when `text` is longer than [`MAX_PREFIX_BYTES`] or has
    /// a control character.
    #[inline]
    pub fn new(text: &str) -> Result<Self, ValidationError> {
        if text.len() > MAX_PREFIX_BYTES || text.chars().any(char::is_control) {
            return Err(ValidationError);
        }
        Ok(Self(text.to_owned()))
    }

    /// The prefix as sent.
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Prefix {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Prefix({} bytes)", self.0.len())
    }
}

/// What the router answers for one prefix; every member is optional.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct Answer {
    /// What completes the last word typed, such as the rest of the only word it starts.
    pub completion: String,
    /// The router's syntax hint for the position, such as `{name}` where a value is typed.
    pub hint: String,
    /// The sub-commands that may come next, each keyword with its one-line description.
    pub command: BTreeMap<String, String>,
}

/// One entry of the answer list, `{"help": {..}}`.
#[derive(Deserialize)]
struct Entry {
    /// The members of the answer.
    help: Members,
}

/// The members of one answer as the router writes them.
#[derive(Deserialize)]
struct Members {
    /// See [`Answer::completion`].
    #[serde(default)]
    completion: Option<String>,
    /// See [`Answer::hint`].
    #[serde(default)]
    hint: Option<String>,
    /// See [`Answer::command`].
    #[serde(default)]
    command: Option<BTreeMap<String, Described>>,
}

/// One sub-command as the router describes it.
#[derive(Deserialize)]
struct Described {
    /// The one-line description.
    #[serde(default)]
    description: Option<String>,
}

/// The answer item of one `help` request: `{"help": [{"help": {..}}, ..]}`.
#[derive(Deserialize)]
struct Item {
    /// One entry per prefix, in request order.
    help: Vec<Entry>,
}

/// Reads the answer item of a `help` request of `expected` prefixes.
///
/// # Errors
///
/// Returns [`RciError::Decode`], naming the place and kind but never a value, when the
/// item is not the answer list, a member has another kind, or the count differs.
#[inline]
pub fn decode(item: &Value, expected: usize) -> Result<Vec<Answer>, RciError> {
    let decoded: Item = decode_value(RESOURCE, item).map_err(RciError::Decode)?;
    if decoded.help.len() != expected {
        return Err(RciError::Decode(DecodeDetail::new(
            RESOURCE,
            "$.help",
            DecodeProblem::Length {
                expected,
                got: decoded.help.len(),
            },
        )));
    }
    Ok(decoded
        .help
        .into_iter()
        .map(|entry| Answer {
            completion: entry.help.completion.unwrap_or_default(),
            hint: entry.help.hint.unwrap_or_default(),
            command: entry
                .help
                .command
                .unwrap_or_default()
                .into_iter()
                .map(|(keyword, described)| (keyword, described.description.unwrap_or_default()))
                .collect(),
        })
        .collect())
}

/// Asks the router to complete every one of `prefixes` in one request.
///
/// # Errors
///
/// Returns [`RciError::Validation`] for no prefix or more than [`MAX_PREFIXES`], without
/// a request; otherwise the request, status and decode errors of the read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, `help` is a pure query.
pub(crate) async fn read(client: &RciClient, prefixes: &[Prefix]) -> Result<Vec<Answer>, RciError> {
    if prefixes.is_empty() || prefixes.len() > MAX_PREFIXES {
        return Err(RciError::Validation);
    }
    let item = json!({ "help": prefixes.iter().map(Prefix::as_str).collect::<Vec<_>>() });
    let mut answers = client.batch(vec![item]).await?.into_iter();
    match (answers.next(), answers.next()) {
        (Some(answered), None) => decode(&answered?.value, prefixes.len()),
        _ => Err(RciError::Decode(DecodeDetail::new(
            RESOURCE,
            "$",
            DecodeProblem::Length {
                expected: 1,
                got: 0,
            },
        ))),
    }
}
