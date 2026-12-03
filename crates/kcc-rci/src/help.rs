//! The router's command completion: the `help` query its own command line page sends.
//!
//! `help` is a pure query: it lists what may follow a prefix of a command line and never
//! runs one, so it is a read, sent as one root item with a list of prefixes and never
//! through `parse`. The answer is read leniently (every member is optional, an unknown
//! one is ignored); a member of another kind is a typed error that names where, never
//! what the router said.

use alloc::collections::BTreeMap;
use core::fmt;

use serde::{
    Deserialize, Deserializer,
    de::{IgnoredAny, MapAccess, Visitor},
};
use serde_json::{Value, json};

use crate::{DecodeDetail, DecodeProblem, RciClient, RciError, ValidationError, decode_value};

/// Most prefixes one request may carry.
pub const MAX_PREFIXES: usize = 8;

/// Longest prefix, in bytes.
pub const MAX_PREFIX_BYTES: usize = 256;

/// Most keywords one answer is read for; a real router lists about fifty under `show `.
pub const MAX_KEYWORDS: usize = 1000;

/// Longest keyword, in bytes; a longer one is no word and is left out.
pub const MAX_KEYWORD_BYTES: usize = 128;

/// Longest description or hint, in bytes; a longer one is cut at a character boundary.
pub const MAX_TEXT_BYTES: usize = 512;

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
    /// The sub-commands that may come next, each keyword with its one-line description:
    /// the first [`MAX_KEYWORDS`] of them.
    pub command: BTreeMap<String, String>,
    /// Whether keywords were left out: the router listed more than [`MAX_KEYWORDS`], or a
    /// keyword longer than [`MAX_KEYWORD_BYTES`].
    pub truncated: bool,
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
    command: Option<Commands>,
}

/// The sub-commands of one answer, read up to the bounds.
#[derive(Default)]
struct Commands {
    /// The keywords read, each with its description.
    listed: BTreeMap<String, String>,
    /// Whether the router listed keywords that were left out.
    truncated: bool,
}

impl<'de> Deserialize<'de> for Commands {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(CommandsVisitor)
    }
}

/// Reads the keywords of one answer, and skips what is past the bounds without keeping it.
struct CommandsVisitor;

impl<'de> Visitor<'de> for CommandsVisitor {
    type Value = Commands;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a map of keywords")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Commands, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut commands = Commands::default();
        while commands.listed.len() < MAX_KEYWORDS {
            let Some(keyword) = map.next_key::<String>()? else {
                return Ok(commands);
            };
            let described = map.next_value::<Described>()?;
            if keyword.len() > MAX_KEYWORD_BYTES {
                commands.truncated = true;
            } else {
                drop(
                    commands
                        .listed
                        .insert(keyword, cut(described.description.unwrap_or_default())),
                );
            }
        }
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {
            commands.truncated = true;
        }
        Ok(commands)
    }
}

/// `text`, cut to [`MAX_TEXT_BYTES`] at a character boundary.
fn cut(mut text: String) -> String {
    if text.len() > MAX_TEXT_BYTES {
        text.truncate(text.floor_char_boundary(MAX_TEXT_BYTES));
    }
    text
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
        .map(|entry| {
            let commands = entry.help.command.unwrap_or_default();
            Answer {
                completion: cut(entry.help.completion.unwrap_or_default()),
                hint: cut(entry.help.hint.unwrap_or_default()),
                command: commands.listed,
                truncated: commands.truncated,
            }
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
