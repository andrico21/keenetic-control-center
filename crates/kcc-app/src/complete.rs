//! Command completion for the consoles: the router's own `help` query, cached and bounded,
//! with the offline catalog as the fallback.
//!
//! A line is completed one level at a time. Each level asks the router for what may follow
//! the command words confirmed so far, and a typed word becomes the next confirmed word
//! only when that answer lists it as a keyword. So the router is only ever sent keywords
//! it listed itself: the first word that is not one is a value (a password, a key, a
//! name), and neither it, nor anything after it, nor the word still being typed leaves
//! kcc. Answers are kept per router and firmware line, bounded in number and in age, the
//! requests are rate limited per router, and a router that does not answer `help` (an
//! older firmware, an error, no connection) is answered from the catalog, labelled as such.
//!
//! Nothing here logs, audits or keeps a typed word.

extern crate alloc;

mod engine;
mod memory;
mod offline;

use alloc::{collections::BTreeMap, sync::Arc};
use core::fmt;

use kcc_catalog::Catalog;
use kcc_rci::RciClient;
use serde_json::{Value, json};
use thiserror::Error;

use self::memory::Store;
use crate::accounts::{Clock, SystemClock};

/// Longest line a completion is asked for, in bytes.
pub const MAX_LINE_BYTES: usize = 1024;

/// Where an answer came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Source {
    /// The router's own `help` answer.
    Router,
    /// The offline command catalog of the router's firmware line: the router did not
    /// answer, and the catalog carries keywords but no descriptions.
    Catalog,
}

/// One keyword that may come next.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Suggestion {
    /// The keyword.
    pub keyword: String,
    /// Its one-line description; empty when the answer has none.
    pub description: String,
}

/// What may come next on a line.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Completion {
    /// Who answered.
    pub source: Source,
    /// The command words of the line, each a keyword the router (or the catalog) listed.
    pub words: Vec<String>,
    /// The word being typed after them, which `items` start with.
    pub partial: String,
    /// The syntax hint of the position, such as `{name}` where a value is typed.
    pub hint: String,
    /// The keywords that may come next, none once the line reached a value.
    pub items: Vec<Suggestion>,
}

/// What the router (or the catalog) lists for one position.
#[derive(Clone, Debug)]
struct Level {
    /// The syntax hint.
    hint: String,
    /// The keywords with their descriptions.
    command: BTreeMap<String, String>,
}

/// Where following the typed words through the router's answers ended.
struct Walk {
    /// The words the router listed as keywords, in order.
    words: Vec<String>,
    /// What the router lists after them.
    level: Arc<Level>,
    /// Whether the next typed word is a value, not a keyword.
    value: bool,
}

/// How many answers are kept, for how long, and how often a router is asked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "callers and tests set every bound they care about with struct update syntax"
)]
pub struct Limits {
    /// Seconds an answer stays fresh: a firmware's command tree does not change.
    pub ttl_seconds: u64,
    /// Answers kept at most.
    pub entries: usize,
    /// Seconds of the window a router's requests are counted in.
    pub rate_window_seconds: u64,
    /// Requests to one router the window allows.
    pub rate_requests: usize,
    /// Seconds a router that did not answer `help` is not asked again.
    pub silence_seconds: u64,
}

impl Default for Limits {
    #[inline]
    fn default() -> Self {
        Self {
            ttl_seconds: 600,
            entries: 512,
            rate_window_seconds: 10,
            rate_requests: 30,
            silence_seconds: 30,
        }
    }
}

/// Why a line was not completed.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
#[non_exhaustive]
pub enum Refusal {
    /// The line is longer than [`MAX_LINE_BYTES`] or its command words make a prefix the
    /// router is not asked about.
    #[error("the line is too long to complete")]
    TooLong,
    /// The line has a control character.
    #[error("the line has a control character")]
    Control,
    /// The router was asked as often as the rate allows; try again in a few seconds.
    #[error("completions are asked too often")]
    Limited,
}

/// The router a line is completed for.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct Target<'router> {
    /// The router profile id.
    pub router: &'router str,
    /// The client that reaches it.
    pub client: &'router RciClient,
    /// The catalog of its firmware line and model.
    pub catalog: &'router Catalog,
}

impl fmt::Debug for Target<'_> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Target")
            .field("router", &self.router)
            .finish_non_exhaustive()
    }
}

impl<'router> Target<'router> {
    /// The target `router`, reached by `client` and described by `catalog`.
    #[inline]
    #[must_use]
    pub const fn new(
        router: &'router str,
        client: &'router RciClient,
        catalog: &'router Catalog,
    ) -> Self {
        Self {
            router,
            client,
            catalog,
        }
    }
}

/// Completes command lines for every console; shared by all routers and users.
pub struct Completer {
    /// The wall clock the ages and the rate window count on.
    clock: Arc<dyn Clock>,
    /// The cache, the rate limit and the silence.
    store: Store,
}

impl fmt::Debug for Completer {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Completer").finish_non_exhaustive()
    }
}

impl Default for Completer {
    #[inline]
    fn default() -> Self {
        Self::new(Arc::new(SystemClock), Limits::default())
    }
}

impl Completion {
    /// The completion of the position `level` describes after the command `words`,
    /// offering the keywords that start with `partial` unless `value` says the line
    /// reached a value.
    fn new(source: Source, words: Vec<String>, level: &Level, partial: &str, value: bool) -> Self {
        let items = if value {
            Vec::new()
        } else {
            level
                .command
                .iter()
                .filter(|(keyword, _description)| keyword.starts_with(partial))
                .map(|(keyword, description)| Suggestion {
                    keyword: keyword.clone(),
                    description: description.clone(),
                })
                .collect()
        };
        Self {
            source,
            words,
            partial: if value {
                String::new()
            } else {
                partial.to_owned()
            },
            hint: level.hint.clone(),
            items,
        }
    }

    /// The command words as the start of a line: each followed by a space.
    fn base(&self) -> String {
        let mut base = self.words.join(" ");
        if !base.is_empty() {
            base.push(' ');
        }
        base
    }

    /// The line that takes `keyword` as the next word, a space after it.
    #[inline]
    #[must_use]
    pub fn line_with(&self, keyword: &str) -> String {
        format!("{}{keyword} ", self.base())
    }

    /// The completion as the JSON document the CLI prints and the MCP tool returns: the
    /// source (`router` or `catalog`), the command words, the word being typed, the
    /// hint, each completion with its description and the line that takes it, and the
    /// line Tab leaves (`null` when it adds nothing).
    #[inline]
    #[must_use]
    pub fn document(&self) -> Value {
        let source = match self.source {
            Source::Router => "router",
            Source::Catalog => "catalog",
        };
        json!({
            "source": source,
            "words": self.words,
            "partial": self.partial,
            "hint": self.hint,
            "completions": self.items.iter().map(|item| json!({
                "keyword": item.keyword,
                "description": item.description,
                "line": self.line_with(&item.keyword),
            })).collect::<Vec<_>>(),
            "tab": self.tab_line(),
        })
    }

    /// The line Tab leaves: the only keyword and a space, or the longest start the
    /// keywords share; `None` when that adds nothing to the word being typed.
    #[inline]
    #[must_use]
    pub fn tab_line(&self) -> Option<String> {
        let [first, rest @ ..] = self.items.as_slice() else {
            return None;
        };
        if rest.is_empty() {
            return Some(self.line_with(&first.keyword));
        }
        let shared = rest.iter().fold(first.keyword.as_str(), |common, item| {
            let length = common
                .chars()
                .zip(item.keyword.chars())
                .take_while(|(left, right)| left == right)
                .map(|(character, _right)| character.len_utf8())
                .sum::<usize>();
            common.get(..length).unwrap_or_default()
        });
        (shared.len() > self.partial.len()).then(|| format!("{}{shared}", self.base()))
    }
}
