//! The paths file of `kcc-capture --paths-file`: catalog read paths captured next to the
//! fixed list.
//!
//! A file lists one path per line (`show ip hotspot`, `show rc ip traffic-shape host`);
//! blank lines and lines starting with `#` are skipped. A line is command words and nothing
//! else, so a value or an instance name makes it unknown to the catalog and refuses the file.
//! [`PathList::parse`] checks what needs no router (the line limits, a `no` form, a repeated
//! path, the count) and a refused file sends no request at all. [`PathList::admit`] then
//! validates every path with the catalog of the router's own firmware and model, as a GET,
//! exactly as `kcc rci get` does, and refuses the whole run when one is not a read, is on the
//! deny list (the whole configuration, a radio scan, an active test) or collides with an item
//! name; the router has only seen the sign-in and the identity reads by then, and no item has
//! been read.
//!
//! [`read`] reads the admitted items one at a time, at most two a second: a `show rc` or
//! `show sc` path as the root item the router answers (`POST /rci/ {"show":{"rc":{..}}}`),
//! any other path with `GET /rci/show/..`, and the closed list of started reads (`show mws
//! log`) as the router's own page starts it, a `POST` of the path and `GET`s that continue it
//! in the same session. A read the router refuses (`Core::Configurator`, not found, method
//! not allowed, an answer over the item cap, an answer that is not JSON) is recorded as
//! skipped like the fixed items' refusals; any other failure stops the run.

pub mod error;

use alloc::collections::{BTreeMap, BTreeSet, btree_map::Entry};

use kcc_catalog::{Catalog, HttpMethod, Risk};
use kcc_rci::RciError;
use serde_json::{Map, Value, json};

use self::error::PathsError;
use super::{
    Captured, Connection, Item, Raw, RawBody, Request,
    complete::{
        pace::{Pace, Throttle},
        wire::is_safe_line,
    },
    into_raw, items, no_query, show_path,
};

/// Most paths one run reads: far more than any wave needs, so a runaway file stops early.
pub const MAX_PATHS: usize = 400;

/// Reads the catalog classes as a read that a capture never sends.
///
/// They are the whole configuration (the protocol allows the structured `show rc` subtrees),
/// a radio scan and two active tests.
const DENIED: [&str; 5] = [
    "show running-config",
    "show startup-config",
    "show site-survey",
    "show self-test",
    "show interface cable-diagnostics",
];

/// A catalog path the catalog classed as a read, as its words.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct ReadPath {
    /// The words of the path, `show` first.
    words: Vec<String>,
}

impl ReadPath {
    /// The path of the normalised `text`.
    fn new(text: &str) -> Self {
        Self {
            words: text.split(' ').map(str::to_owned).collect(),
        }
    }

    /// The item name, the words joined by `-` as the fixed items are named.
    #[inline]
    #[must_use]
    pub fn name(&self) -> String {
        self.words.join("-")
    }

    /// The words of the path.
    pub(super) fn words(&self) -> impl Iterator<Item = &str> {
        self.words.iter().map(String::as_str)
    }

    /// `rc` or `sc` when the path reads a configuration tree.
    pub(super) fn config_verb(&self) -> Option<&str> {
        match self.words.as_slice() {
            [show, verb, ..] if show == "show" && matches!(verb.as_str(), "rc" | "sc") => {
                Some(verb.as_str())
            }
            _ => None,
        }
    }

    /// The request tree of a configuration read: the words below the verb, nested.
    fn tree(&self) -> Value {
        self.words
            .iter()
            .skip(2)
            .rev()
            .fold(Value::Object(Map::new()), |inner, word| {
                Value::Object(Map::from_iter([(word.clone(), inner)]))
            })
    }
}

/// A paths file that passed the checks that need no router.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct PathList {
    /// The line number and the normalised words of each path, in file order.
    entries: Vec<(usize, String)>,
}

impl PathList {
    /// Reads the file text: skips blank lines and `#` comments, joins each path's words by
    /// one space and checks everything that needs no router.
    ///
    /// # Errors
    ///
    /// [`PathsError::UnsafeLine`] for a line over the crawler's 120 bytes or with a character
    /// outside its set, [`PathsError::NoForm`], [`PathsError::Duplicate`],
    /// [`PathsError::TooMany`], or [`PathsError::Empty`] for a file without a path.
    #[inline]
    pub fn parse(text: &str) -> Result<Self, PathsError> {
        let mut entries = Vec::new();
        let mut seen = BTreeMap::new();
        for (index, raw) in text.lines().enumerate() {
            let line = index.saturating_add(1);
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if !is_safe_line(trimmed) {
                return Err(PathsError::UnsafeLine { line });
            }
            let path = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
            if path.split(' ').next() == Some("no") {
                return Err(PathsError::NoForm { line });
            }
            match seen.entry(path.clone()) {
                Entry::Occupied(first) => {
                    return Err(PathsError::Duplicate {
                        line,
                        first: *first.get(),
                    });
                }
                Entry::Vacant(slot) => {
                    let _: &mut usize = slot.insert(line);
                }
            }
            if entries.len() >= MAX_PATHS {
                return Err(PathsError::TooMany);
            }
            entries.push((line, path));
        }
        if entries.is_empty() {
            return Err(PathsError::Empty);
        }
        Ok(Self { entries })
    }

    /// Validates every path with `catalog` as a GET with no body, as `kcc rci get` does, and
    /// returns the items to read, in file order.
    ///
    /// # Errors
    ///
    /// [`PathsError::Denied`] for a path of the deny list, [`PathsError::Unknown`] for a path
    /// the catalog does not know, [`PathsError::NotRead`] for one it classes above a read,
    /// [`PathsError::NameTaken`] for an item name of the fixed list or of an earlier path.
    /// The first refusal ends the check: nothing is read.
    #[inline]
    pub fn admit(&self, catalog: &Catalog) -> Result<Vec<Item>, PathsError> {
        let mut taken: BTreeSet<String> = items().into_iter().map(|item| item.name).collect();
        let mut admitted = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            let (line, text) = (entry.0, entry.1.as_str());
            if is_denied(text) {
                return Err(PathsError::Denied { line });
            }
            let validated = catalog
                .validate(text, HttpMethod::Get, &json!({}))
                .map_err(|_issues| PathsError::Unknown { line })?;
            if validated.risk > Risk::Read {
                return Err(PathsError::NotRead {
                    line,
                    class: validated.risk,
                });
            }
            let path = ReadPath::new(text);
            let name = path.name();
            if !taken.insert(name.clone()) {
                return Err(PathsError::NameTaken { line });
            }
            admitted.push(Item::new(
                &name,
                started(text).unwrap_or(Request::Path(path)),
            ));
        }
        Ok(admitted)
    }
}

/// Whether `path` is a path of the deny list or goes on from one with more words.
fn is_denied(path: &str) -> bool {
    DENIED.iter().any(|denied| {
        path.strip_prefix(denied)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
    })
}

/// The request of a read that starts a background command, which the `GET`s after the `POST`
/// continue in the same session (the closed list; the log stream item is the other one).
fn started(path: &str) -> Option<Request> {
    (path == "show mws log")
        .then(|| Request::Continued("show/mws/log", json!({"max-lines": 20_u8}), 2_u8))
}

/// Whether the router refused this one read, or its answer is unusable for this item alone;
/// every other failure is the connection's or the session's and stops the run.
pub(super) const fn is_refusal(error: &RciError) -> bool {
    matches!(
        error,
        RciError::NotFound
            | RciError::MethodNotAllowed
            | RciError::BodyTooLarge
            | RciError::Decode(_)
            | RciError::Rci {
                pointer: _,
                code: _,
                ident: _,
                message: _,
            }
    )
}

/// Reads one admitted path item.
///
/// # Errors
///
/// Request, HTTP, size, decode or RCI errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, every request is a read.
pub(super) async fn fetch(connection: &Connection, path: &ReadPath) -> Result<RawBody, RciError> {
    let client = &connection.client;
    let Some(verb) = path.config_verb() else {
        let resource = show_path(&path.words().collect::<Vec<_>>().join("/"))?;
        return into_raw(client.get(&resource, &no_query()).await?);
    };
    let tree = path.tree();
    let answer = if verb == "sc" {
        client.show_sc(tree).await?
    } else {
        client.show_rc(tree).await?
    };
    Ok(RawBody(Raw::Json(answer.configuration_tree().clone())))
}

/// Reads the admitted `items` one at a time, at most two a second, and signs out at the end.
///
/// A read the router refuses is returned as that item's error, for the manifest to record as
/// skipped; a started read is followed by a sign-out, which ends its background command.
///
/// # Errors
///
/// [`PathsError::Read`] for the first failure that is not such a refusal (a transport error,
/// a rejected session, an unexpected HTTP status): the run stops and nothing is written.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, every request is a read and results are only held in
// memory.
#[inline]
pub async fn read(connection: &Connection, items: &[Item]) -> Result<Vec<Captured>, PathsError> {
    let mut throttle = Throttle::new(Pace::Polite);
    let mut captured = Vec::with_capacity(items.len());
    for item in items {
        throttle.wait().await;
        match super::fetch(connection, &item.request).await {
            Ok(raw) => captured.push((item.clone(), Ok(raw))),
            Err(error) if is_refusal(&error) => captured.push((item.clone(), Err(error))),
            Err(error) => {
                connection.client.logout().await;
                return Err(PathsError::Read {
                    item: item.name.clone(),
                    error,
                });
            }
        }
        if matches!(item.request, Request::Continued(..)) {
            connection.client.logout().await;
        }
    }
    connection.client.logout().await;
    Ok(captured)
}

#[cfg(test)]
mod list_tests;
#[cfg(test)]
mod pace_tests;
