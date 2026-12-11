//! The router's tables of calls, contacts and live state, read as rows of text.
//!
//! The rows hold phone numbers and names, which are private: [`Row`] prints no member in `Debug`
//! and nothing here logs a value. A table is read one bounded page at a time, and a row keeps at
//! most 16 scalar members of at most 128 characters each.

use alloc::collections::BTreeMap;
use core::fmt;

use kcc_rci::RciPath;
use serde::Serialize;
use serde_json::Value;

use crate::{DomainError, Result, RouterCtx, decode};

/// The most rows one page holds.
pub const MAX_PAGE: usize = 100;

/// The rows of a page nobody sized.
pub const DEFAULT_PAGE: usize = 25;

/// The most members a row keeps.
const MAX_MEMBERS: usize = 16;

/// The longest member a row keeps, in characters.
const MAX_TEXT: usize = 128;

/// Which rows of a table to read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Page {
    /// How many rows to skip.
    pub offset: usize,
    /// How many rows to read, between one and [`MAX_PAGE`].
    pub limit: usize,
}

impl Page {
    /// The page of `limit` rows (at least one, at most [`MAX_PAGE`]) after `offset` rows.
    #[inline]
    #[must_use]
    pub fn new(offset: usize, limit: usize) -> Self {
        Self {
            offset,
            limit: limit.clamp(1, MAX_PAGE),
        }
    }
}

impl Default for Page {
    #[inline]
    fn default() -> Self {
        Self::new(0, DEFAULT_PAGE)
    }
}

/// One row of a table: its scalar members as text.
#[derive(Clone, Default, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[non_exhaustive]
pub struct Row {
    /// The members by the router's name.
    pub members: BTreeMap<String, String>,
}

impl fmt::Debug for Row {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Row")
            .field("members", &self.members.len())
            .finish_non_exhaustive()
    }
}

/// One page of a table.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[expect(
    clippy::struct_field_names,
    reason = "a page is the rows it holds; the surfaces read `page.rows`"
)]
pub struct Rows {
    /// How many rows were skipped.
    pub offset: usize,
    /// The rows of the page.
    pub rows: Vec<Row>,
    /// Whether the page is full, so the table may hold more.
    pub more: bool,
}

/// A scalar member as text.
fn text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.chars().take(MAX_TEXT).collect()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}

/// The scalar members of an object, as a row.
fn row(value: &Value) -> Option<Row> {
    let members = value.as_object()?;
    Some(Row {
        members: members
            .iter()
            .filter_map(|(name, member)| Some((name.clone(), text(member)?)))
            .take(MAX_MEMBERS)
            .collect(),
    })
}

/// Whether `value` is a row: an object with at least one scalar member.
fn is_row(value: &Value) -> bool {
    value.as_object().is_some_and(|members| {
        members
            .values()
            .any(|member| !matches!(member, Value::Array(_) | Value::Object(_)))
    })
}

/// The rows below `value`: a list, or the first object of rows (the router wraps a table in
/// members of its own), looked for at most four levels down.
fn table(value: &Value, depth: usize) -> Option<Vec<&Value>> {
    match value {
        Value::Array(items) => Some(items.iter().collect()),
        Value::Object(members) if depth < 4 => {
            if !members.is_empty() && members.values().all(is_row) {
                return Some(members.values().collect());
            }
            members
                .values()
                .find_map(|member| table(member, depth.saturating_add(1)))
        }
        Value::Object(_) | Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            None
        }
    }
}

/// Reads the table `show <words>`, asking the router for the page `page` (`count` and `offset`).
///
/// The answer is cut the answer to the page again here, so a router that ignores them cannot make a page
/// larger than [`MAX_PAGE`]. A request without a page reads the whole answer, still bounded.
///
/// # Errors
///
/// Returns an error when the router request fails or its answer does not decode
/// ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`], [`DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only request; cancellation changes nothing on the router.
pub(super) async fn read(router: &RouterCtx, words: &[&str], page: Page) -> Result<Rows> {
    let query = [
        ("count", page.limit.to_string()),
        ("offset", page.offset.to_string()),
    ];
    let path = RciPath::from_segments(words).map_err(|_error| DomainError::InvalidResponse)?;
    let body = router.client.show(&path, &query).await?;
    let answer: Value = decode::body_with(
        router.client.log_id(),
        &words.join(" "),
        &body,
        |_resource, value| Ok(value.clone()),
    )?;
    let rows: Vec<Row> = table(&answer, 0)
        .unwrap_or_default()
        .into_iter()
        .take(page.limit)
        .filter_map(row)
        .collect();
    tracing::debug!(rows = rows.len(), "telephony table read");
    Ok(Rows {
        offset: page.offset,
        more: rows.len() == page.limit,
        rows,
    })
}
