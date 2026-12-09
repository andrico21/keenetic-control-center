//! The traffic analyser's reference tables and the per-client usage, read page by page.
//!
//! Captured on KN-1811 5.1.10: `show ntce applications|groups|groupsets|attributes|oses` answer
//! one object holding the list under `application`, `group`, `groupset`, `attribute` or `os`
//! (the application table holds thousands of rows), every row `{id-num, short, long}` and,
//! for an application or a group, the ids of its group and groupset; `show ntce hosts` answers
//! `host[]` rows `{host{mac, name, ip, ...}, application[]{id-num, short, long, group-long,
//! rxbytes, txbytes, blocked}, os-long}`.
//!
//! A table is cut to one page before any row is decoded, so a table of any size costs one
//! read and a bounded answer, and a host's application list is cut to its busiest entries.

pub mod hosts;

use alloc::collections::BTreeSet;

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

use crate::{DomainError, Result, RouterCtx, decode, lenient, read_show_with};

/// The most rows one page holds.
pub const MAX_PAGE: usize = 200;

/// The rows of a page nobody sized.
pub const DEFAULT_PAGE: usize = 50;

/// The most clients one page of the traffic table holds: each lists its applications.
pub const MAX_HOSTS_PAGE: usize = 50;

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

    /// The page of the traffic table of `limit` clients (at least one, at most
    /// [`MAX_HOSTS_PAGE`]) after `offset` clients.
    #[inline]
    #[must_use]
    pub fn hosts(offset: usize, limit: usize) -> Self {
        Self {
            offset,
            limit: limit.clamp(1, MAX_HOSTS_PAGE),
        }
    }
}

impl Default for Page {
    #[inline]
    fn default() -> Self {
        Self::new(0, DEFAULT_PAGE)
    }
}

/// One page of a table and the size of the table.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Listing<T> {
    /// How many rows the router lists.
    pub total: usize,
    /// How many rows were skipped.
    pub offset: usize,
    /// The rows of the page.
    pub rows: Vec<T>,
}

/// A reference table of the analyser.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Table {
    /// The applications the router recognises.
    Applications,
    /// The groups of applications.
    Groups,
    /// The sets of groups.
    Groupsets,
    /// The attributes of an application.
    Attributes,
    /// The operating systems of clients.
    Oses,
}

impl Table {
    /// Every table.
    pub const ALL: [Self; 5] = [
        Self::Applications,
        Self::Groups,
        Self::Groupsets,
        Self::Attributes,
        Self::Oses,
    ];

    /// The word of `show ntce <word>` that reads the table.
    #[inline]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Applications => "applications",
            Self::Groups => "groups",
            Self::Groupsets => "groupsets",
            Self::Attributes => "attributes",
            Self::Oses => "oses",
        }
    }

    /// The member of the answer that holds the rows.
    const fn envelope(self) -> &'static str {
        match self {
            Self::Applications => "application",
            Self::Groups => "group",
            Self::Groupsets => "groupset",
            Self::Attributes => "attribute",
            Self::Oses => "os",
        }
    }
}

/// One row of a reference table.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Entry {
    /// The router's number of the row.
    #[serde(alias = "id-num", deserialize_with = "lenient::opt_number")]
    pub id: Option<u64>,
    /// The short name: the word a filter profile names the row by.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub short: Option<String>,
    /// The long name.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub long: Option<String>,
    /// The group of an application.
    #[serde(alias = "group-id", deserialize_with = "lenient::opt_number")]
    pub group: Option<u64>,
    /// The groupset of an application or a group.
    #[serde(alias = "groupset-id", deserialize_with = "lenient::opt_number")]
    pub groupset: Option<u64>,
}

/// The rows of the page `page` of `answer`, found under `envelope`, and the size of the table.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when the answer holds no list and
/// [`DomainError::UnreadableAnswer`] naming the first member of a row of the page that does
/// not decode.
fn paged<T>(
    router: &str,
    resource: &str,
    answer: &Value,
    envelope: &str,
    page: Page,
) -> Result<Listing<T>>
where
    T: DeserializeOwned,
{
    let Value::Array(items) = lenient::unwrap_envelope(answer, envelope) else {
        return Err(DomainError::InvalidResponse);
    };
    let total = items.len();
    let slice: Vec<Value> = items
        .into_iter()
        .skip(page.offset)
        .take(page.limit)
        .collect();
    Ok(Listing {
        total,
        offset: page.offset,
        rows: decode::value(router, resource, &Value::Array(slice))?,
    })
}

/// Reads one page of a reference table.
///
/// # Errors
///
/// Returns an error when the router request fails or its answer does not decode
/// ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`], [`DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only request; cancellation changes nothing on the router.
pub(super) async fn table(router: &RouterCtx, table: Table, page: Page) -> Result<Listing<Entry>> {
    let resource = format!("show ntce {}", table.word());
    let answer: Value = read_show_with(
        &router.client,
        &["show", "ntce", table.word()],
        |_resource, body| Ok(body.clone()),
    )
    .await?;
    paged(
        router.client.log_id(),
        &resource,
        &answer,
        table.envelope(),
        page,
    )
}

/// The short names of every row of a table: the words a filter profile names a row by.
///
/// # Errors
///
/// Returns an error when the router request fails or its answer holds no list
/// ([`DomainError::Rci`], [`DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only request; cancellation changes nothing on the router.
pub(super) async fn short_names(router: &RouterCtx, table: Table) -> Result<BTreeSet<String>> {
    let answer: Value = read_show_with(
        &router.client,
        &["show", "ntce", table.word()],
        |_resource, body| Ok(body.clone()),
    )
    .await?;
    let Value::Array(items) = lenient::unwrap_envelope(&answer, table.envelope()) else {
        return Err(DomainError::InvalidResponse);
    };
    Ok(items
        .iter()
        .filter_map(|row| row.get("short").and_then(Value::as_str))
        .map(str::to_owned)
        .collect())
}
