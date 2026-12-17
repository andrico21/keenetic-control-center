//! The file manager reads: `ls` of a directory and `more` of a file.
//!
//! Every shape is assumed (no router evidence: the commands are not `show` reads and the
//! owner's decision keeps them off a real router): a listing answers
//! `{"entry":[{"name","type","size"}]}` and `more` answers `{"text":"..."}`.

use kcc_app::{
    permissions::{Permission, Role},
    registry::authorize,
};
use kcc_config::mask::redact_text;
use kcc_rci::{RciBody, RciPath};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::path::FilePath;
use crate::{DomainError, Result, RouterCtx, decode, lenient, planning::validate};

/// The most rows of a listing a surface gets; the router's listing is read whole.
pub const MAX_LISTING_ROWS: usize = 500;

/// The most bytes of a file a surface shows.
pub const MAX_TEXT_BYTES: usize = 64 * 1024;

/// The largest file `more` is asked for.
pub const MAX_VIEWABLE_BYTES: u64 = 1024 * 1024;

/// Whether the directory that holds `path` lists an entry with exactly its name, whatever the
/// size of that directory (the listing a page shows is cut, this one is not).
///
/// # Errors
///
/// Returns [`DomainError::InvalidFilePath`] for a volume, and the read errors of a listing.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn lists(router: &RouterCtx, path: &FilePath) -> Result<bool> {
    let parent = path.parent().ok_or(DomainError::InvalidFilePath)?;
    let entries = read_all(router, &parent).await?;
    Ok(entries.iter().any(|entry| entry.name == path.name()))
}

/// The permission that shows the text of a file.
///
/// It is `Destructive`, not `Write`, on purpose: a file can hold a password hash, a private key or
/// a token, and only secrets in configuration syntax are replaced. The Web, the CLI and MCP all use
/// this one constant.
pub const VIEW_PERMISSION: Permission = Permission::Destructive;

/// The most characters of an entry name a surface gets.
const MAX_NAME_CHARS: usize = 255;

/// What an entry of a listing is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum EntryKind {
    /// A file.
    File,
    /// A directory.
    Directory,
}

/// One row of a listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct FileEntry {
    /// The name, control characters replaced.
    pub name: String,
    /// File or directory.
    pub kind: EntryKind,
    /// Bytes of a file, when the router says.
    pub size: Option<u64>,
}

/// A directory and its rows, at most [`MAX_LISTING_ROWS`] of them, directories first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Listing {
    /// The directory.
    pub directory: FilePath,
    /// The rows shown.
    pub entries: Vec<FileEntry>,
    /// How many rows the router listed.
    pub total: usize,
}

impl Listing {
    /// Whether the router listed more rows than `entries` holds.
    #[inline]
    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.total > self.entries.len()
    }
}

/// A file's text, redacted and bounded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct FileText {
    /// The file.
    pub path: FilePath,
    /// The text: secrets replaced, at most [`MAX_TEXT_BYTES`] bytes.
    pub text: String,
    /// Whether the file held more than `text` shows.
    pub truncated: bool,
}

/// One row as the router words it.
#[derive(Default, Deserialize)]
#[serde(default)]
struct RawEntry {
    /// The name.
    name: String,
    /// The type word.
    #[serde(rename = "type")]
    kind: String,
    /// Bytes.
    #[serde(deserialize_with = "lenient::opt_number")]
    size: Option<u64>,
}

/// The router's answer of `ls`: no `entry` for an empty directory.
#[derive(Default, Deserialize)]
#[serde(default)]
struct RawListing {
    /// The rows.
    entry: Vec<RawEntry>,
}

/// Reads the whole listing of `directory`.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog refuses the request, and an error
/// when the router refuses it or its reply does not decode ([`DomainError::Rci`],
/// [`DomainError::UnreadableAnswer`], [`DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
pub(super) async fn read_all(router: &RouterCtx, directory: &FilePath) -> Result<Vec<FileEntry>> {
    let body = json!({"directory": directory.as_str()});
    drop(validate(router, "ls", &body)?);
    let path = RciPath::from_segments(["ls"]).map_err(|_error| DomainError::InvalidResponse)?;
    let answer = router.client.post(&path, &body).await?;
    let raw: RawListing = decode::body(router.client.log_id(), "ls", &answer)?;
    Ok(raw
        .entry
        .into_iter()
        .map(|row| FileEntry {
            name: row
                .name
                .chars()
                .take(MAX_NAME_CHARS)
                .map(|character| {
                    if character.is_control() {
                        '?'
                    } else {
                        character
                    }
                })
                .collect(),
            kind: if row.kind.to_ascii_lowercase().contains("dir") {
                EntryKind::Directory
            } else {
                EntryKind::File
            },
            size: row.size,
        })
        .collect())
}

/// Reads the listing of `directory`, bounded and sorted (directories first, then by name).
///
/// # Errors
///
/// Returns the errors of a listing read: [`DomainError::Validation`], [`DomainError::Rci`],
/// [`DomainError::UnreadableAnswer`] and [`DomainError::InvalidResponse`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn read_listing(router: &RouterCtx, directory: &FilePath) -> Result<Listing> {
    let mut entries = read_all(router, directory).await?;
    let total = entries.len();
    entries.sort_by(|left, right| {
        (left.kind == EntryKind::File, &left.name)
            .cmp(&(right.kind == EntryKind::File, &right.name))
    });
    entries.truncate(MAX_LISTING_ROWS);
    Ok(Listing {
        directory: directory.clone(),
        entries,
        total,
    })
}

/// Reads the text of the file `file` (`more`), which needs [`VIEW_PERMISSION`] since a file can
/// hold anything.
///
/// The listing of its directory must show a file of at most [`MAX_VIEWABLE_BYTES`]; secrets of
/// configuration text are replaced and the text is cut at [`MAX_TEXT_BYTES`]. Nothing of it is
/// logged.
///
/// # Errors
///
/// Returns [`DomainError::PermissionDenied`] without [`VIEW_PERMISSION`] on the router,
/// [`DomainError::InvalidFilePath`] for a volume, [`DomainError::ItemAbsent`] for a file the
/// directory does not list, [`DomainError::FileKindMismatch`] for a directory,
/// [`DomainError::FileTooLarge`] above [`MAX_VIEWABLE_BYTES`], and the read errors of a
/// listing.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only; cancellation changes nothing on the router.
#[inline]
pub async fn read_file(
    router: &RouterCtx,
    router_name: &str,
    role: &Role,
    file: &FilePath,
) -> Result<FileText> {
    authorize(role, VIEW_PERMISSION, router_name)
        .map_err(|_error| DomainError::PermissionDenied)?;
    let parent = file.parent().ok_or(DomainError::InvalidFilePath)?;
    let entries = read_all(router, &parent).await?;
    let row = entries
        .iter()
        .find(|entry| entry.name == file.name())
        .ok_or(DomainError::ItemAbsent)?;
    if row.kind == EntryKind::Directory {
        return Err(DomainError::FileKindMismatch);
    }
    if row.size.is_some_and(|size| size > MAX_VIEWABLE_BYTES) {
        return Err(DomainError::FileTooLarge);
    }
    let body = json!({"filename": file.as_str()});
    drop(validate(router, "more", &body)?);
    let path = RciPath::from_segments(["more"]).map_err(|_error| DomainError::InvalidResponse)?;
    let answer = router.client.post(&path, &body).await?;
    let RciBody::Json(response) = &answer else {
        return Err(DomainError::InvalidResponse);
    };
    let raw = response
        .value
        .get("text")
        .and_then(Value::as_str)
        .ok_or(DomainError::InvalidResponse)?;
    let shown = redact_text(raw);
    let truncated = shown.len() > MAX_TEXT_BYTES;
    let cut = shown
        .char_indices()
        .map(|(index, _character)| index)
        .take_while(|index| *index <= MAX_TEXT_BYTES)
        .last()
        .unwrap_or(0);
    let text = shown
        .get(..if truncated { cut } else { shown.len() })
        .unwrap_or_default()
        .chars()
        .map(|character| {
            if character.is_control() && !matches!(character, '\n' | '\t') {
                '?'
            } else {
                character
            }
        })
        .collect();
    Ok(FileText {
        path: file.clone(),
        text,
        truncated,
    })
}
