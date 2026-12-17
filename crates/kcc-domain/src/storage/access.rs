//! File permissions (`access <directory> <user> <mode>`): who may read or write which
//! directory of the router's shares.
//!
//! Assumed (the capture skipped the read of this node): `show rc access` is a list of rows
//! `{"directory","user","mode"}`.

use kcc_app::{
    permissions::{Permission, Role},
    workflow::{CliChangeRequest, CliCommand as ValidatedCli, VerificationSpec},
};
use kcc_catalog::Risk;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    file_plan::admit,
    files::{EntryKind, read_all},
    path::FilePath,
};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx, decode, planning::validate, rc_nodes, router_users,
    verification::config_spec,
};

/// The most neighbour rows a read-back checks beside the changed one.
const NEIGHBOURS: usize = 64;

/// What a user may do in a directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the public name is the vocabulary the Web, MCP and CLI front ends use"
)]
pub enum AccessMode {
    /// No access.
    Forbidden,
    /// The access of the directory above.
    Inherited,
    /// Read only.
    Read,
    /// Read and write.
    ReadWrite,
    /// Write only.
    Write,
}

impl AccessMode {
    /// The word the router uses.
    #[inline]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Forbidden => "forbidden",
            Self::Inherited => "inherited",
            Self::Read => "read",
            Self::ReadWrite => "read/write",
            Self::Write => "write",
        }
    }

    /// The mode `text` names, ignoring case as the catalog does.
    #[inline]
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        [
            Self::Forbidden,
            Self::Inherited,
            Self::Read,
            Self::ReadWrite,
            Self::Write,
        ]
        .into_iter()
        .find(|mode| mode.word().eq_ignore_ascii_case(text))
    }
}

/// One permission row the router keeps.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the row is named after the permission table it belongs to"
)]
pub struct AccessRow {
    /// The directory.
    pub directory: String,
    /// The router user.
    pub user: String,
    /// The mode word.
    pub mode: String,
}

/// The rows of the answer's `access` node.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Projection {
    /// The rows.
    access: Vec<AccessRow>,
}

/// Reads the permission rows; a router without any lacks the node.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch.
#[expect(
    clippy::module_name_repetitions,
    reason = "the read is named after the permission table it returns, like the reads of the other domain modules"
)]
#[inline]
pub async fn read_access(router: &RouterCtx) -> Result<Vec<AccessRow>> {
    let nodes = rc_nodes::read(router, &[("access", json!({}))]).await?;
    let Some(Some(found)) = nodes.into_iter().next() else {
        return Ok(Vec::new());
    };
    let projection: Projection = decode::value(
        router.client.log_id(),
        "show rc access",
        &json!({"access": found}),
    )?;
    Ok(projection.access)
}

/// The spec that the running configuration holds the row `directory user mode`, or, with no
/// mode, holds no row of this directory and user.
///
/// The configuration text is read, so a removed sole row (the node leaves with it) is no
/// failure of the read.
fn row_spec(directory: &str, user: &str, mode: Option<&str>) -> VerificationSpec {
    let mut words = vec![json!("access"), json!(directory), json!(user)];
    words.extend(mode.map(|word| json!(word)));
    config_spec(words, 3, mode.is_some())
}

/// The specs that every row of `rows` stays, but the row of `directory` and `user`.
fn neighbours<'rows>(
    rows: &'rows [AccessRow],
    (directory, user): (&'rows str, &'rows str),
) -> impl Iterator<Item = VerificationSpec> + 'rows {
    rows.iter()
        .filter(move |row| !(row.directory == directory && row.user == user))
        .take(NEIGHBOURS)
        .map(|row| row_spec(&row.directory, &row.user, Some(&row.mode)))
}

/// Plans `access <directory> <user> <mode>`: the directory is one the router lists, the user
/// one it keeps. The read-back is the exact row, and every other row stays.
///
/// # Errors
///
/// Returns [`DomainError::PermissionDenied`], [`DomainError::ItemAbsent`] for a directory
/// or a user the router does not list with this spelling, [`DomainError::FileKindMismatch`]
/// for a file, [`DomainError::Validation`], and the read errors of a listing.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
#[inline]
pub async fn plan_access_set(
    router: &RouterCtx,
    router_name: &str,
    role: &Role,
    (directory, user): (&FilePath, &str),
    mode: AccessMode,
) -> Result<ChangeOp> {
    admit(router_name, role, Permission::Write)?;
    listed_directory(router, directory).await?;
    let users = router_users::read_users(router).await?;
    let name = users
        .iter()
        .any(|known| known.name.as_deref() == Some(user))
        .then_some(user)
        .ok_or(DomainError::ItemAbsent)?;
    let rows = read_access(router).await?;
    let request = validate(
        router,
        "access",
        &json!({"directory": directory.as_str(), "user": name, "mode": mode.word()}),
    )?;
    let mut verify = vec![row_spec(directory.as_str(), name, Some(mode.word()))];
    verify.extend(neighbours(&rows, (directory.as_str(), name)));
    Ok(ChangeOp::new(
        vec![request],
        verify,
        Risk::Write,
        Permission::Write,
        false,
    ))
}

/// Plans `no access <directory> <user>` for a row the router keeps with exactly this
/// spelling, the undo of [`plan_access_set`]; the other rows stay.
///
/// # Errors
///
/// Returns [`DomainError::PermissionDenied`], [`DomainError::ItemAbsent`] when no row has
/// this directory and user, [`DomainError::Validation`], and the read errors of the rows.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
#[inline]
pub async fn plan_access_remove(
    router: &RouterCtx,
    router_name: &str,
    role: &Role,
    (directory, user): (&FilePath, &str),
) -> Result<ChangeOp> {
    admit(router_name, role, Permission::Write)?;
    let rows = read_access(router).await?;
    let row = rows
        .iter()
        .find(|row| row.directory == directory.as_str() && row.user == user)
        .ok_or(DomainError::ItemAbsent)?;
    let request = validate(
        router,
        "access",
        &json!({"directory": row.directory, "user": row.user, "no": true}),
    )?;
    let mut verify = vec![row_spec(&row.directory, &row.user, None)];
    verify.extend(neighbours(&rows, (&row.directory, &row.user)));
    Ok(ChangeOp::new(
        vec![request],
        verify,
        Risk::Write,
        Permission::Write,
        false,
    ))
}

/// Requires that the router lists `directory` as a directory with this spelling.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] for a name its parent does not list,
/// [`DomainError::FileKindMismatch`] for a file, and the read errors of a listing.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn listed_directory(router: &RouterCtx, directory: &FilePath) -> Result<()> {
    let Some(parent) = directory.parent() else {
        drop(read_all(router, directory).await?);
        return Ok(());
    };
    let entries = read_all(router, &parent).await?;
    match entries.iter().find(|entry| entry.name == directory.name()) {
        Some(entry) if entry.kind == EntryKind::Directory => Ok(()),
        Some(_) => Err(DomainError::FileKindMismatch),
        None => Err(DomainError::ItemAbsent),
    }
}

/// Converts an access plan into a protected workflow request.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when the plan does not have the expected shape.
#[inline]
pub fn change_request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    let request = operation
        .requests
        .first()
        .ok_or(DomainError::InvalidResponse)?;
    let argument = |name: &str| {
        request
            .value()
            .get(name)
            .and_then(Value::as_str)
            .ok_or(DomainError::InvalidResponse)
    };
    let (directory, user) = (argument("directory")?, argument("user")?);
    let line = if request.value().get("no") == Some(&Value::Bool(true)) {
        format!("no access {directory} {user}")
    } else {
        format!("access {directory} {user} {}", argument("mode")?)
    };
    Ok(CliChangeRequest::new(
        vec![ValidatedCli::new(line, request.clone())?],
        operation.verify.clone(),
        operation.permission,
        json!({"operation": "access", "directory": directory, "user": user}),
    ))
}
