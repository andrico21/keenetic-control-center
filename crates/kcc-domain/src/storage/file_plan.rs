//! Planning the file manager changes: `mkdir`, `erase` (a file, or an empty directory) and
//! `copy`, each read back from the listing of the directory that holds the item.
//!
//! The role's permission and the confirmation come first, then the paths are matched against
//! the router's own listing with its exact spelling: the item an operation names must be
//! listed (a removal) or must not be (an addition), and a name that differs from a listed
//! one only by case is refused, since a case-blind file system would take it for that one.

use kcc_app::{
    permissions::{Permission, Role},
    registry::authorize,
    workflow::{CliChangeRequest, CliCommand as ValidatedCli, VerificationSpec},
};
use kcc_catalog::Risk;
use serde_json::{Value, json};

use super::{
    files::{EntryKind, FileEntry, read_all},
    path::FilePath,
    system_files::require_user_storage,
};
use crate::{ChangeOp, DomainError, Result, RouterCtx, planning::validate};

/// How the entries of a directory hold a name.
pub(super) enum Held<'entries> {
    /// An entry with exactly this name.
    Exactly(&'entries FileEntry),
    /// An entry whose name differs only by case.
    ByCase,
    /// No entry of this name.
    Free,
}

/// How `entries` hold `name`.
pub(super) fn held<'entries>(entries: &'entries [FileEntry], name: &str) -> Held<'entries> {
    entries
        .iter()
        .find(|entry| entry.name == name)
        .map(Held::Exactly)
        .or_else(|| {
            entries
                .iter()
                .any(|entry| entry.name.eq_ignore_ascii_case(name))
                .then_some(Held::ByCase)
        })
        .unwrap_or(Held::Free)
}

/// The listing a spec reads: the directory `directory`, its rows under `entry`.
fn listing(directory: &FilePath) -> Vec<String> {
    vec!["ls".to_owned(), directory.as_str().to_owned()]
}

/// The spec that `directory` lists a row holding `row`.
pub(super) fn listed_row(directory: &FilePath, row: Value) -> VerificationSpec {
    VerificationSpec::holding(listing(directory), "/entry".to_owned(), row)
}

/// The spec that `directory` lists no row named `name`; an empty directory has no `entry`.
fn gone(directory: &FilePath, name: &str) -> VerificationSpec {
    VerificationSpec::lacking(
        listing(directory),
        "/entry".to_owned(),
        json!({"name": name}),
    )
    .keyed(vec!["name".to_owned()])
}

/// Requires `permission` on the router.
///
/// # Errors
///
/// Returns [`DomainError::PermissionDenied`].
pub(super) fn admit(router_name: &str, role: &Role, permission: Permission) -> Result<()> {
    authorize(role, permission, router_name).map_err(|_error| DomainError::PermissionDenied)
}

/// Requires `permission` on the router and the confirmation of a destructive change.
///
/// # Errors
///
/// Returns [`DomainError::PermissionDenied`] or [`DomainError::ConfirmationRequired`].
fn admit_destructive(router_name: &str, role: &Role, confirmed: bool) -> Result<()> {
    admit(router_name, role, Permission::Destructive)?;
    if confirmed {
        Ok(())
    } else {
        Err(DomainError::ConfirmationRequired)
    }
}

/// The parent of `path` and its listing.
///
/// # Errors
///
/// Returns [`DomainError::InvalidFilePath`] for a volume root, and the read errors of
/// [`read_all`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request.
pub(super) async fn beside(
    router: &RouterCtx,
    path: &FilePath,
) -> Result<(FilePath, Vec<FileEntry>)> {
    let parent = path.parent().ok_or(DomainError::InvalidFilePath)?;
    let entries = read_all(router, &parent).await?;
    Ok((parent, entries))
}

/// Plans `mkdir <directory>` below a directory the router lists, for a name it does not list.
///
/// # Errors
///
/// Returns [`DomainError::PermissionDenied`], [`DomainError::InvalidFilePath`] for a
/// volume root, [`DomainError::ItemExists`] when the directory lists the name (or one that
/// differs by case), [`DomainError::Validation`] when the catalog refuses the request, and
/// the read errors of a listing.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
#[inline]
pub async fn plan_mkdir(
    router: &RouterCtx,
    router_name: &str,
    role: &Role,
    directory: &FilePath,
) -> Result<ChangeOp> {
    admit(router_name, role, Permission::Write)?;
    let (parent, entries) = beside(router, directory).await?;
    if !matches!(held(&entries, directory.name()), Held::Free) {
        return Err(DomainError::ItemExists);
    }
    let request = validate(router, "mkdir", &json!({"directory": directory.as_str()}))?;
    Ok(ChangeOp::new(
        vec![request],
        vec![listed_row(
            &parent,
            json!({"name": directory.name(), "type": "directory"}),
        )],
        Risk::Write,
        Permission::Write,
        false,
    ))
}

/// Plans the removal of the empty directory `directory` (`erase`), the undo of
/// [`plan_mkdir`], with the same permission.
///
/// # Errors
///
/// Returns [`DomainError::PermissionDenied`], [`DomainError::SystemFile`] (see
/// [`super::system_files`]), [`DomainError::InvalidFilePath`] for a
/// volume root, [`DomainError::ItemAbsent`] when the parent does not list the exact name,
/// [`DomainError::FileKindMismatch`] for a file, [`DomainError::DirectoryNotEmpty`] when it
/// lists a row, [`DomainError::Validation`], and the read errors of a listing.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
#[inline]
pub async fn plan_remove_directory(
    router: &RouterCtx,
    router_name: &str,
    role: &Role,
    directory: &FilePath,
) -> Result<ChangeOp> {
    admit(router_name, role, Permission::Write)?;
    require_user_storage(router, directory).await?;
    let (parent, entries) = beside(router, directory).await?;
    match held(&entries, directory.name()) {
        Held::Exactly(entry) if entry.kind == EntryKind::Directory => {}
        Held::Exactly(_) => return Err(DomainError::FileKindMismatch),
        Held::ByCase | Held::Free => return Err(DomainError::ItemAbsent),
    }
    if !read_all(router, directory).await?.is_empty() {
        return Err(DomainError::DirectoryNotEmpty);
    }
    let request = validate(router, "erase", &json!({"filename": directory.as_str()}))?;
    Ok(ChangeOp::new(
        vec![request],
        vec![gone(&parent, directory.name())],
        Risk::Write,
        Permission::Write,
        false,
    ))
}

/// Plans the confirmed, destructive `erase <file>` of a file the router lists with exactly
/// this name.
///
/// # Errors
///
/// Returns [`DomainError::PermissionDenied`], [`DomainError::ConfirmationRequired`],
/// [`DomainError::SystemFile`] (see [`super::system_files`]),
/// [`DomainError::InvalidFilePath`] for a volume root, [`DomainError::ItemAbsent`] when the
/// parent does not list the exact name, [`DomainError::FileKindMismatch`] for a directory,
/// [`DomainError::Validation`], and the read errors of a listing.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
#[inline]
pub async fn plan_erase(
    router: &RouterCtx,
    router_name: &str,
    role: &Role,
    file: &FilePath,
    confirmed: bool,
) -> Result<ChangeOp> {
    admit_destructive(router_name, role, confirmed)?;
    require_user_storage(router, file).await?;
    let (parent, entries) = beside(router, file).await?;
    match held(&entries, file.name()) {
        Held::Exactly(entry) if entry.kind == EntryKind::File => {}
        Held::Exactly(_) => return Err(DomainError::FileKindMismatch),
        Held::ByCase | Held::Free => return Err(DomainError::ItemAbsent),
    }
    let request = validate(router, "erase", &json!({"filename": file.as_str()}))?;
    Ok(ChangeOp::new(
        vec![request],
        vec![gone(&parent, file.name())],
        Risk::Destructive,
        Permission::Destructive,
        false,
    ))
}

/// Plans the confirmed, destructive `copy <source> <destination>`.
///
/// The source is a file the router lists, the destination's directory is listed, and the
/// destination is a name it does not list: a listed destination is refused, since a listing
/// cannot tell a replaced file from one of the same size that was not replaced (erase it first,
/// which is read back).
///
/// The read-back is the destination row of the listing: a file with the source's size.
///
/// # Errors
///
/// Returns [`DomainError::PermissionDenied`], [`DomainError::ConfirmationRequired`],
/// [`DomainError::SystemFile`] for either side (see [`super::system_files`]),
/// [`DomainError::InvalidFilePath`] for a volume root, [`DomainError::ItemAbsent`] when the
/// source is not listed, [`DomainError::FileKindMismatch`] for a directory on either side,
/// [`DomainError::ItemExists`] for the source itself or a destination the directory lists
/// (exactly or by case), [`DomainError::Validation`], and the read errors of a listing.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
#[inline]
pub async fn plan_copy(
    router: &RouterCtx,
    router_name: &str,
    role: &Role,
    (source, destination): (&FilePath, &FilePath),
    confirmed: bool,
) -> Result<ChangeOp> {
    admit_destructive(router_name, role, confirmed)?;
    require_user_storage(router, source).await?;
    require_user_storage(router, destination).await?;
    let (source_parent, source_entries) = beside(router, source).await?;
    let size = match held(&source_entries, source.name()) {
        Held::Exactly(entry) if entry.kind == EntryKind::File => entry.size,
        Held::Exactly(_) => return Err(DomainError::FileKindMismatch),
        Held::ByCase | Held::Free => return Err(DomainError::ItemAbsent),
    };
    let (target_parent, target_entries) = beside(router, destination).await?;
    if source_parent == target_parent && source.name().eq_ignore_ascii_case(destination.name()) {
        return Err(DomainError::ItemExists);
    }
    match held(&target_entries, destination.name()) {
        Held::Exactly(entry) if entry.kind == EntryKind::Directory => {
            return Err(DomainError::FileKindMismatch);
        }
        Held::Exactly(_) | Held::ByCase => return Err(DomainError::ItemExists),
        Held::Free => {}
    }
    let request = validate(
        router,
        "copy",
        &json!({"source": source.as_str(), "destination": destination.as_str()}),
    )?;
    let row = size.map_or_else(
        || json!({"name": destination.name(), "type": "file"}),
        |bytes| json!({"name": destination.name(), "type": "file", "size": bytes}),
    );
    Ok(ChangeOp::new(
        vec![request],
        vec![listed_row(&target_parent, row)],
        Risk::Destructive,
        Permission::Destructive,
        false,
    ))
}

/// Converts a file manager plan into a protected workflow request.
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
    let line = match request.path.as_str() {
        "mkdir" => format!("mkdir {}", argument("directory")?),
        "erase" => format!("erase {}", argument("filename")?),
        "copy" => format!("copy {} {}", argument("source")?, argument("destination")?),
        _ => return Err(DomainError::InvalidResponse),
    };
    Ok(CliChangeRequest::new(
        vec![ValidatedCli::new(line, request.clone())?],
        operation.verify.clone(),
        operation.permission,
        json!({"operation": request.path}),
    ))
}
