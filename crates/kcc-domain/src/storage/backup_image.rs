//! Creating the router's configuration backup image on user storage.
//!
//! `copy flash:/backup <destination>` writes the device's configuration and operating system,
//! encrypted with the backup password, to a file. The plan needs a backup password (the status
//! says so), a destination on user storage whose directory the router lists and which names no
//! existing entry, and reads the new file back from that directory's listing. Creating an image
//! changes nothing on the router, so it needs `Write` and no confirmation; restoring one is not
//! offered here.

use kcc_app::{
    permissions::{Permission, Role},
    workflow::CliChangeRequest,
};
use kcc_catalog::{Risk, ValidationIssue};
use serde_json::json;

use super::{
    file_plan::{self, Held, admit, beside, held, listed_row},
    files::EntryKind,
    path::FilePath,
    system_files::require_user_storage,
};
use crate::{ChangeOp, DomainError, Result, RouterCtx, planning::validate, system::backup};

/// The router's name for the backup image source.
const SOURCE: &str = "flash:/backup";

/// Plans writing the backup image to `destination`.
///
/// # Errors
///
/// Returns [`DomainError::PermissionDenied`], [`DomainError::BackupPasswordRequired`] when the
/// router holds no backup password, [`DomainError::SystemFile`] for a destination outside user
/// storage, [`DomainError::InvalidFilePath`] for a volume root, [`DomainError::ItemExists`] for
/// a destination the directory lists (exactly or by case), [`DomainError::FileKindMismatch`]
/// for a listed directory, [`DomainError::Validation`], and the read errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
#[inline]
pub async fn plan(
    router: &RouterCtx,
    router_name: &str,
    role: &Role,
    destination: &FilePath,
) -> Result<ChangeOp> {
    admit(router_name, role, Permission::Write)?;
    let status = backup::read(router)
        .await?
        .ok_or_else(|| DomainError::Validation {
            issues: vec![ValidationIssue::UnknownPath {
                path: "show system backup status".to_owned(),
            }],
        })?;
    if status.password_set != Some(true) {
        return Err(DomainError::BackupPasswordRequired);
    }
    require_user_storage(router, destination).await?;
    let (parent, entries) = beside(router, destination).await?;
    match held(&entries, destination.name()) {
        Held::Exactly(entry) if entry.kind == EntryKind::Directory => {
            return Err(DomainError::FileKindMismatch);
        }
        Held::Exactly(_) | Held::ByCase => return Err(DomainError::ItemExists),
        Held::Free => {}
    }
    let request = validate(
        router,
        "copy",
        &json!({"source": SOURCE, "destination": destination.as_str()}),
    )?;
    Ok(ChangeOp::new(
        vec![request],
        vec![listed_row(
            &parent,
            json!({"name": destination.name(), "type": "file"}),
        )],
        Risk::Write,
        Permission::Write,
        false,
    ))
}

/// The protected request that sends the image plan's `copy` line.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when the plan does not have the expected shape.
#[inline]
pub fn change_request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    file_plan::change_request(operation)
}
