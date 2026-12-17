//! The file manager reads of `kcc_system_read`.
//!
//! They are `storage_files` (a directory's listing), `storage_file` (the redacted, bounded text
//! of a file) and `storage_access` (the permission rows). Every path goes through the domain's
//! path parser before any request is sent.

use kcc_app::permissions::Permission;
use kcc_domain::storage::{access, files, path::FilePath};
use serde_json::Value;

use super::read::{ReadInput, json};
use crate::{KccMcp, McpFailure};

/// The file manager read operations.
pub(super) const OPS: [&str; 3] = ["storage_files", "storage_file", "storage_access"];

/// Runs one file manager read; the text of a file needs [`files::VIEW_PERMISSION`], the rest `Read`.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it only reads router state, but it may sign in first, and a sign-in dropped
// mid-way can leave an orphaned router session.
pub(super) async fn read(server: &KccMcp, input: &ReadInput) -> Result<Value, McpFailure> {
    let permission = if input.op() == "storage_file" {
        files::VIEW_PERMISSION
    } else {
        Permission::Read
    };
    let (identity, host) = server.authorize_host(permission, input.host().to_owned())?;
    let ctx = server.router_ctx(&host).await?;
    if input.op() == "storage_access" {
        return json(access::read_access(&ctx).await);
    }
    let path = FilePath::parse(input.name_text().ok_or(McpFailure::InvalidArguments)?)
        .map_err(|_error| McpFailure::InvalidArguments)?;
    if input.op() == "storage_file" {
        json(files::read_file(&ctx, host.as_str(), &identity.role, &path).await)
    } else {
        json(files::read_listing(&ctx, &path).await)
    }
}
