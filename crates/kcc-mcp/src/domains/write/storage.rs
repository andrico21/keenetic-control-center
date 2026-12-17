//! `kcc_storage_write`: eject and initialize a medium, and the file manager (`mkdir`,
//! `rmdir`, `erase`, `copy` and the permission rows).
//!
//! Every path goes through the domain's path parser, which refuses a traversal or a hostile
//! name before anything is planned; `erase` and `copy` are destructive and need `confirm`.

use kcc_domain::{
    ChangeOp, DomainError, entware, storage,
    storage::{
        access::{self, AccessMode},
        file_plan,
        path::FilePath,
    },
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use super::common::{Opened, apply_cli, check_op, open, text};
use crate::{
    KccMcp, McpFailure,
    domains::table::Area,
    support::{errors::map_domain, route::parse},
};

/// Storage write operations.
pub(super) const STORAGE_OPS: &[&str] = &[
    "eject",
    "initialize",
    "mkdir",
    "rmdir",
    "erase",
    "copy",
    "access_set",
    "access_remove",
];

/// Arguments of `kcc_storage_write`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct StorageInput {
    /// Router profile id.
    host: String,
    /// Write operation.
    op: String,
    /// Confirms a destructive operation.
    #[serde(default)]
    confirm: bool,
    /// Media to eject or initialize, or the path (`Media0:/dir/name`) of the file or
    /// directory a file manager operation acts on: the source of `copy`.
    #[serde(default)]
    name: Option<String>,
    /// The path `copy` writes to; a file there is replaced.
    #[serde(default)]
    destination: Option<String>,
    /// The router user of `access_set` and `access_remove`; `name` is the directory.
    #[serde(default)]
    user: Option<String>,
    /// The mode of `access_set`: `forbidden`, `inherited`, `read`, `read/write` or `write`.
    #[serde(default)]
    mode: Option<String>,
    /// Acknowledges that the medium is the drive Entware runs from; without it that drive
    /// is refused.
    #[serde(default)]
    acknowledge_entware_drive: bool,
}

/// A required path.
///
/// # Errors
///
/// Returns [`McpFailure::InvalidArguments`] for a missing or unsafe path.
fn path(value: Option<&str>) -> Result<FilePath, McpFailure> {
    FilePath::parse(value.ok_or(McpFailure::InvalidArguments)?)
        .map_err(|_error| McpFailure::InvalidArguments)
}

/// Plans the storage eject or initialize (`media <name> initialize ext4`), each
/// destructive and confirmed; the drive Entware runs from needs its acknowledgement.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn plan_media(
    opened: &Opened,
    input: &StorageInput,
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    let (identity, router, ctx) = opened;
    let name = text(input.name.as_deref())?;
    let entware_media = entware::configured_media(ctx).await.map_err(map_domain)?;
    let plan = if input.op == "initialize" {
        storage::plan_initialize
    } else {
        storage::plan_eject
    };
    Ok(plan(
        ctx,
        router.as_str(),
        &identity.role,
        name,
        input.confirm,
        entware_media.as_deref(),
        input.acknowledge_entware_drive,
    ))
}

/// Plans one file manager change.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn plan_files(
    opened: &Opened,
    input: &StorageInput,
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    let (identity, router, ctx) = opened;
    let (name, role) = (router.as_str(), &identity.role);
    let target = path(input.name.as_deref())?;
    Ok(match input.op.as_str() {
        "mkdir" => file_plan::plan_mkdir(ctx, name, role, &target).await,
        "rmdir" => file_plan::plan_remove_directory(ctx, name, role, &target).await,
        "erase" => file_plan::plan_erase(ctx, name, role, &target, input.confirm).await,
        "copy" => {
            let destination = path(input.destination.as_deref())?;
            file_plan::plan_copy(ctx, name, role, (&target, &destination), input.confirm).await
        }
        "access_remove" => {
            let user = text(input.user.as_deref())?;
            access::plan_access_remove(ctx, name, role, (&target, user)).await
        }
        _ => {
            let user = text(input.user.as_deref())?;
            let mode = AccessMode::parse(text(input.mode.as_deref())?)
                .ok_or(McpFailure::InvalidArguments)?;
            access::plan_access_set(ctx, name, role, (&target, user), mode).await
        }
    })
}

/// Runs one storage write.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it sends the planned change through `apply_cli`; dropped mid-way, the change may
// be applied before its read-back or timer cleanup.
pub(super) async fn write_storage(server: &KccMcp, arguments: Value) -> Result<Value, McpFailure> {
    let input: StorageInput = parse(arguments)?;
    check_op(STORAGE_OPS, &input.op)?;
    let opened = open(
        server,
        Area::Storage,
        (input.host.clone(), &input.op, input.confirm),
    )
    .await?;
    let planned = if matches!(input.op.as_str(), "eject" | "initialize") {
        plan_media(&opened, &input).await?
    } else {
        plan_files(&opened, &input).await?
    };
    apply_cli(
        server,
        &opened,
        (planned, input.confirm, storage::change_request),
    )
    .await
}
