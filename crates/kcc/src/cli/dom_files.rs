//! The file manager commands of `kcc storage`: listing, text, `mkdir`, `rmdir`, `erase`,
//! `copy` and the permission rows.
//!
//! Every path goes through the domain's parser first, so a traversal or a hostile name is
//! refused before the router is contacted; `erase` and `copy` are destructive and take the
//! `Destructive` permission like `eject`.

use kcc_app::permissions::Permission;
use kcc_domain::storage::{
    self,
    access::{self, AccessMode},
    file_plan, files,
    path::FilePath,
};

use super::{args_domains_net::AccessModeArg, context::Ctx, domains::Session, exit::Outcome};

/// The mode a command line names.
const fn mode(argument: AccessModeArg) -> AccessMode {
    match argument {
        AccessModeArg::Forbidden => AccessMode::Forbidden,
        AccessModeArg::Inherited => AccessMode::Inherited,
        AccessModeArg::Read => AccessMode::Read,
        AccessModeArg::ReadWrite => AccessMode::ReadWrite,
        AccessModeArg::Write => AccessMode::Write,
    }
}

/// `kcc storage files <path>`: the listing of a directory.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: reads only.
pub(crate) async fn list(ctx: &Ctx, raw: &str) -> Outcome {
    let folder = FilePath::parse(raw)?;
    let session = Session::open(ctx, Permission::Read).await?;
    session.show(&files::read_listing(session.router(), &folder).await?)
}

/// `kcc storage view <path>`: the text of a file, which needs [`files::VIEW_PERMISSION`].
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: reads only.
pub(crate) async fn view(ctx: &Ctx, raw: &str) -> Outcome {
    let file = FilePath::parse(raw)?;
    let session = Session::open(ctx, files::VIEW_PERMISSION).await?;
    let who = session.target();
    let text = files::read_file(session.router(), who.id(), who.role(), &file).await?;
    session.show(&text)
}

/// `kcc storage access`: the permission rows.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: reads only.
pub(crate) async fn rows(ctx: &Ctx) -> Outcome {
    let session = Session::open(ctx, Permission::Read).await?;
    session.show(&access::read_access(session.router()).await?)
}

/// `kcc storage mkdir <path>`.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn mkdir(ctx: &Ctx, raw: &str) -> Outcome {
    let folder = FilePath::parse(raw)?;
    let session = Session::open(ctx, Permission::Write).await?;
    let who = session.target();
    let operation = file_plan::plan_mkdir(session.router(), who.id(), who.role(), &folder).await?;
    change(&session, &operation).await
}

/// `kcc storage rmdir <path>`: removes an empty directory.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn rmdir(ctx: &Ctx, raw: &str) -> Outcome {
    let folder = FilePath::parse(raw)?;
    let session = Session::open(ctx, Permission::Write).await?;
    let who = session.target();
    let operation =
        file_plan::plan_remove_directory(session.router(), who.id(), who.role(), &folder).await?;
    change(&session, &operation).await
}

/// `kcc storage erase <path>`: erases a file.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn erase(ctx: &Ctx, raw: &str) -> Outcome {
    let file = FilePath::parse(raw)?;
    let session = Session::open(ctx, Permission::Destructive).await?;
    let who = session.target();
    let operation =
        file_plan::plan_erase(session.router(), who.id(), who.role(), &file, true).await?;
    change(&session, &operation).await
}

/// `kcc storage copy <source> <destination>`.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn copy(ctx: &Ctx, raw: (&str, &str)) -> Outcome {
    let (from, to) = (FilePath::parse(raw.0)?, FilePath::parse(raw.1)?);
    let session = Session::open(ctx, Permission::Destructive).await?;
    let who = session.target();
    let operation =
        file_plan::plan_copy(session.router(), who.id(), who.role(), (&from, &to), true).await?;
    change(&session, &operation).await
}

/// `kcc storage access-set <directory> <user> <mode>`.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn access_set(
    ctx: &Ctx,
    (raw, user): (&str, &str),
    chosen: AccessModeArg,
) -> Outcome {
    let folder = FilePath::parse(raw)?;
    let session = Session::open(ctx, Permission::Write).await?;
    let who = session.target();
    let operation = access::plan_access_set(
        session.router(),
        who.id(),
        who.role(),
        (&folder, user),
        mode(chosen),
    )
    .await?;
    change(&session, &operation).await
}

/// `kcc storage access-remove <directory> <user>`.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn access_remove(ctx: &Ctx, (raw, user): (&str, &str)) -> Outcome {
    let folder = FilePath::parse(raw)?;
    let session = Session::open(ctx, Permission::Write).await?;
    let who = session.target();
    let operation =
        access::plan_access_remove(session.router(), who.id(), who.role(), (&folder, user)).await?;
    change(&session, &operation).await
}

/// Sends the planned file manager change through the protected workflow.
///
/// # Errors
///
/// Returns the policy refusal, a missing confirmation or the workflow failure.
// NOT cancel-safe: the change may apply before cancellation.
async fn change(session: &Session<'_>, operation: &kcc_domain::ChangeOp) -> Outcome {
    session
        .cli(operation, storage::change_request(operation)?)
        .await
}
