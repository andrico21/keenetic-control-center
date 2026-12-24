//! `user delete`: removing a Web UI account under the Web user page's rules.

use kcc_app::accounts::AccountChange;
use kcc_i18n::keys;
use serde_json::json;

use super::{
    accounts::refused_grant,
    context::{Ctx, Services},
    exit::{Exit, Failure, Outcome},
    mcp_connections::confirm,
};

/// Deletes a Web UI account, as the Web user page does: another account whose role the actor
/// dominates, confirmed by its name; the last enabled administrator is refused.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: the deletion writes local state.
pub(super) async fn delete(ctx: &Ctx, services: &Services, username: &str) -> Outcome {
    let accounts = ctx.accounts(services);
    let Some(target) = accounts
        .list()?
        .into_iter()
        .find(|account| account.username == username)
    else {
        return Err(Failure::message(
            Exit::Usage,
            keys::CLI_NOT_FOUND,
            &[("name", username)],
        ));
    };
    let params = json!({ "username": username, "role": target.role });
    let own_account = ctx.principal().account_name() == username;
    if own_account || !ctx.manages(&target.role)? {
        return Err(refused_grant(ctx, services, "cli.user_delete", params).await);
    }
    confirm(ctx, services, username).await?;
    drop(accounts.administer(username, &AccountChange::Delete)?);
    ctx.audit(services, "cli.user_delete", None, params, "success")
        .await;
    let out = ctx.out();
    out.emit(
        &json!({ "username": username, "deleted": true }),
        &out.tr(keys::CLI_DELETED, &[("name", username)]),
    )
}
