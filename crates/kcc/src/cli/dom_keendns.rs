//! KeenDNS remote-access and transfer-code commands.

use kcc_app::permissions::Permission;
use kcc_catalog::Risk;
use kcc_domain::keendns::{
    self,
    access::{self, AccessMode},
    transfer,
};
use secrecy::ExposeSecret as _;
use serde_json::json;

use super::{
    args_dom_keendns::{AccessChoice, KeenDnsAccessCommand},
    change::Gate,
    context::Ctx,
    domains::Session,
    exit::Outcome,
};

/// The permissions a remote-access command needs: the transfer code is a write that shows
/// a credential, so it needs both.
pub(crate) const fn permissions(command: &KeenDnsAccessCommand) -> &'static [Permission] {
    match command {
        KeenDnsAccessCommand::Access => &[Permission::Read],
        KeenDnsAccessCommand::SetAccess { name: _, mode: _ }
        | KeenDnsAccessCommand::RemoveProxy { name: _ } => &[Permission::Write],
        KeenDnsAccessCommand::TransferCode => &[Permission::Write, Permission::RevealSecrets],
    }
}

/// Runs a remote-access command in `session`, opened with [`permissions`].
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn run(
    _ctx: &Ctx,
    session: &Session<'_>,
    command: KeenDnsAccessCommand,
) -> Outcome {
    let router = session.router();
    let operation = match command {
        KeenDnsAccessCommand::Access => {
            return session.show(&access::read_access(router).await?);
        }
        KeenDnsAccessCommand::SetAccess { name, mode } => {
            let wanted = match mode {
                AccessChoice::None => AccessMode::None,
                AccessChoice::Unrestricted => AccessMode::Unrestricted,
                AccessChoice::Password => AccessMode::PasswordProtected,
            };
            access::plan_access(router, &name, wanted).await?
        }
        KeenDnsAccessCommand::RemoveProxy { name } => {
            access::plan_entry_removal(router, &name).await?
        }
        KeenDnsAccessCommand::TransferCode => {
            let gate = Gate::new(Risk::Write, Permission::Write, false);
            return session
                .change(gate, async |changes, context| {
                    let issued = transfer::issue_transfer_code(changes, context).await?;
                    Ok(json!({"transfer_code": issued.secret().expose_secret()}))
                })
                .await;
        }
    };
    session
        .cli(&operation, keendns::change_request(&operation)?)
        .await
}
