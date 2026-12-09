//! KeenDNS remote-access and transfer-code commands.

use kcc_app::{permissions::Permission, workflow::WorkflowError};
use kcc_catalog::Risk;
use kcc_domain::keendns::{
    self,
    access::{
        self, AccessMode,
        apply::{AccessError, apply_access},
    },
    transfer,
};
use kcc_i18n::keys;
use secrecy::ExposeSecret as _;
use serde_json::{Value, json};

use super::{
    args_dom_keendns::{AccessChoice, KeenDnsAccessCommand},
    change::{Gate, applied, run_headlined},
    context::Ctx,
    domains::Session,
    exit::{Failure, Outcome},
};

/// The failure of an access change of the entry `name`: the error that stopped it, under its
/// exit code, and what it left on the router.
fn access_failure(name: &str, error: AccessError) -> Failure {
    let left = error.left();
    let failure = Failure::from(WorkflowError::from(error));
    match left {
        Some(key) => Failure::message(failure.exit(), key, &[("name", name)]),
        None => failure,
    }
}

/// The permissions a remote-access command needs.
///
/// The transfer code is a write that shows a credential, so it needs both, and it asks first
/// (`--yes`): what `ndns get-update` does beyond issuing a code has not been seen on a router.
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
    ctx: &Ctx,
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
            let operation = access::plan_access(router, &name, wanted).await?;
            return session
                .change(Gate::of(&operation), async |changes, context| {
                    let result = apply_access(changes, context, &name, wanted)
                        .await
                        .map_err(|error| access_failure(&name, error))?;
                    Ok(applied(result.unsaved))
                })
                .await;
        }
        KeenDnsAccessCommand::RemoveProxy { name } => {
            access::plan_entry_removal(router, &name).await?
        }
        KeenDnsAccessCommand::TransferCode => {
            let gate = Gate::new(Risk::Write, Permission::Write, true);
            let (document, headline) = run_headlined(
                ctx,
                session.services(),
                session.target(),
                gate,
                async |changes, context| {
                    let issued = transfer::issue_transfer_code(changes, context).await?;
                    Ok(json!({"transfer_code": issued.secret().expose_secret()}))
                },
            )
            .await?;
            let out = ctx.out();
            let shown = document
                .get("transfer_code")
                .and_then(Value::as_str)
                .map_or_else(String::new, |code| {
                    out.tr(keys::CLI_KEENDNS_TRANSFER_CODE, &[("value", code)])
                });
            return out.emit(&document, &format!("{}\n{shown}", out.tr(headline, &[])));
        }
    };
    session
        .cli(&operation, keendns::change_request(&operation)?)
        .await
}
