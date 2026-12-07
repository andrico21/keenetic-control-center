//! Wireless access list commands.

use kcc_domain::wifi::{
    acl::{self, AclAddress},
    acl_plan::{acl_change_request, plan_acl_add, plan_acl_clear, plan_acl_remove, plan_acl_type},
};
use kcc_i18n::keys;

use super::{
    args_dom_acl::AclCommand,
    dom_wire::object,
    domains::Session,
    exit::{Exit, Failure, Outcome},
};

/// The client address `text`.
///
/// # Errors
///
/// Returns a validation failure for text that is not a client address.
fn address(text: &str) -> Outcome<AclAddress> {
    AclAddress::parse(text)
        .ok_or_else(|| Failure::message(Exit::Validation, keys::CLI_WIFI_ACL_ADDRESS_INVALID, &[]))
}

/// Runs a `wifi acl` command.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn acl(session: &Session<'_>, command: AclCommand) -> Outcome {
    let router = session.router();
    let (name, operation) = match command {
        AclCommand::List => return session.show(&acl::read(router).await?),
        AclCommand::Type { interface, mode } => {
            let name = object(&interface)?;
            let operation = plan_acl_type(router, &name, mode.acl_type()).await?;
            (name, operation)
        }
        AclCommand::Add {
            interface,
            address: text,
        } => {
            let name = object(&interface)?;
            let operation = plan_acl_add(router, &name, &address(&text)?).await?;
            (name, operation)
        }
        AclCommand::Remove {
            interface,
            address: text,
        } => {
            let name = object(&interface)?;
            let operation = plan_acl_remove(router, &name, &address(&text)?).await?;
            (name, operation)
        }
        AclCommand::Clear { interface } => {
            let name = object(&interface)?;
            let operation = plan_acl_clear(router, &name).await?;
            (name, operation)
        }
    };
    session
        .cli(&operation, acl_change_request(&name, &operation))
        .await
}
