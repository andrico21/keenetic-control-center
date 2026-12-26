//! Permission and confirmation for raw mutations, and the change set every mutation runs in.
//!
//! MCP has no operator session to keep a router's recovery timer alive, so it arms none.

use core::slice::from_ref;

use kcc_app::{permissions::Permission, workflow::ChangeSet};
use kcc_catalog::Risk;
use kcc_domain::configuration::SafetyNet;

use crate::{KccMcp, McpFailure, McpIdentity, RouterId, authorize_routers};

/// Checks a raw change of `risk` before router discovery: the server switch and
/// confirmation for management and destructive changes, then the change's permissions.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
pub(crate) fn authorize(
    server: &KccMcp,
    target: (&McpIdentity, &RouterId),
    confirmation: (Risk, bool),
) -> Result<(), McpFailure> {
    let (risk, confirm) = confirmation;
    server.require_destructive(
        if risk >= Risk::Management {
            Risk::Destructive
        } else {
            risk
        },
        confirm,
    )?;
    for permission in SafetyNet::required(Permission::RawRci, risk) {
        authorize_routers(target.0, permission, from_ref(target.1))?;
    }
    Ok(())
}

/// Runs `work` in a leased change set on `host` as `identity`.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: cancellation may leave a write applied.
pub(crate) async fn run<T, Work>(
    server: &KccMcp,
    (host, identity): (&RouterId, &McpIdentity),
    work: Work,
) -> Result<T, McpFailure>
where
    Work: AsyncFnOnce(&mut ChangeSet) -> Result<T, McpFailure>,
{
    let mut changes = server.begin_change(host, identity).await?;
    work(&mut changes).await
}
