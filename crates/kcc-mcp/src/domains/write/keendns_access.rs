//! Changing the remote-access mode of a published entry: two changes, and what is left when
//! one fails.

use kcc_app::workflow::WorkflowError;
use kcc_domain::keendns::access::{
    self, AccessMode,
    apply::{AccessError, apply_access},
};
use serde_json::Value;

use super::common::{Opened, applied, apply};
use crate::{
    KccMcp, McpFailure,
    support::errors::{map_domain, map_workflow},
};

/// The failure of an access change of the entry `name`: the error that stopped it, and what it
/// left on the router.
fn access_failure(name: &str, error: AccessError) -> McpFailure {
    let left = error.left();
    let cause = map_workflow(WorkflowError::from(error));
    match left {
        Some(message) => McpFailure::Incomplete {
            left: message,
            name: name.to_owned(),
            cause: Box::new(cause),
        },
        None => cause,
    }
}

/// Sets the mode of the entry `name`: the plan decides the permission and the confirmation, and
/// the change protects the entry before it publishes it.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal, or the failure with what it left on the router.
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the
// restoring change never runs.
pub(super) async fn set(
    server: &KccMcp,
    opened: &Opened,
    (name, mode, confirm): (&str, AccessMode, bool),
) -> Result<Value, McpFailure> {
    let operation = access::plan_access(&opened.2, name, mode)
        .await
        .map_err(map_domain)?;
    let result = apply(
        server,
        opened,
        (&operation, confirm, async |changes| {
            apply_access(changes, &opened.2, name, mode)
                .await
                .map_err(|error| access_failure(name, error))
        }),
    )
    .await?;
    Ok(applied(result.unsaved, &result.audit))
}
