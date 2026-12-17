//! Undoing an addition that failed: the removal runs only for a connection that still holds
//! what the addition set.

use kcc_app::workflow::{ChangeSet, WorkflowError};

use super::{Tunnel, add::TunnelAddError, item, plan::request, read, spec::TunnelSpec};
use crate::{
    RouterCtx,
    interfaces::stamp::{self, Stamp},
    workflow_error::raised_before_the_send,
};

/// Whether the `listed` value is not at odds with what `set` asks for: unset, or the same.
fn unset_or<T>(listed: Option<&T>, set: Option<&T>) -> bool
where
    T: PartialEq,
{
    listed.is_none_or(|value| set == Some(value))
}

/// Whether the router's `row`, listed under the spec's name, can be the connection `spec` builds.
///
/// None of the description, login, source and `EoIP` number the addition sets may hold another
/// value; a value the router does not list (a line it refused) does not tell otherwise.
fn describes(spec: &TunnelSpec, row: &Tunnel) -> bool {
    let number = spec.eoip_id.map(u32::from);
    row.kind == spec.kind
        && unset_or(row.description.as_ref(), spec.description.as_ref())
        && unset_or(row.login.as_ref(), spec.login.as_ref())
        && unset_or(row.source.as_ref(), spec.source.as_ref())
        && unset_or(row.eoip_id.as_ref(), number.as_ref())
}

/// Removes the connection of a failed addition, when it still holds what the addition set, and
/// says what is left.
///
/// `built` is the stamp of the connection taken right after the build was sent: what the
/// connection holds of its server or far end, its password, its addresses and its other
/// settings must still be that, or somebody else changed it and it is left alone.
///
/// The router's state is taken first: the removal's own conflict check then refuses any change
/// made after it. The connections are read second, so the read sees every change made before
/// the state was taken. No connection of that name listed: nothing of the addition is there.
/// One that holds another value than the addition set is not the addition's, or was changed
/// after it was built: it is left alone. A router that cannot be read leaves the question
/// open, and nothing is removed.
///
/// What nobody can close is the round trip of the removal itself: RCI has no conditional
/// delete, so a change that lands while `no interface <name>` is on its way is removed with
/// the connection.
// NOT cancel-safe: dropped before the removal is sent, the router keeps the connection.
pub(super) async fn run(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    (spec, enabling, failure): (&TunnelSpec, bool, WorkflowError),
    built: Option<Stamp>,
) -> TunnelAddError {
    // Only the enabling can have brought the connection up, and only when it was sent.
    let may_be_up = enabling && !raised_before_the_send(&failure);
    let source = Box::new(failure);
    let observed = match (changes.adopt_current_state().await, built) {
        (Ok(()), Some(before)) => read::tunnels(router)
            .await
            .ok()
            .zip(stamp::take(router, &spec.id).await.ok())
            .map(|(rows, now)| (rows, now == before)),
        (Err(_), _) | (Ok(()), None) => None,
    };
    let Some((rows, unchanged)) = observed else {
        return TunnelAddError::Unread { source, may_be_up };
    };
    let Some(row) = rows.iter().find(|row| row.id == spec.id) else {
        return TunnelAddError::NotCreated { source };
    };
    if !unchanged || !describes(spec, row) {
        return TunnelAddError::NotOurs { source, may_be_up };
    }
    let planned = match item::removal(router, &row.id, &rows).await {
        Ok(operation) => request(&operation, "remove", &row.id),
        Err(refused) => Err(refused),
    };
    let sent = match planned {
        Ok(removing) => changes.apply_cli(removing).await,
        Err(refused) => Err(WorkflowError::from(refused)),
    };
    match sent {
        Ok(_removed) => TunnelAddError::Removed { source },
        Err(refused) => {
            // The removal's read-back also holds the connections beside it: one dropped by
            // somebody else fails it though the connection itself is gone, and "could not be
            // removed" would send the user to remove what no longer exists.
            if matches!(refused, WorkflowError::VerificationFailed { field: _ })
                && read::tunnels(router)
                    .await
                    .is_ok_and(|now| now.iter().all(|left| left.id != spec.id))
            {
                return TunnelAddError::Removed { source };
            }
            TunnelAddError::NotRemoved {
                source,
                removal: Box::new(refused),
                may_be_up,
            }
        }
    }
}
