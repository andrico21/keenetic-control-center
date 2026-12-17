//! Undoing a connection that failed: the removal runs only for what the build set and the
//! station still holds.

use kcc_app::workflow::{ChangeSet, WorkflowError};

use super::{
    Uplink,
    add::UplinkAddError,
    item::{self, Description},
    plan::request,
    read,
    spec::UplinkSpec,
};
use crate::{
    RouterCtx,
    interfaces::stamp::{self, Stamp},
    workflow_error::raised_before_the_send,
};

/// What the station held before the build and right after it.
pub(super) struct Built {
    /// The stamp taken right after the build was sent, when the router could be read.
    stamp: Option<Stamp>,
    /// The description the station held before the build.
    description: Option<String>,
}

impl Built {
    /// The station as it was before the build (`description`) and as the build left it
    /// (`stamp`).
    pub(super) const fn new(stamp: Option<Stamp>, description: Option<String>) -> Self {
        Self { stamp, description }
    }
}

/// Removes what the build of a failed connection set, when the station still holds it, and
/// says what is left.
///
/// `built` carries the stamp of the station taken right after the build was sent: what the
/// station holds of its password and its other settings must still be that, or somebody else
/// changed it and it is left alone. The description is removed only when the build set one,
/// and then the one the station held before is put back.
///
/// The router's state is taken first: the removal's own conflict check then refuses any
/// change made after it. The stations are read second, so the read sees every change made
/// before the state was taken. A station that holds nothing is not ours to touch: nothing of
/// the connection is there. One whose stamp differs from the one taken after the build was
/// changed since, and one that is up when no enabling was sent was brought up by somebody
/// else: it is left alone. A router that cannot be read leaves the question open, and nothing
/// is removed.
///
/// What nobody can close is the round trip of the removal itself: RCI has no conditional
/// delete, so a change that lands while its lines are on their way is removed with them.
// NOT cancel-safe: dropped before the removal is sent, the router keeps the connection.
pub(super) async fn run(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    (spec, enabling, failure): (&UplinkSpec, bool, WorkflowError),
    built: Built,
) -> UplinkAddError {
    // Only the enabling can have brought the station up, and only when it was sent.
    let may_be_up = enabling && !raised_before_the_send(&failure);
    let source = Box::new(failure);
    let observed = match (changes.adopt_current_state().await, built.stamp) {
        (Ok(()), Some(before)) => read::uplinks(router)
            .await
            .ok()
            .zip(stamp::take(router, spec.station.as_str()).await.ok())
            .map(|(rows, now)| (rows, now == before)),
        (Err(_), _) | (Ok(()), None) => None,
    };
    let Some((rows, unchanged)) = observed else {
        return UplinkAddError::Unread { source, may_be_up };
    };
    // The description the build set is part of what it made, though `is_configured` ignores it.
    let set_description =
        |row: &Uplink| spec.description.is_some() && row.description != built.description;
    let Some(row) = rows.iter().find(|row| {
        row.id == spec.station.as_str() && (row.is_configured() || set_description(row))
    }) else {
        return UplinkAddError::NotCreated { source };
    };
    // The station is up only when the enabling was sent: otherwise somebody else brought it up.
    if !unchanged || (row.up && !may_be_up) {
        return UplinkAddError::NotOurs { source, may_be_up };
    }
    let description = match (&spec.description, built.description) {
        (None, _) => Description::Leave,
        (Some(_), None) => Description::Clear,
        (Some(_), Some(before)) => Description::Restore(before),
    };
    let planned = match item::removal(router, (row, &rows), description).await {
        Ok(operation) => request(&operation, "remove", &row.id),
        Err(refused) => Err(refused),
    };
    let sent = match planned {
        Ok(removing) => changes.apply_cli(removing).await,
        Err(refused) => Err(WorkflowError::from(refused)),
    };
    match sent {
        Ok(_removed) => UplinkAddError::Removed { source },
        Err(refused) => {
            // The removal's read-back also holds the stations beside it: one dropped by
            // somebody else fails it though the connection itself is gone, and "could not be
            // removed" would send the user to remove what no longer exists.
            if matches!(refused, WorkflowError::VerificationFailed { field: _ })
                && read::uplinks(router).await.is_ok_and(|now| {
                    now.iter()
                        .all(|left| left.id != spec.station.as_str() || !left.is_configured())
                })
            {
                return UplinkAddError::Removed { source };
            }
            UplinkAddError::NotRemoved {
                source,
                removal: Box::new(refused),
                may_be_up,
            }
        }
    }
}
