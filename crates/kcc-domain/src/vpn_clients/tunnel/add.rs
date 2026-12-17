//! Adding a connection: its application as one or two changes, and what it leaves when a
//! change fails.
//!
//! The lines that build the connection go as one change, down and read back; only a built and
//! verified connection is brought up, as a second change read back against everything the
//! build set. A change that fails after it may have sent its lines is followed by the removal
//! of the connection, but only when the router lists it still holding what the addition set
//! and nothing changed on the router after the compensation took its state; a connection that
//! holds another value is left alone.
//!
//! Three windows stay open, because RCI has no create-if-absent and no conditional delete: a
//! connection somebody else creates under the name between the build's own conflict check and
//! the router running the build is overwritten by it, and removed with it when a line of the
//! addition is refused unless it holds another value; a change that reaches the router while
//! the removal is on its way is removed with the connection; and a change made after the
//! read-back of a line of the enabling is not noticed.

use core::result::Result as CoreResult;

use kcc_app::{
    permissions::Permission,
    workflow::{ChangeSet, CliChangeResult, WorkflowError},
};
use kcc_i18n::{bundle::MessageKey, keys};

use super::{
    plan::{self, request},
    read,
    spec::TunnelSpec,
    undo,
};
use crate::{DomainError, RouterCtx, interfaces::stamp, workflow_error::raised_before_the_send};

/// How an addition that did not complete ended, and why.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TunnelAddError {
    /// The addition was refused before anything was sent.
    #[error(transparent)]
    Domain(#[from] DomainError),
    /// No connection of the addition is on the router: a failure raised before the first line
    /// was sent, or a change that failed and the router lists no connection of that name.
    #[error("the connection was not created")]
    NotCreated {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// A change failed after the router had created the connection, and the connection was
    /// removed again.
    #[error("the connection was created and removed again")]
    Removed {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// A change failed after the router had created the connection, and the removal failed
    /// too: the connection stays.
    #[error("the connection was created and could not be removed")]
    NotRemoved {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
        /// Why the removal failed.
        removal: Box<WorkflowError>,
        /// Whether the failed change was the enabling and may have been sent: the connection
        /// may be up. After a failed build kcc never sent the enabling.
        may_be_up: bool,
    },
    /// A change failed and the router lists a connection of that name that the addition did
    /// not make, or one that was changed after it was built: nothing was removed.
    #[error("a connection of that name exists that this change did not make")]
    NotOurs {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
        /// Whether the failed change was the enabling and may have been sent.
        may_be_up: bool,
    },
    /// A change failed and the router could not be read afterwards, so it is not known
    /// whether the connection exists: nothing was removed.
    #[error("the router could not be read after the failure")]
    Unread {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
        /// Whether the failed change was the enabling and may have been sent.
        may_be_up: bool,
    },
}

impl TunnelAddError {
    /// The message that says what the failure left on the router, taking the connection's
    /// name as `name`; none for a refusal before anything was sent.
    #[inline]
    #[must_use]
    pub const fn left(&self) -> Option<MessageKey> {
        match self {
            Self::NotCreated { source: _ } => Some(keys::DOMAINS_TUNNEL_NOT_CREATED),
            Self::Removed { source: _ } => Some(keys::DOMAINS_TUNNEL_REMOVED),
            Self::NotRemoved {
                source: _,
                removal: _,
                may_be_up,
            } => Some(if *may_be_up {
                keys::DOMAINS_TUNNEL_NOT_REMOVED_UP
            } else {
                keys::DOMAINS_TUNNEL_NOT_REMOVED
            }),
            Self::NotOurs {
                source: _,
                may_be_up,
            } => Some(if *may_be_up {
                keys::DOMAINS_TUNNEL_NOT_OURS_UP
            } else {
                keys::DOMAINS_TUNNEL_NOT_OURS
            }),
            Self::Unread {
                source: _,
                may_be_up,
            } => Some(if *may_be_up {
                keys::DOMAINS_TUNNEL_UNREAD_UP
            } else {
                keys::DOMAINS_TUNNEL_UNREAD
            }),
            Self::Domain(_) => None,
        }
    }
}

/// Adds the connection `spec` describes.
///
/// # Errors
///
/// As [`TunnelAddError`]: what the plan refuses is [`TunnelAddError::Domain`]; a build refused
/// before it sent anything is [`TunnelAddError::NotCreated`]; any other failure, the enabling's
/// included, is followed by the removal of the connection when it still holds what the
/// addition set.
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the removal
// never runs.
pub(super) async fn run(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    spec: &TunnelSpec,
) -> CoreResult<CliChangeResult, TunnelAddError> {
    let rows = read::tunnels(router).await?;
    let planned = plan::build(router, spec, &rows).await?;
    let building = request(&planned.build, "build", &spec.id)?;
    let enable = planned
        .enable
        .as_ref()
        .map(|enabling| request(enabling, "enable", &spec.id))
        .transpose()?;
    // Nothing is sent yet: a refusal here is no connection of ours.
    changes
        .prepare(Permission::Write)
        .await
        .map_err(|source| TunnelAddError::NotCreated {
            source: Box::new(source),
        })?;
    let built = match changes.apply_cli(building).await {
        Ok(result) => result,
        Err(source) => {
            // The change prepares again before it sends: somebody else's change since the first
            // check is a conflict raised before a line went out, whatever the router holds now.
            if raised_before_the_send(&source) {
                return Err(TunnelAddError::NotCreated {
                    source: Box::new(source),
                });
            }
            let built = stamp::take(router, &spec.id).await.ok();
            return Err(undo::run(changes, router, (spec, false, source), built).await);
        }
    };
    let Some(enabling) = enable else {
        return Ok(built);
    };
    let stamp = stamp::take(router, &spec.id).await.ok();
    match changes.apply_cli(enabling).await {
        Ok(result) => Ok(result),
        // The build was sent: whatever stopped the enabling, the connection is there to undo.
        Err(source) => Err(undo::run(changes, router, (spec, true, source), stamp).await),
    }
}

impl From<TunnelAddError> for WorkflowError {
    /// The workflow's words for a failed tunnel connection addition: the error that stopped
    /// it, or the planning failure through the domain's one mapping.
    #[inline]
    fn from(error: TunnelAddError) -> Self {
        match error {
            TunnelAddError::Domain(domain) => domain.into(),
            TunnelAddError::NotCreated { source }
            | TunnelAddError::Removed { source }
            | TunnelAddError::NotRemoved {
                source,
                removal: _,
                may_be_up: _,
            }
            | TunnelAddError::NotOurs {
                source,
                may_be_up: _,
            }
            | TunnelAddError::Unread {
                source,
                may_be_up: _,
            } => *source,
        }
    }
}
