//! Connecting a station: its application as two changes, and what it leaves when a change
//! fails.
//!
//! The lines that build the connection go as one change, down and read back; only a built and
//! verified connection is brought up, as a second change read back against everything the
//! build set. A change that fails after it may have sent its lines is followed by the removal
//! of what the build set, but only when the router lists the station still holding it and
//! nothing changed on the router after the compensation took its state; a station that holds
//! another value is left alone.
//!
//! Two windows stay open, because RCI has no conditional delete: a change that reaches the
//! router while the removal is on its way is removed with the connection, and a change made
//! after the read-back of a line of the enabling is not noticed.

use core::result::Result as CoreResult;

use kcc_app::{
    permissions::Permission,
    workflow::{ChangeSet, CliChangeResult, WorkflowError},
};
use kcc_i18n::{bundle::MessageKey, keys};

use super::{
    plan::{self, request},
    read,
    spec::UplinkSpec,
    undo::{self, Built},
};
use crate::{DomainError, RouterCtx, interfaces::stamp, workflow_error::raised_before_the_send};

/// How a connection that did not complete ended, and why.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum UplinkAddError {
    /// The connection was refused before anything was sent.
    #[error(transparent)]
    Domain(#[from] DomainError),
    /// Nothing of the connection is on the router: a failure raised before the first line was
    /// sent, or a change that failed and the station holds none of what the build sets.
    #[error("the connection was not made")]
    NotCreated {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// A change failed after the router had taken the build, and the connection was removed
    /// again.
    #[error("the connection was made and removed again")]
    Removed {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// A change failed after the router had taken the build, and the removal failed too: the
    /// connection stays.
    #[error("the connection was made and could not be removed")]
    NotRemoved {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
        /// Why the removal failed.
        removal: Box<WorkflowError>,
        /// Whether the failed change was the enabling and may have been sent: the station may
        /// be up. After a failed build kcc never sent the enabling.
        may_be_up: bool,
    },
    /// A change failed and the station holds another value than the build set, or was
    /// changed after it was built: nothing was removed.
    #[error("the station holds a connection that this change did not make")]
    NotOurs {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
        /// Whether the failed change was the enabling and may have been sent.
        may_be_up: bool,
    },
    /// A change failed and the router could not be read afterwards, so it is not known what
    /// the station holds: nothing was removed.
    #[error("the router could not be read after the failure")]
    Unread {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
        /// Whether the failed change was the enabling and may have been sent.
        may_be_up: bool,
    },
}

impl UplinkAddError {
    /// The message that says what the failure left on the router, taking the station's name
    /// as `name`; none for a refusal before anything was sent.
    #[inline]
    #[must_use]
    pub const fn left(&self) -> Option<MessageKey> {
        match self {
            Self::NotCreated { source: _ } => Some(keys::DOMAINS_UPLINK_NOT_MADE),
            Self::Removed { source: _ } => Some(keys::DOMAINS_UPLINK_REMOVED),
            Self::NotRemoved {
                source: _,
                removal: _,
                may_be_up,
            } => Some(if *may_be_up {
                keys::DOMAINS_UPLINK_NOT_REMOVED_UP
            } else {
                keys::DOMAINS_UPLINK_NOT_REMOVED
            }),
            Self::NotOurs {
                source: _,
                may_be_up,
            } => Some(if *may_be_up {
                keys::DOMAINS_UPLINK_NOT_OURS_UP
            } else {
                keys::DOMAINS_UPLINK_NOT_OURS
            }),
            Self::Unread {
                source: _,
                may_be_up,
            } => Some(if *may_be_up {
                keys::DOMAINS_UPLINK_UNREAD_UP
            } else {
                keys::DOMAINS_UPLINK_UNREAD
            }),
            Self::Domain(_) => None,
        }
    }
}

/// Connects the station `spec` describes.
///
/// # Errors
///
/// As [`UplinkAddError`]: what the plan refuses is [`UplinkAddError::Domain`]; a build refused
/// before it sent anything is [`UplinkAddError::NotCreated`]; any other failure, the
/// enabling's included, is followed by the removal of what the build set when the station
/// still holds it.
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the removal
// never runs.
pub(super) async fn run(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    spec: &UplinkSpec,
) -> CoreResult<CliChangeResult, UplinkAddError> {
    let rows = read::uplinks(router).await?;
    let planned = plan::build(router, spec, &rows)?;
    let id = spec.station.as_str();
    let before = rows
        .iter()
        .find(|row| row.id == id)
        .and_then(|row| row.description.clone());
    let building = request(&planned.build, "build", id)?;
    let enabling = request(&planned.enable, "enable", id)?;
    // Nothing is sent yet: a refusal here is no connection of ours.
    changes
        .prepare(Permission::Write)
        .await
        .map_err(|source| UplinkAddError::NotCreated {
            source: Box::new(source),
        })?;
    if let Err(source) = changes.apply_cli(building).await {
        // The change prepares again before it sends: somebody else's change since the first
        // check is a conflict raised before a line went out, whatever the router holds now.
        if raised_before_the_send(&source) {
            return Err(UplinkAddError::NotCreated {
                source: Box::new(source),
            });
        }
        let built = Built::new(stamp::take(router, id).await.ok(), before);
        return Err(undo::run(changes, router, (spec, false, source), built).await);
    }
    let built = Built::new(stamp::take(router, id).await.ok(), before);
    match changes.apply_cli(enabling).await {
        Ok(result) => Ok(result),
        // The build was sent: whatever stopped the enabling, the connection is there to undo.
        Err(source) => Err(undo::run(changes, router, (spec, true, source), built).await),
    }
}

impl From<UplinkAddError> for WorkflowError {
    /// The workflow's words for a failed connection: the error that stopped it, or the
    /// planning failure through the domain's one mapping.
    #[inline]
    fn from(error: UplinkAddError) -> Self {
        match error {
            UplinkAddError::Domain(domain) => domain.into(),
            UplinkAddError::NotCreated { source }
            | UplinkAddError::Removed { source }
            | UplinkAddError::NotRemoved {
                source,
                removal: _,
                may_be_up: _,
            }
            | UplinkAddError::NotOurs {
                source,
                may_be_up: _,
            }
            | UplinkAddError::Unread {
                source,
                may_be_up: _,
            } => *source,
        }
    }
}
