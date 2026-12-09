//! Changing the remote-access mode of a published entry as two changes, and saying what is
//! left when one fails.
//!
//! The lines and their order are in the plan: an entry is protected before it is published,
//! and closed before its authentication is removed. A first change that the router refuses
//! leaves nothing of the change on the entry, so nothing is read and nothing is undone. The
//! entry is read again right before the second change is sent, and a second change is not sent
//! to an entry that no longer holds what the first made. Any other failure that may have sent a
//! line is followed by a look at the entry and, for an opening only, by the change that puts the
//! first line back, but only when the router shows the entry exactly as the first change made it
//! and nothing changed on the router after the compensation took its state.
//!
//! Four windows stay open, because RCI has no conditional write: somebody who edits the entry
//! between a change's own conflict check and the router running its line is overwritten; a change
//! that reaches the router while the restoring change is on its way is overwritten with it; a
//! change made after the read-back of the second change is not noticed; and a first change that
//! failed after the router accepted its line (a read-back, a connection) is put back when the
//! entry then holds exactly what it set, which cannot be told from somebody else's identical edit
//! made in the same instant.

use core::result::Result as CoreResult;

use kcc_app::{
    permissions::Permission,
    workflow::{ChangeSet, CliChangeResult, WorkflowError},
};
use kcc_i18n::{bundle::MessageKey, keys};

use super::{AccessMode, plan::AccessPlan, undo};
use crate::{
    DomainError, RouterCtx,
    workflow_error::{raised_before_the_send, refused_one_line},
};

/// How a change of an access mode that did not complete ended, and why.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AccessError {
    /// The change was refused before anything was sent.
    #[error(transparent)]
    Domain(#[from] DomainError),
    /// A failure raised before the first line was sent, the router's refusal of that line, or
    /// one after which the router shows the entry as it was: nothing of the change is there.
    #[error("the access of the entry was not changed")]
    Unchanged {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// A change failed, and the router shows the entry with the mode that was asked for: the
    /// failure is in what followed the lines (a read-back, a connection).
    #[error("the entry has the requested access, but the change did not complete")]
    Applied {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// An opening failed after its first change, and the first change was put back: the entry
    /// is private and as it was.
    #[error("the entry was left private and its first change was put back")]
    Restored {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// A closing failed after its first change: the entry is private, and its authentication
    /// setting was not removed.
    #[error("the entry was left private")]
    LeftPrivate {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// An opening failed after its first change and the change that puts it back failed too:
    /// the entry is private and keeps the authentication setting the first change made.
    #[error("the entry is private and its first change could not be put back")]
    NotRestored {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
        /// Why the restoring change failed.
        restore: Box<WorkflowError>,
    },
    /// A change failed and the router shows the entry in a state the change did not make, or
    /// no such entry: somebody else changed it, and nothing was touched.
    #[error("the entry holds something this change did not make")]
    NotOurs {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// A change failed and the router could not be read afterwards: nothing was touched.
    #[error("the router could not be read after the failure")]
    Unread {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
}

impl AccessError {
    /// The message that says what the failure left on the router, taking the entry's name as
    /// `name`; none for a refusal before anything was sent.
    #[inline]
    #[must_use]
    pub const fn left(&self) -> Option<MessageKey> {
        match self {
            Self::Unchanged { source: _ } => Some(keys::DOMAINS_KEENDNS_ACCESS_UNCHANGED),
            Self::Applied { source: _ } => Some(keys::DOMAINS_KEENDNS_ACCESS_APPLIED),
            Self::Restored { source: _ } => Some(keys::DOMAINS_KEENDNS_ACCESS_RESTORED),
            Self::LeftPrivate { source: _ } => Some(keys::DOMAINS_KEENDNS_ACCESS_LEFT_PRIVATE),
            Self::NotRestored {
                source: _,
                restore: _,
            } => Some(keys::DOMAINS_KEENDNS_ACCESS_NOT_RESTORED),
            Self::NotOurs { source: _ } => Some(keys::DOMAINS_KEENDNS_ACCESS_NOT_OURS),
            Self::Unread { source: _ } => Some(keys::DOMAINS_KEENDNS_ACCESS_UNREAD),
            Self::Domain(_) => None,
        }
    }
}

/// Sets the access mode of the entry `name`.
///
/// # Errors
///
/// As [`super::plan_access`], as [`AccessError::Domain`]; a change refused before it sent
/// anything, or whose first line the router refused, is [`AccessError::Unchanged`]; any other
/// failure is followed by a look at the entry and ends as [`AccessError::Unchanged`],
/// [`AccessError::Applied`], [`AccessError::Restored`], [`AccessError::LeftPrivate`],
/// [`AccessError::NotRestored`], [`AccessError::NotOurs`] or [`AccessError::Unread`], saying
/// what is left on the router.
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the
// restoring change never runs.
#[inline]
#[expect(
    clippy::module_name_repetitions,
    reason = "the application is named after the access it sets, like the planner beside it"
)]
pub async fn apply_access(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    name: &str,
    mode: AccessMode,
) -> CoreResult<CliChangeResult, AccessError> {
    let plan = AccessPlan::read(router, name, mode).await?;
    changes
        .prepare(Permission::Write)
        .await
        .map_err(|source| AccessError::Unchanged {
            source: Box::new(source),
        })?;
    let done = match changes.apply_cli(plan.first.clone()).await {
        Ok(result) => result,
        Err(source) if raised_before_the_send(&source) || refused_one_line(&source) => {
            return Err(AccessError::Unchanged {
                source: Box::new(source),
            });
        }
        Err(source) => return Err(undo::run(changes, router, &plan, source).await),
    };
    let Some(second) = &plan.second else {
        return Ok(done);
    };
    undo::still_ours(changes, router, &plan).await?;
    match changes.apply_cli(second.clone()).await {
        Ok(result) => Ok(result),
        Err(source) => Err(undo::run(changes, router, &plan, source).await),
    }
}
