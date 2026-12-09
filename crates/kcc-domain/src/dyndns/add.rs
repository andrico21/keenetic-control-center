//! Adding a profile: its lines are sent one at a time, and what a failure leaves is undone.
//!
//! The profile is made by its options, each sent as a change of its own and read back before
//! the next, and set going by its service, the last line. A refused line leaves the router
//! exactly as the lines before it made it, so the removal that follows is not refused as a
//! foreign change. A line that was sent and then failed its read-back, or whose answer was
//! lost, moved the state the conflict check compares: the removal that follows may be refused
//! as a foreign change, and the outcome then says the profile is left and must be removed by
//! hand. A change that fails after it may have sent its line is followed by the removal of
//! the profile when the addition made it, so nothing of somebody else's is removed.

use core::result::Result as CoreResult;

use kcc_app::{
    permissions::Permission,
    workflow::{ChangeSet, CliChangeResult, WorkflowError},
};
use kcc_i18n::{bundle::MessageKey, keys};

use self::undo::Failed;
use super::create::{ProfileSpec, removal_request, request, steps};
use crate::{DomainError, RouterCtx, workflow_error::raised_before_the_send};

mod undo;

/// How an addition that did not complete ended, and why.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the error of adding a profile is named after the operation, as SegmentError is"
)]
pub enum AddError {
    /// The addition was refused before anything was sent.
    #[error(transparent)]
    Domain(#[from] DomainError),
    /// Nothing of the addition reached the router: a failure raised before the first line
    /// was sent, or a change that failed and the router lists no profile of that name.
    #[error("the profile was not created")]
    NotCreated {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// A change failed after the router had created the profile, and the profile was
    /// removed again.
    #[error("the profile was created and removed again")]
    Removed {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// A change failed after the router had created the profile, and the removal failed
    /// too: the profile stays.
    #[error("the profile was created and could not be removed")]
    NotRemoved {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
        /// Why the removal failed.
        removal: Box<WorkflowError>,
        /// Whether the failed change was the service and may have been sent: the profile
        /// may be updating. After a failed build kcc never sent the service.
        may_be_updating: bool,
    },
    /// A change failed and the router lists a profile of that name that the addition did
    /// not make, or one that was changed after it was built: nothing was removed.
    #[error("a profile of that name exists that this change did not make")]
    NotOurs {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// A change failed and the router could not be read afterwards, so it is not known
    /// whether the profile exists: nothing was removed.
    #[error("the router could not be read after the failure")]
    Unread {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
        /// Whether the failed change was the service and may have been sent.
        may_be_updating: bool,
    },
}

impl AddError {
    /// The message that says what the failure left on the router, taking the profile's name
    /// as `name`; none for a refusal before anything was sent.
    #[inline]
    #[must_use]
    pub const fn left(&self) -> Option<MessageKey> {
        match self {
            Self::NotCreated { source: _ } => Some(keys::DOMAINS_DYNDNS_NOT_CREATED),
            Self::Removed { source: _ } => Some(keys::DOMAINS_DYNDNS_REMOVED),
            Self::NotRemoved {
                source: _,
                removal: _,
                may_be_updating,
            } => Some(if *may_be_updating {
                keys::DOMAINS_DYNDNS_NOT_REMOVED_UPDATING
            } else {
                keys::DOMAINS_DYNDNS_NOT_REMOVED
            }),
            Self::NotOurs { source: _ } => Some(keys::DOMAINS_DYNDNS_NOT_OURS),
            Self::Unread {
                source: _,
                may_be_updating,
            } => Some(if *may_be_updating {
                keys::DOMAINS_DYNDNS_UNREAD_UPDATING
            } else {
                keys::DOMAINS_DYNDNS_UNREAD
            }),
            Self::Domain(_) => None,
        }
    }
}

/// Adds the profile `spec` describes.
///
/// # Errors
///
/// As [`super::plan_create`], as [`AddError::Domain`]; a change refused before it sent
/// anything is [`AddError::NotCreated`] for the first line; any other failure is followed by
/// the removal of the profile when the addition made it, and ends as
/// [`AddError::NotCreated`], [`AddError::Removed`], [`AddError::NotRemoved`],
/// [`AddError::NotOurs`] or [`AddError::Unread`], saying what is left on the router.
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the
// removal never runs.
pub(super) async fn apply(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    spec: &ProfileSpec,
) -> CoreResult<CliChangeResult, AddError> {
    let planned = steps(router, spec).await?;
    let removal = removal_request(&planned.removal, &spec.name);
    // Nothing is sent yet: a refusal here is no profile of ours.
    changes
        .prepare(Permission::Write)
        .await
        .map_err(|source| AddError::NotCreated {
            source: Box::new(source),
        })?;
    let mut sent = false;
    for line in &planned.build {
        if let Err(source) = changes.apply_cli(request(line, &spec.name)).await {
            // The change prepares again before it sends: somebody else's change since the
            // last check is a conflict raised before a line went out.
            if !sent && raised_before_the_send(&source) {
                return Err(AddError::NotCreated {
                    source: Box::new(source),
                });
            }
            let failed = Failed {
                spec,
                removal,
                activating: false,
                source,
            };
            return Err(undo::run(changes, router, failed).await);
        }
        sent = true;
    }
    match changes
        .apply_cli(request(&planned.activate, &spec.name))
        .await
    {
        Ok(result) => Ok(result),
        // The build was sent: whatever stopped the service, the profile is there to undo.
        Err(source) => {
            let failed = Failed {
                spec,
                removal,
                activating: true,
                source,
            };
            Err(undo::run(changes, router, failed).await)
        }
    }
}

impl From<AddError> for WorkflowError {
    /// The workflow's words for a failed profile addition: the error that stopped it, or the
    /// planning failure through the domain's one mapping.
    #[inline]
    fn from(error: AddError) -> Self {
        match error {
            AddError::Domain(domain) => domain.into(),
            AddError::NotCreated { source }
            | AddError::Removed { source }
            | AddError::NotRemoved {
                source,
                removal: _,
                may_be_updating: _,
            }
            | AddError::NotOurs { source }
            | AddError::Unread {
                source,
                may_be_updating: _,
            } => *source,
        }
    }
}
