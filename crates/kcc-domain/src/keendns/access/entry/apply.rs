//! Applying the addition of a published web application as one or two changes, and saying what
//! is left when one fails.
//!
//! The lines that build the entry go as one change, read back; only a built and verified entry
//! is published, as a second change. A change that fails after it may have sent its lines is
//! followed by the removal of the entry, but only when the router lists it holding what the
//! addition made (see `undo`).

use core::result::Result as CoreResult;

use kcc_app::{
    permissions::Permission,
    workflow::{ChangeSet, CliChangeRequest, CliChangeResult, WorkflowError},
};
use kcc_i18n::{bundle::MessageKey, keys};

use super::{EntrySpec, Held, plan, undo};
use crate::{DomainError, RouterCtx, workflow_error::raised_before_the_send};

/// How an addition that did not complete ended, and why.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EntryAddError {
    /// The addition was refused before anything was sent.
    #[error(transparent)]
    Domain(#[from] DomainError),
    /// No entry of the addition is on the router: a failure raised before the first line was
    /// sent, or a change that failed and the router lists no entry of that name.
    #[error("the entry was not created")]
    NotCreated {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// A change failed after the router had created the entry, and the entry was removed again.
    #[error("the entry was created and removed again")]
    Removed {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// A change failed after the router had created the entry, and the removal failed too: the
    /// entry stays.
    #[error("the entry was created and could not be removed")]
    NotRemoved {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
        /// Why the removal failed.
        removal: Box<WorkflowError>,
        /// Whether the failed change was the one that publishes it and may have been sent.
        may_be_public: bool,
    },
    /// A change failed and the router lists an entry of that name that the addition did not
    /// make, or one that was changed after it was built: nothing was removed.
    #[error("an entry of that name exists that this change did not make")]
    NotOurs {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
        /// Whether the failed change was the one that publishes it and may have been sent.
        may_be_public: bool,
    },
    /// A change failed and the router could not be read afterwards, so it is not known whether
    /// the entry exists: nothing was removed.
    #[error("the router could not be read after the failure")]
    Unread {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
        /// Whether the failed change was the one that publishes it and may have been sent.
        may_be_public: bool,
    },
}

impl EntryAddError {
    /// The message that says what the failure left on the router, taking the entry's name as
    /// `name`; none for a refusal before anything was sent.
    #[inline]
    #[must_use]
    pub const fn left(&self) -> Option<MessageKey> {
        match self {
            Self::NotCreated { source: _ } => Some(keys::DOMAINS_KEENDNS_ENTRY_NOT_CREATED),
            Self::Removed { source: _ } => Some(keys::DOMAINS_KEENDNS_ENTRY_REMOVED),
            Self::NotRemoved {
                source: _,
                removal: _,
                may_be_public,
            } => Some(if *may_be_public {
                keys::DOMAINS_KEENDNS_ENTRY_NOT_REMOVED_PUBLIC
            } else {
                keys::DOMAINS_KEENDNS_ENTRY_NOT_REMOVED
            }),
            Self::NotOurs {
                source: _,
                may_be_public,
            } => Some(if *may_be_public {
                keys::DOMAINS_KEENDNS_ENTRY_NOT_OURS_PUBLIC
            } else {
                keys::DOMAINS_KEENDNS_ENTRY_NOT_OURS
            }),
            Self::Unread {
                source: _,
                may_be_public,
            } => Some(if *may_be_public {
                keys::DOMAINS_KEENDNS_ENTRY_UNREAD_PUBLIC
            } else {
                keys::DOMAINS_KEENDNS_ENTRY_UNREAD
            }),
            Self::Domain(_) => None,
        }
    }
}

/// A change of an addition that failed, with what the compensation needs.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the failure is private to the entry addition; the compensation beside it reads its parts"
)]
pub(super) struct Failed<'plan> {
    /// The entry the addition was asked to make.
    pub(super) spec: &'plan EntrySpec,
    /// The removal of the entry.
    pub(super) removal: CliChangeRequest,
    /// How much of the addition the entry is expected to hold.
    pub(super) held: Held,
    /// Why the change failed.
    pub(super) source: WorkflowError,
}

/// Adds the entry `spec` describes.
///
/// # Errors
///
/// As [`super::plan_entry_add`], as [`EntryAddError::Domain`]; a build refused before it sent anything
/// is [`EntryAddError::NotCreated`]; any other failure, the publishing's included, is followed
/// by the removal of the entry when it holds no more than the addition set, and ends as
/// [`EntryAddError::NotCreated`], [`EntryAddError::Removed`], [`EntryAddError::NotRemoved`],
/// [`EntryAddError::NotOurs`] or [`EntryAddError::Unread`], saying what is left on the router.
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the
// removal never runs.
#[inline]
#[expect(
    clippy::module_name_repetitions,
    reason = "the application is named after the entry it adds, like the planner beside it"
)]
pub async fn apply_entry_add(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    spec: &EntrySpec,
) -> CoreResult<CliChangeResult, EntryAddError> {
    let planned = plan::build(router, spec).await?;
    // Nothing is sent yet: a refusal here is no entry of ours.
    changes
        .prepare(Permission::Write)
        .await
        .map_err(|source| EntryAddError::NotCreated {
            source: Box::new(source),
        })?;
    let built = changes.apply_cli(planned.first.clone()).await;
    let result = match (built, &planned.second) {
        (Ok(result), None) => return Ok(result),
        (Ok(_built), Some(publish)) => {
            // The refresh after the build's read-backs takes the router's state as it is, so an
            // edit made meanwhile is no conflict for the publishing: the entry is read again.
            match undo::still_built(changes, router, spec).await {
                Ok(()) => changes
                    .apply_cli(publish.clone())
                    .await
                    .map_err(|source| (source, Held::Built { publishing: true })),
                Err(source) => Err((source, Held::Built { publishing: false })),
            }
        }
        (Err(source), _) => {
            // The change prepares again before it sends: somebody else's change since the
            // first check is a conflict raised before a line went out.
            if raised_before_the_send(&source) {
                return Err(EntryAddError::NotCreated {
                    source: Box::new(source),
                });
            }
            Err((source, Held::Partial))
        }
    };
    match result {
        Ok(done) => Ok(done),
        Err((source, held)) => Err(Box::pin(undo::run(
            changes,
            router,
            Failed {
                spec,
                removal: planned.removal,
                held,
                source,
            },
        ))
        .await),
    }
}
