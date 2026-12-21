//! Adding a keyword filter profile: its plan and its application as one or two changes.
//!
//! The router runs every line of a batch whatever an earlier line did, so a profile sent as
//! one batch can be left holding some of its lines. The lines that build the profile (its
//! description, keyword group and schedule) therefore go as one change, read back; only a built
//! and verified profile is switched on, as a second change. A change that fails after it may
//! have sent its lines is followed by the removal of the profile, but only when the router
//! lists it holding what the addition set, only switched on when the addition's own switching
//! on may have run, and nothing changed on the router after the compensation took its state; a
//! profile that holds another description, group or schedule, or that is switched on by
//! somebody else, is left alone.
//!
//! Two windows stay open, because RCI has no create-if-absent and no conditional delete: a
//! profile somebody else creates under the name between the build's own conflict check and the
//! router running the build is overwritten by it, and a change that reaches the router while
//! the removal is on its way is removed with the profile.

use core::result::Result as CoreResult;

use kcc_app::{
    permissions::Permission,
    workflow::{ChangeSet, CliChangeRequest, CliChangeResult, WorkflowError},
};
use kcc_i18n::{bundle::MessageKey, keys};
use kcc_rci::ObjectName;

use super::{configured::Profile, request};
use crate::{ChangeOp, DomainError, Result, RouterCtx, workflow_error::raised_before_the_send};

mod plan;
mod undo;

/// A profile to add.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct ProfileSpec {
    /// The profile's name: one plain word of at most 64 characters.
    pub name: String,
    /// A description of at most [`super::profile::MAX_DESCRIPTION`] bytes.
    pub description: Option<String>,
    /// The keyword group it blocks: one the router lists.
    pub object_group: Option<String>,
    /// The schedule during which it applies.
    pub schedule: Option<ObjectName>,
    /// Whether to switch it on, as a second change.
    pub enabled: bool,
}

impl ProfileSpec {
    /// A profile `name` that blocks nothing yet and is not switched on.
    #[inline]
    #[must_use]
    pub const fn new(name: String) -> Self {
        Self {
            name,
            description: None,
            object_group: None,
            schedule: None,
            enabled: false,
        }
    }

    /// Whether the router's `listed` profile is not at odds with what this addition set: its
    /// description, group and schedule are unset or the ones set, and it is switched on only
    /// when the switching on of this addition was sent (`enabling`).
    pub(super) fn describes(&self, listed: &Profile, enabling: bool) -> bool {
        let unset_or =
            |held: Option<&str>, set: Option<&str>| held.is_none_or(|text| Some(text) == set);
        let switched = !listed.enabled || (self.enabled && enabling);
        switched
            && unset_or(listed.description.as_deref(), self.description.as_deref())
            && unset_or(listed.object_group.as_deref(), self.object_group.as_deref())
            && unset_or(
                listed.schedule.as_deref(),
                self.schedule.as_ref().map(ObjectName::as_str),
            )
    }
}

/// How an addition that did not complete ended, and why.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProfileAddError {
    /// The addition was refused before anything was sent.
    #[error(transparent)]
    Domain(#[from] DomainError),
    /// No profile of the addition is on the router: a failure raised before the first line
    /// was sent, or a change that failed and the router lists no profile of that name.
    #[error("the profile was not created")]
    NotCreated {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// A change failed after the router had created the profile, and the profile was removed
    /// again.
    #[error("the profile was created and removed again")]
    Removed {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// A change failed after the router had created the profile, and the removal failed too:
    /// the profile stays.
    #[error("the profile was created and could not be removed")]
    NotRemoved {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
        /// Why the removal failed.
        removal: Box<WorkflowError>,
        /// Whether the failed change was the one that switches it on and may have been sent.
        may_be_enabled: bool,
    },
    /// A change failed and the router lists a profile of that name that the addition did not
    /// make, or one that was changed after it was built: nothing was removed.
    #[error("a profile of that name exists that this change did not make")]
    NotOurs {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
        /// Whether the failed change was the one that switches it on and may have been sent.
        may_be_enabled: bool,
    },
    /// A change failed and the router could not be read afterwards, so it is not known whether
    /// the profile exists: nothing was removed.
    #[error("the router could not be read after the failure")]
    Unread {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
        /// Whether the failed change was the one that switches it on and may have been sent.
        may_be_enabled: bool,
    },
}

impl ProfileAddError {
    /// The message that says what the failure left on the router, taking the profile's name as
    /// `name`; none for a refusal before anything was sent.
    #[inline]
    #[must_use]
    pub const fn left(&self) -> Option<MessageKey> {
        match self {
            Self::NotCreated { source: _ } => Some(keys::DOMAINS_KEYWORD_PROFILE_NOT_CREATED),
            Self::Removed { source: _ } => Some(keys::DOMAINS_KEYWORD_PROFILE_REMOVED),
            Self::NotRemoved {
                source: _,
                removal: _,
                may_be_enabled,
            } => Some(if *may_be_enabled {
                keys::DOMAINS_KEYWORD_PROFILE_NOT_REMOVED_ENABLED
            } else {
                keys::DOMAINS_KEYWORD_PROFILE_NOT_REMOVED
            }),
            Self::NotOurs {
                source: _,
                may_be_enabled,
            } => Some(if *may_be_enabled {
                keys::DOMAINS_KEYWORD_PROFILE_NOT_OURS_ENABLED
            } else {
                keys::DOMAINS_KEYWORD_PROFILE_NOT_OURS
            }),
            Self::Unread {
                source: _,
                may_be_enabled,
            } => Some(if *may_be_enabled {
                keys::DOMAINS_KEYWORD_PROFILE_UNREAD_ENABLED
            } else {
                keys::DOMAINS_KEYWORD_PROFILE_UNREAD
            }),
            Self::Domain(_) => None,
        }
    }
}

impl From<ProfileAddError> for WorkflowError {
    /// The workflow's words for a failed keyword filter profile addition: the error that
    /// stopped it, or the planning failure through the domain's one mapping.
    #[inline]
    fn from(error: ProfileAddError) -> Self {
        match error {
            ProfileAddError::Domain(domain) => domain.into(),
            ProfileAddError::NotCreated { source }
            | ProfileAddError::Removed { source }
            | ProfileAddError::NotRemoved {
                source,
                removal: _,
                may_be_enabled: _,
            }
            | ProfileAddError::NotOurs {
                source,
                may_be_enabled: _,
            }
            | ProfileAddError::Unread {
                source,
                may_be_enabled: _,
            } => *source,
        }
    }
}

/// A change of an addition that failed, with what the compensation needs.
struct Failed<'plan> {
    /// The profile the addition was asked to make.
    spec: &'plan ProfileSpec,
    /// The removal of the profile.
    removal: CliChangeRequest,
    /// Whether the failed change was the one that switches it on.
    enabling: bool,
    /// Why the change failed.
    source: WorkflowError,
}

/// Plans the addition of the profile `spec` describes: the lines of both changes.
///
/// # Errors
///
/// As [`super::plan_add`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
pub(super) async fn plan(router: &RouterCtx, spec: &ProfileSpec) -> Result<ChangeOp> {
    Ok(plan::build(router, spec).await?.whole())
}

/// Adds the profile `spec` describes.
///
/// # Errors
///
/// As [`super::apply_add`].
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the
// removal never runs.
pub(super) async fn apply(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    spec: &ProfileSpec,
) -> CoreResult<CliChangeResult, ProfileAddError> {
    let planned = plan::build(router, spec).await?;
    let first = request(&planned.build)?;
    let enable = planned.enabling(&first)?;
    let removal = request(&planned.remove)?;
    // Nothing is sent yet: a refusal here is no profile of ours.
    changes
        .prepare(Permission::Write)
        .await
        .map_err(|source| ProfileAddError::NotCreated {
            source: Box::new(source),
        })?;
    let built = changes.apply_cli(first).await;
    let result = match (built, enable) {
        (Ok(result), None) => return Ok(result),
        (Ok(_built), Some(enabling)) => changes
            .apply_cli(enabling)
            .await
            .map_err(|source| (source, true)),
        (Err(source), _) => {
            // The change prepares again before it sends: somebody else's change since the
            // first check is a conflict raised before a line went out.
            if raised_before_the_send(&source) {
                return Err(ProfileAddError::NotCreated {
                    source: Box::new(source),
                });
            }
            Err((source, false))
        }
    };
    match result {
        Ok(done) => Ok(done),
        Err((source, enabling)) => Err(Box::pin(undo::run(
            changes,
            router,
            Failed {
                spec,
                removal,
                enabling,
                source,
            },
        ))
        .await),
    }
}
