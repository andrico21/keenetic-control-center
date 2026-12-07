//! Adding a Wi-Fi network: its plan and its application as two changes.
//!
//! The router runs every line of a batch whatever an earlier line did, so a network sent as
//! one batch can end enabled and bound to its segment without its password. The lines that
//! build the network therefore go as one change, read back, and only a network that is built
//! and verified is enabled, as a second change. A change that fails after it may have sent
//! its lines is followed by the removal of the network when the addition made it, so none of
//! the addition's stays half made and none of somebody else's is removed.

use core::result::Result as CoreResult;

use kcc_app::{
    permissions::Permission,
    workflow::{ChangeSet, CliChangeResult, WorkflowError},
};
use kcc_i18n::{bundle::MessageKey, keys};

use self::undo::Failed;
use super::{
    network_add_plan::{plan, request},
    network_spec::NetworkSpec,
};
use crate::{DomainError, RouterCtx};

mod undo;

/// How an addition that did not complete ended, and why.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the error of adding a Wi-Fi network is named after the operation, as SegmentError is"
)]
pub enum NetworkAddError {
    /// The addition was refused before anything was sent.
    #[error(transparent)]
    Domain(#[from] DomainError),
    /// Nothing of the addition reached the router: a failure raised before the first line
    /// was sent, or a change that failed and the router lists no network of that id.
    #[error("the network was not created")]
    NotCreated {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// A change failed after the router had created the network, and the network was
    /// removed again.
    #[error("the network was created and removed again")]
    Removed {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// A change failed after the router had created the network, and the removal failed
    /// too: the network stays.
    #[error("the network was created and could not be removed")]
    NotRemoved {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
        /// Why the removal failed.
        removal: Box<WorkflowError>,
        /// Whether the failed change was the enabling and may have been sent: the network
        /// may be enabled. After a failed build kcc never sent the enabling.
        may_be_enabled: bool,
    },
    /// A change failed and the router lists a network of that id that the addition did not
    /// make, or one that was changed after it was built: nothing was removed.
    #[error("a network of that id exists that this change did not make")]
    NotOurs {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// A change failed and the router could not be read afterwards, so it is not known
    /// whether the network exists: nothing was removed.
    #[error("the router could not be read after the failure")]
    Unread {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
        /// Whether the failed change was the enabling and may have been sent: the network,
        /// if the router has it, may be enabled.
        may_be_enabled: bool,
    },
}

impl NetworkAddError {
    /// The message that says what the failure left on the router, taking the network's id as
    /// `name`; none for a refusal before anything was sent.
    #[inline]
    #[must_use]
    pub const fn left(&self) -> Option<MessageKey> {
        match self {
            Self::NotCreated { source: _ } => Some(keys::DOMAINS_WIFI_NETWORK_NOT_CREATED),
            Self::Removed { source: _ } => Some(keys::DOMAINS_WIFI_NETWORK_REMOVED),
            Self::NotRemoved {
                source: _,
                removal: _,
                may_be_enabled,
            } => Some(if *may_be_enabled {
                keys::DOMAINS_WIFI_NETWORK_NOT_REMOVED_ENABLED
            } else {
                keys::DOMAINS_WIFI_NETWORK_NOT_REMOVED
            }),
            Self::NotOurs { source: _ } => Some(keys::DOMAINS_WIFI_NETWORK_NOT_OURS),
            Self::Unread {
                source: _,
                may_be_enabled,
            } => Some(if *may_be_enabled {
                keys::DOMAINS_WIFI_NETWORK_UNREAD_ENABLED
            } else {
                keys::DOMAINS_WIFI_NETWORK_UNREAD
            }),
            Self::Domain(_) => None,
        }
    }
}

/// Adds the network `spec` describes.
///
/// # Errors
///
/// As [`plan`], as [`NetworkAddError::Domain`]; a change refused before it sent anything is
/// [`NetworkAddError::NotCreated`]; any other failure is followed by the removal of the
/// network when the addition made it, and ends as [`NetworkAddError::NotCreated`],
/// [`NetworkAddError::Removed`], [`NetworkAddError::NotRemoved`], [`NetworkAddError::NotOurs`]
/// or [`NetworkAddError::Unread`], saying what is left on the router.
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the
// removal never runs.
pub(super) async fn apply(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    spec: &NetworkSpec,
) -> CoreResult<CliChangeResult, NetworkAddError> {
    let plan = plan(router, spec).await?;
    let build = request(&plan.build, "build", &plan.id)?;
    let enable = request(&plan.enable, "enable", &plan.id)?;
    let removal = request(&plan.remove, "remove", &plan.id)?;
    // Nothing is sent yet: a refusal here is no network of ours.
    changes
        .prepare(Permission::Write)
        .await
        .map_err(|source| NetworkAddError::NotCreated {
            source: Box::new(source),
        })?;
    if let Err(source) = changes.apply_cli(build).await {
        // The change prepares again before it sends: somebody else's change since the first
        // check is a conflict raised before a line went out, whatever the router holds now.
        if undo::raised_before_the_send(&source) {
            return Err(NetworkAddError::NotCreated {
                source: Box::new(source),
            });
        }
        let failed = Failed {
            plan: &plan,
            spec,
            removal,
            enabling: false,
            source,
        };
        return Err(undo::run(changes, router, failed).await);
    }
    match changes.apply_cli(enable).await {
        Ok(result) => Ok(result),
        // The build was sent: whatever stopped the enabling, the network is there to undo.
        Err(source) => {
            let failed = Failed {
                plan: &plan,
                spec,
                removal,
                enabling: true,
                source,
            };
            Err(undo::run(changes, router, failed).await)
        }
    }
}
