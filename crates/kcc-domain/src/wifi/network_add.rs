//! Adding a Wi-Fi network: its plan and its application as two changes.
//!
//! The router runs every line of a batch whatever an earlier line did, so a network sent as
//! one batch can end enabled and bound to its segment without its password. The lines that
//! build the network therefore go as one change, read back, and only a network that is built
//! and verified is enabled, as a second change. A change that fails at any point is followed
//! by the removal of the network, so none stays half made.

use core::result::Result as CoreResult;

use kcc_app::{
    permissions::Permission,
    workflow::{ChangeSet, CliChangeRequest, CliChangeResult, WorkflowError},
};
use kcc_i18n::{bundle::MessageKey, keys};

use super::{
    network_add_plan::{NetworkAddPlan, plan, request},
    network_spec::NetworkSpec,
    networks::read,
};
use crate::{DomainError, RouterCtx};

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
    /// A change failed and the router holds no network of that id.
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
    /// too: the network, never enabled unless the failure was the enabling's own, stays.
    #[error("the network was created and could not be removed")]
    NotRemoved {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
        /// Why the removal failed.
        removal: Box<WorkflowError>,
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
            } => Some(keys::DOMAINS_WIFI_NETWORK_NOT_REMOVED),
            Self::Domain(_) => None,
        }
    }
}

/// Removes the network of `plan` after `source` stopped its addition, and says what is left.
///
/// The router is read first: when it lists no such network nothing was created and nothing
/// is removed, so a network that is someone else's is never touched. A router that cannot be
/// read may hold the network, so the removal is tried.
// NOT cancel-safe: dropped before the removal is sent, the router keeps the network.
async fn undo(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    plan: &NetworkAddPlan,
    (removal, failure): (CliChangeRequest, WorkflowError),
) -> NetworkAddError {
    let source = Box::new(failure);
    let listed = read(router).await.map_or(true, |networks| {
        networks
            .iter()
            .any(|network| network.id == plan.id.as_str())
    });
    if !listed {
        return NetworkAddError::NotCreated { source };
    }
    // The failed change moved the state the conflict check compares: the removal would
    // be refused as a foreign change.
    let removed = match changes.adopt_current_state().await {
        Ok(()) => changes.apply_cli(removal).await,
        Err(unread) => Err(unread),
    };
    match removed {
        Ok(_removed) => NetworkAddError::Removed { source },
        Err(failed) => NetworkAddError::NotRemoved {
            source,
            removal: Box::new(failed),
        },
    }
}

/// Adds the network `spec` describes.
///
/// # Errors
///
/// As [`plan`], as [`NetworkAddError::Domain`]; any other failure is a
/// [`NetworkAddError::NotCreated`], [`NetworkAddError::Removed`] or
/// [`NetworkAddError::NotRemoved`] saying what is left on the router.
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
    let enabled = match changes.apply_cli(build).await {
        Ok(_built) => changes.apply_cli(enable).await,
        Err(source) => Err(source),
    };
    match enabled {
        Ok(result) => Ok(result),
        Err(source) => Err(undo(changes, router, &plan, (removal, source)).await),
    }
}
