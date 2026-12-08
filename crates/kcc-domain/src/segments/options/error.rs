//! How a change of an option that did not complete ended, and what it left on the router.

use kcc_app::workflow::WorkflowError;
use kcc_i18n::{bundle::MessageKey, keys};

use crate::DomainError;

/// How a change of an option failed.
///
/// An IPv6 subnet is added as two changes, and a failure of either is followed by the removal
/// of the subnet this call created, when the router still holds what the call set, so the
/// variants after [`OptionError::Workflow`] say what the router holds now.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the public name is the vocabulary the Web, MCP and CLI front ends use"
)]
pub enum OptionError {
    /// The change was refused before anything was sent.
    #[error(transparent)]
    Domain(#[from] DomainError),
    /// A change failed and no subnet addition is left behind: the workflow's own error.
    #[error(transparent)]
    Workflow(#[from] WorkflowError),
    /// An addition failed and no subnet of the addition is on the router: the failure was
    /// raised before the first line was sent, or the router lists no subnet of that name.
    #[error("the IPv6 subnet {name} was not created")]
    NotCreated {
        /// The subnet's name.
        name: String,
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// The subnet was there before the call, so nothing was removed: the change may have
    /// applied in part.
    #[error("the IPv6 subnet {name} existed before and may be changed only in part")]
    Existing {
        /// The subnet's name.
        name: String,
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// An addition failed after the router had created the subnet, and the subnet was removed
    /// again.
    #[error("the IPv6 subnet {name} was created and removed again")]
    Removed {
        /// The subnet's name.
        name: String,
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// An addition failed after the router had created the subnet, and the removal failed
    /// too: the subnet stays.
    #[error("the IPv6 subnet {name} was created and could not be removed")]
    NotRemoved {
        /// The subnet's name.
        name: String,
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
        /// Why the removal failed.
        removal: Box<WorkflowError>,
    },
    /// An addition failed and the router lists a subnet of that name that the call did not
    /// create, or that was changed after it was built: nothing was removed.
    #[error("an IPv6 subnet {name} exists that this change did not make")]
    NotOurs {
        /// The subnet's name.
        name: String,
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// An addition failed and the router could not be read afterwards, so it is not known
    /// whether the subnet exists: nothing was removed.
    #[error("it is not known whether the IPv6 subnet {name} exists")]
    Unread {
        /// The subnet's name.
        name: String,
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
}

impl OptionError {
    /// The message that says what the failure left on the router, with the subnet's name it
    /// names; none when nothing was left or the change was refused before it was sent.
    #[inline]
    #[must_use]
    pub fn left(&self) -> Option<(MessageKey, &str)> {
        match self {
            Self::NotCreated { name, source: _ } => {
                Some((keys::DOMAINS_IPV6_SUBNET_NOT_CREATED, name))
            }
            Self::Existing { name, source: _ } => Some((keys::DOMAINS_IPV6_SUBNET_EXISTING, name)),
            Self::Removed { name, source: _ } => Some((keys::DOMAINS_IPV6_SUBNET_REMOVED, name)),
            Self::NotRemoved {
                name,
                source: _,
                removal: _,
            } => Some((keys::DOMAINS_IPV6_SUBNET_NOT_REMOVED, name)),
            Self::NotOurs { name, source: _ } => Some((keys::DOMAINS_IPV6_SUBNET_NOT_OURS, name)),
            Self::Unread { name, source: _ } => Some((keys::DOMAINS_IPV6_SUBNET_UNREAD, name)),
            Self::Domain(_) | Self::Workflow(_) => None,
        }
    }
}

impl From<OptionError> for WorkflowError {
    /// The workflow's words for a failed option change: the error that stopped it, or the
    /// planning failure through the domain's one mapping.
    #[inline]
    fn from(error: OptionError) -> Self {
        match error {
            OptionError::Domain(domain) => domain.into(),
            OptionError::Workflow(workflow) => workflow,
            OptionError::NotCreated { name: _, source }
            | OptionError::Existing { name: _, source }
            | OptionError::Removed { name: _, source }
            | OptionError::NotOurs { name: _, source }
            | OptionError::Unread { name: _, source }
            | OptionError::NotRemoved {
                name: _,
                source,
                removal: _,
            } => *source,
        }
    }
}
