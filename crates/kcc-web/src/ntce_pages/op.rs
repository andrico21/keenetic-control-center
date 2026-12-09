//! The changes of the two pages: what each is called in a route, which domain write and audit
//! action it is, and which page shows its result.

use kcc_domain::ntce;

use crate::{net_pages::Tab, page_kit::action::Operation};

/// One change of the pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Op {
    /// Switch `IntelliQoS` on or off.
    Qos,
    /// Set the priority of a category.
    Priority,
    /// Return the priority of a category to the default.
    PriorityReset,
    /// Switch an analyser switch on or off.
    Flag,
    /// Set an upstream limit.
    Upstream,
    /// Remove an upstream limit.
    UpstreamRemove,
    /// Add a profile.
    ProfileAdd,
    /// Change a profile.
    ProfileEdit,
    /// Remove a profile.
    ProfileRemove,
    /// Assign a profile to a client.
    AssignHost,
    /// Take the profile of a client away.
    AssignHostRemove,
    /// Assign a profile to a segment.
    AssignInterface,
    /// Take the profile of a segment away.
    AssignInterfaceRemove,
}

impl Op {
    /// Every change.
    const ALL: [Self; 13] = [
        Self::Qos,
        Self::Priority,
        Self::PriorityReset,
        Self::Flag,
        Self::Upstream,
        Self::UpstreamRemove,
        Self::ProfileAdd,
        Self::ProfileEdit,
        Self::ProfileRemove,
        Self::AssignHost,
        Self::AssignHostRemove,
        Self::AssignInterface,
        Self::AssignInterfaceRemove,
    ];

    /// The route segment.
    pub(super) const fn slug(self) -> &'static str {
        match self {
            Self::Qos => "qos",
            Self::Priority => "priority",
            Self::PriorityReset => "priority-reset",
            Self::Flag => "flag",
            Self::Upstream => "upstream",
            Self::UpstreamRemove => "upstream-remove",
            Self::ProfileAdd => "profile-add",
            Self::ProfileEdit => "profile-edit",
            Self::ProfileRemove => "profile-remove",
            Self::AssignHost => "assign-host",
            Self::AssignHostRemove => "assign-host-remove",
            Self::AssignInterface => "assign-interface",
            Self::AssignInterfaceRemove => "assign-interface-remove",
        }
    }

    /// The change named by the route segment `slug`.
    pub(super) fn from_slug(slug: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|op| op.slug() == slug)
    }

    /// Whether the change asks for values in a form; the others ask for a confirmation only.
    pub(super) const fn is_form(self) -> bool {
        match self {
            Self::Priority
            | Self::Upstream
            | Self::ProfileAdd
            | Self::ProfileEdit
            | Self::AssignHost
            | Self::AssignInterface => true,
            Self::Qos
            | Self::PriorityReset
            | Self::Flag
            | Self::UpstreamRemove
            | Self::ProfileRemove
            | Self::AssignHostRemove
            | Self::AssignInterfaceRemove => false,
        }
    }

    /// The page the change is made from.
    pub(super) const fn tab(self) -> Tab {
        match self {
            Self::Qos
            | Self::Priority
            | Self::PriorityReset
            | Self::Flag
            | Self::Upstream
            | Self::UpstreamRemove => Tab::Qos,
            Self::ProfileAdd
            | Self::ProfileEdit
            | Self::ProfileRemove
            | Self::AssignHost
            | Self::AssignHostRemove
            | Self::AssignInterface
            | Self::AssignInterfaceRemove => Tab::AppFilter,
        }
    }

    /// The domain write and its audit action.
    pub(super) const fn operation(self) -> Operation {
        const NTCE: &kcc_domain::DomainDescriptor = &ntce::DESCRIPTOR;
        match self {
            Self::Qos => Operation::write(NTCE, "qos", "web.ntce_qos"),
            Self::Priority => Operation::write(NTCE, "qos_priority", "web.ntce_priority"),
            Self::PriorityReset => {
                Operation::write(NTCE, "qos_priority", "web.ntce_priority_reset")
            }
            Self::Flag => Operation::write(NTCE, "analyser_flag", "web.ntce_flag"),
            Self::Upstream => Operation::write(NTCE, "upstream_limit", "web.ntce_upstream"),
            Self::UpstreamRemove => {
                Operation::write(NTCE, "upstream_limit", "web.ntce_upstream_remove")
            }
            Self::ProfileAdd => Operation::write(NTCE, "profile_add", "web.ntce_profile_add"),
            Self::ProfileEdit => Operation::write(NTCE, "profile_edit", "web.ntce_profile_edit"),
            Self::ProfileRemove => {
                Operation::write(NTCE, "profile_remove", "web.ntce_profile_remove")
            }
            Self::AssignHost => Operation::write(NTCE, "assign_host", "web.ntce_assign_host"),
            Self::AssignHostRemove => {
                Operation::write(NTCE, "assign_host", "web.ntce_assign_host_remove")
            }
            Self::AssignInterface => {
                Operation::write(NTCE, "assign_interface", "web.ntce_assign_interface")
            }
            Self::AssignInterfaceRemove => {
                Operation::write(NTCE, "assign_interface", "web.ntce_assign_interface_remove")
            }
        }
    }
}
