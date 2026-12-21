//! The changes of the page: what each is called in a route, which domain write and audit action
//! it is.

use kcc_domain::ntce;

use crate::page_kit::action::Operation;

/// One change of the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Op {
    /// Add a profile.
    Add,
    /// Change a profile.
    Edit,
    /// Remove a profile.
    Remove,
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
    const ALL: [Self; 7] = [
        Self::Add,
        Self::Edit,
        Self::Remove,
        Self::AssignHost,
        Self::AssignHostRemove,
        Self::AssignInterface,
        Self::AssignInterfaceRemove,
    ];

    /// The route segment.
    pub(super) const fn slug(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Edit => "edit",
            Self::Remove => "remove",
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
            Self::Add | Self::Edit | Self::AssignHost | Self::AssignInterface => true,
            Self::Remove | Self::AssignHostRemove | Self::AssignInterfaceRemove => false,
        }
    }

    /// The domain write and its audit action.
    pub(super) const fn operation(self) -> Operation {
        const NTCE: &kcc_domain::DomainDescriptor = &ntce::DESCRIPTOR;
        match self {
            Self::Add => Operation::write(NTCE, "keyword_profile_add", "web.keyword_profile_add"),
            Self::Edit => {
                Operation::write(NTCE, "keyword_profile_edit", "web.keyword_profile_edit")
            }
            Self::Remove => {
                Operation::write(NTCE, "keyword_profile_remove", "web.keyword_profile_remove")
            }
            Self::AssignHost => {
                Operation::write(NTCE, "keyword_assign_host", "web.keyword_assign_host")
            }
            Self::AssignHostRemove => Operation::write(
                NTCE,
                "keyword_assign_host",
                "web.keyword_assign_host_remove",
            ),
            Self::AssignInterface => Operation::write(
                NTCE,
                "keyword_assign_interface",
                "web.keyword_assign_interface",
            ),
            Self::AssignInterfaceRemove => Operation::write(
                NTCE,
                "keyword_assign_interface",
                "web.keyword_assign_interface_remove",
            ),
        }
    }
}
