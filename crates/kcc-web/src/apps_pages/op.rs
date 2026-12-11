//! The changes of the page: what each is called in a route, which domain write and audit action it
//! is, and whether it asks for values or only for a confirmation.

use kcc_domain::applications;

use crate::page_kit::action::Operation;

/// One change of the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Op {
    /// Start or stop the service that runs an application.
    Service,
    /// Switch an option on or off.
    Switch,
    /// Set a value.
    Setting,
    /// Return a value to the router's default.
    SettingReset,
    /// Add an SMB share.
    ShareAdd,
    /// Remove an SMB share.
    ShareRemove,
    /// Add a DLNA directory.
    DirectoryAdd,
    /// Remove a DLNA directory.
    DirectoryRemove,
}

impl Op {
    /// Every change.
    const ALL: [Self; 8] = [
        Self::Service,
        Self::Switch,
        Self::Setting,
        Self::SettingReset,
        Self::ShareAdd,
        Self::ShareRemove,
        Self::DirectoryAdd,
        Self::DirectoryRemove,
    ];

    /// The route segment.
    pub(super) const fn slug(self) -> &'static str {
        match self {
            Self::Service => "service",
            Self::Switch => "switch",
            Self::Setting => "setting",
            Self::SettingReset => "setting-reset",
            Self::ShareAdd => "share-add",
            Self::ShareRemove => "share-remove",
            Self::DirectoryAdd => "directory-add",
            Self::DirectoryRemove => "directory-remove",
        }
    }

    /// The change named by the route segment `slug`.
    pub(super) fn from_slug(slug: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|op| op.slug() == slug)
    }

    /// Whether the change asks for values in a form; the others ask for a confirmation only.
    pub(super) const fn is_form(self) -> bool {
        match self {
            Self::Setting | Self::ShareAdd | Self::DirectoryAdd => true,
            Self::Service
            | Self::Switch
            | Self::SettingReset
            | Self::ShareRemove
            | Self::DirectoryRemove => false,
        }
    }

    /// The domain write and its audit action.
    pub(super) const fn operation(self) -> Operation {
        const APPS: &kcc_domain::DomainDescriptor = &applications::DESCRIPTOR;
        match self {
            Self::Service => Operation::write(APPS, "service", "web.apps_service"),
            Self::Switch => Operation::write(APPS, "switch", "web.apps_switch"),
            Self::Setting => Operation::write(APPS, "setting", "web.apps_setting"),
            Self::SettingReset => Operation::write(APPS, "setting", "web.apps_setting_reset"),
            Self::ShareAdd => Operation::write(APPS, "share", "web.apps_share_add"),
            Self::ShareRemove => Operation::write(APPS, "share", "web.apps_share_remove"),
            Self::DirectoryAdd => Operation::write(APPS, "directory", "web.apps_directory_add"),
            Self::DirectoryRemove => {
                Operation::write(APPS, "directory", "web.apps_directory_remove")
            }
        }
    }
}
