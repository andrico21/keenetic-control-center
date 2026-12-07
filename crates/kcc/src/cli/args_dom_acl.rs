//! Wireless access list arguments.

use clap::{Subcommand, ValueEnum};
use kcc_app::permissions::Permission;
use kcc_domain::wifi::acl::AclType;

/// How a list restricts the clients of its interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum AclChoice {
    /// No restriction.
    None,
    /// A whitelist: only the listed clients may join.
    Permit,
    /// A blacklist: the listed clients may not join.
    Deny,
}

impl AclChoice {
    /// The domain's type.
    pub(crate) const fn acl_type(self) -> AclType {
        match self {
            Self::None => AclType::None,
            Self::Permit => AclType::Permit,
            Self::Deny => AclType::Deny,
        }
    }
}

/// Wireless access list commands; a list belongs to a segment (`Bridge0`) or an access point
/// (`WifiMaster0/AccessPoint0`).
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum AclCommand {
    /// The type and client addresses of every segment and access point.
    List,
    /// Set the type of a list.
    Type {
        /// Segment or access point name.
        interface: String,
        /// Type.
        #[arg(value_enum)]
        mode: AclChoice,
    },
    /// Add a client address to a list.
    Add {
        /// Segment or access point name.
        interface: String,
        /// Client MAC address.
        address: String,
    },
    /// Remove a client address from a list.
    Remove {
        /// Segment or access point name.
        interface: String,
        /// Client MAC address.
        address: String,
    },
    /// Remove every address from a list; its type stays.
    Clear {
        /// Segment or access point name.
        interface: String,
    },
}

impl AclCommand {
    /// The permission the command needs: a read for the list, a write for every change.
    pub(crate) const fn permission(&self) -> Permission {
        match self {
            Self::List => Permission::Read,
            Self::Type {
                interface: _,
                mode: _,
            }
            | Self::Add {
                interface: _,
                address: _,
            }
            | Self::Remove {
                interface: _,
                address: _,
            }
            | Self::Clear { interface: _ } => Permission::Write,
        }
    }
}
