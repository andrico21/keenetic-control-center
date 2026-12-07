//! Dynamic DNS arguments.

use clap::{Args, Subcommand};
use kcc_app::permissions::Permission;

use super::args_domains::Toggle;

/// Dynamic DNS commands; a profile is named by its name.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum DyndnsCommand {
    /// The profiles.
    Profiles,
    /// How the router's last updates went.
    State,
    /// The services the router can update.
    Updaters,
    /// Create a profile, one option at a time with the service last; the password comes from
    /// `--password-file`, `KCC_PASSWORD` or a hidden prompt when `--password` is given.
    Create(CreateArguments),
    /// Remove a profile with everything it holds.
    Remove {
        /// Profile name.
        name: String,
    },
    /// Set or clear the service.
    Service {
        /// Profile name.
        name: String,
        /// Service, as `kcc dyndns updaters` lists it.
        value: Option<String>,
        /// Clear it: the profile is no longer updated.
        #[arg(long, conflicts_with = "value")]
        clear: bool,
    },
    /// Set or clear the domain name.
    Domain {
        /// Profile name.
        name: String,
        /// Domain name.
        value: Option<String>,
        /// Clear it.
        #[arg(long, conflicts_with = "value")]
        clear: bool,
    },
    /// Set or clear the account name.
    Username {
        /// Profile name.
        name: String,
        /// Account name.
        value: Option<String>,
        /// Clear it.
        #[arg(long, conflicts_with = "value")]
        clear: bool,
    },
    /// Set the account password (from `--password-file`, `KCC_PASSWORD` or a hidden prompt),
    /// or clear it.
    Password {
        /// Profile name.
        name: String,
        /// Clear it.
        #[arg(long)]
        clear: bool,
    },
    /// Set or clear the update URL of a custom service.
    Url {
        /// Profile name.
        name: String,
        /// Update URL.
        value: Option<String>,
        /// Clear it.
        #[arg(long, conflicts_with = "value")]
        clear: bool,
    },
    /// Send the router's address in the update request, or leave it to the service.
    SendAddress {
        /// Profile name.
        name: String,
        /// On or off.
        state: Toggle,
    },
    /// Set or clear the update interval.
    UpdateInterval {
        /// Profile name.
        name: String,
        /// Days.
        #[arg(long)]
        days: Option<u32>,
        /// Hours.
        #[arg(long)]
        hours: Option<u32>,
        /// Minutes.
        #[arg(long)]
        minutes: Option<u32>,
        /// Seconds.
        #[arg(long)]
        seconds: Option<u32>,
        /// Clear it.
        #[arg(long)]
        clear: bool,
    },
}

/// The arguments of `kcc dyndns create`.
#[derive(Debug, Args)]
#[non_exhaustive]
pub struct CreateArguments {
    /// Profile name.
    pub name: String,
    /// Service, as `kcc dyndns updaters` lists it.
    #[arg(long)]
    pub service: String,
    /// Domain name to keep up to date.
    #[arg(long)]
    pub domain: String,
    /// Account name at the service.
    #[arg(long)]
    pub username: Option<String>,
    /// Read the account password (needs `--username`).
    #[arg(long, requires = "username")]
    pub password: bool,
    /// Update URL of a custom service.
    #[arg(long)]
    pub url: Option<String>,
    /// Send the router's address in the update request.
    #[arg(long)]
    pub send_address: bool,
    /// Update interval: days.
    #[arg(long)]
    pub days: Option<u32>,
    /// Update interval: hours.
    #[arg(long)]
    pub hours: Option<u32>,
    /// Update interval: minutes.
    #[arg(long)]
    pub minutes: Option<u32>,
    /// Update interval: seconds.
    #[arg(long)]
    pub seconds: Option<u32>,
}

impl DyndnsCommand {
    /// The permission the command needs: a read for the reads, a write for every change.
    pub(crate) const fn permission(&self) -> Permission {
        match self {
            Self::Profiles | Self::State | Self::Updaters => Permission::Read,
            Self::Create(_)
            | Self::Remove { name: _ }
            | Self::Service {
                name: _,
                value: _,
                clear: _,
            }
            | Self::Domain {
                name: _,
                value: _,
                clear: _,
            }
            | Self::Username {
                name: _,
                value: _,
                clear: _,
            }
            | Self::Password { name: _, clear: _ }
            | Self::Url {
                name: _,
                value: _,
                clear: _,
            }
            | Self::SendAddress { name: _, state: _ }
            | Self::UpdateInterval {
                name: _,
                days: _,
                hours: _,
                minutes: _,
                seconds: _,
                clear: _,
            } => Permission::Write,
        }
    }
}
