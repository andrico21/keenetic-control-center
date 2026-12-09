//! KeenDNS remote-access and transfer-code commands.

use clap::{Subcommand, ValueEnum};

/// How remote access to a published web application is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum AccessChoice {
    /// Nobody from the Internet.
    None,
    /// Anybody.
    Unrestricted,
    /// Anybody who signs in with a router account.
    Password,
}

/// How the router is reached under a booked name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum BookAccess {
    /// The router chooses.
    Auto,
    /// Through the KeenDNS cloud.
    Cloud,
    /// Directly.
    Direct,
}

impl BookAccess {
    /// The router's word for the mode.
    #[inline]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Cloud => "cloud",
            Self::Direct => "direct",
        }
    }
}

/// Remote access and transfer code commands.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum KeenDnsAccessCommand {
    /// The published web applications and who may reach them.
    Access,
    /// Set who may reach a published web application from the Internet (management
    /// change: needs `--yes`).
    SetAccess {
        /// Entry name.
        name: String,
        /// The mode.
        #[arg(value_enum)]
        mode: AccessChoice,
    },
    /// Remove a published web application (management change: needs `--yes`).
    RemoveProxy {
        /// Entry name.
        name: String,
    },
    /// Obtain a transfer code for the booked name and show it once (needs the reveal
    /// permission and `--yes`: what the router does beyond issuing a code is not known).
    TransferCode,
}
