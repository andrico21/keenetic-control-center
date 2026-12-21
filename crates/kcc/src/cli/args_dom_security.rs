//! Brute-force lockout and configuration backup commands, part of `kcc system`.

use clap::{Subcommand, ValueEnum};
use kcc_domain::system::lockout::Service;

/// A login service with a lockout policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum ServiceChoice {
    /// The FTP server.
    Ftp,
    /// The web interface and the RCI.
    Http,
    /// The Telnet server.
    Telnet,
    /// The SSH server.
    Ssh,
    /// The VPN server accounts.
    #[value(name = "vpn-server")]
    VpnServer,
}

impl ServiceChoice {
    /// The domain's service.
    pub(crate) const fn service(self) -> Service {
        match self {
            Self::Ftp => Service::Ftp,
            Self::Http => Service::Http,
            Self::Telnet => Service::Telnet,
            Self::Ssh => Service::Ssh,
            Self::VpnServer => Service::VpnServer,
        }
    }
}

/// The lockout and backup commands, part of `kcc system`.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum SecurityCommand {
    /// Show every login service's lockout policy and counters (KeeneticOS 5.2).
    Lockouts,
    /// Set a service's lockout policy from all three numbers, or `--reset` it to the router's
    /// default (5 failed sign-ins, 15 minutes, 3 minutes; it does not switch the protection off). A
    /// management change: it asks first and runs under the recovery timer.
    Lockout {
        /// The login service.
        #[arg(value_enum, ignore_case = true)]
        service: ServiceChoice,
        /// Failed sign-ins that lock a source out (4 to 20; FTP 3 to 20, the VPN server 2 to 20).
        #[arg(long, required_unless_present = "reset", conflicts_with = "reset")]
        threshold: Option<u32>,
        /// Minutes a source stays locked out (1 to 60; the VPN server 1 to 120).
        #[arg(long, required_unless_present = "reset", conflicts_with = "reset")]
        duration: Option<u32>,
        /// Minutes the failed sign-ins are counted over (1 to 10; the VPN server 1 to 20).
        #[arg(long, required_unless_present = "reset", conflicts_with = "reset")]
        window: Option<u32>,
        /// Return the service to the router's default policy.
        #[arg(long)]
        reset: bool,
    },
    /// Show the configuration backup status: whether a password is set, and the restore state.
    BackupStatus,
    /// Set the configuration backup password (read from the usual sources, never an argument),
    /// or `--reset` clears it. A password is set only while none is.
    BackupPassword {
        /// Clear the password.
        #[arg(long)]
        reset: bool,
    },
    /// Write the encrypted configuration backup image to a new file on user storage.
    BackupImage {
        /// The new file, such as `Media0:/backup.bin`.
        path: String,
    },
    /// Discard a restored configuration backup (destructive).
    BackupDiscard,
    /// Apply a restored configuration backup: the router restarts (destructive).
    BackupCommit,
}
