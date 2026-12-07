//! Mesh settings and automatic-update policy commands.

use clap::Subcommand;

use super::args_domains::Toggle;

/// Mesh settings commands: the backhaul, the conditional broadcast, the members' update
/// channels and the transition log.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum MeshSettingCommand {
    /// The mesh settings, the automatic-update policy included.
    Settings,
    /// The transition log: clients joining, leaving and moving between access points.
    Log {
        /// Records to read, 1 to 1000 (default 100).
        #[arg(long)]
        lines: Option<u32>,
    },
    /// Shut the Wi-Fi backhaul between members down, or bring it back (management change
    /// when switched on: needs `--yes`).
    Backhaul {
        /// On shuts the backhaul down, off returns it.
        state: Toggle,
    },
    /// Switch the conditional Wi-Fi broadcast on or off (management change when switched
    /// on: needs `--yes`).
    AutoApShutdown {
        /// On or off.
        state: Toggle,
    },
    /// Set a member's update channel.
    MemberChannel {
        /// Member id.
        member: String,
        /// Channel name, e.g. `stable`.
        channel: String,
    },
    /// Return a member's update channel to the router's default.
    RemoveMemberChannel {
        /// Member id.
        member: String,
    },
}

/// Automatic-update policy commands.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum AutoUpdateCommand {
    /// Show the automatic-update policy, or switch automatic updates on or off.
    AutoUpdate {
        /// On or off; without it the policy is shown.
        state: Option<Toggle>,
    },
    /// Return the automatic-update channel to the router's default.
    ResetAutoUpdateChannel,
    /// Remove the schedule of automatic updates.
    ClearAutoUpdateSchedule,
}
