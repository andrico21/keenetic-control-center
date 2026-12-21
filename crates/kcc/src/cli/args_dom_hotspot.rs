//! The `hotspot` commands: the keyword filter (`ip hotspot filter`), whose profiles block the
//! domains of a keyword group for the clients and segments they are assigned to.

use clap::Subcommand;

use super::args_dom_ntce::AssignCommand;

/// The `hotspot` commands.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum HotspotCommand {
    /// The keyword filter: profiles and their assignments.
    #[command(subcommand)]
    Filter(FilterCommand),
}

/// The keyword filter commands.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum FilterCommand {
    /// Show the profiles, their assignments and the keyword groups, and whether the router has
    /// the keyword filter component.
    Show,
    /// Add a profile: built and read back, then switched on when asked, and removed again when a
    /// change fails.
    Add {
        /// The profile's name: one word.
        name: String,
        /// A description.
        #[arg(long)]
        description: Option<String>,
        /// The keyword group (`object-group`) the profile blocks, as the router lists it.
        #[arg(long)]
        object_group: Option<String>,
        /// The schedule during which the profile applies.
        #[arg(long)]
        schedule: Option<String>,
        /// Switch the profile on after it is built.
        #[arg(long)]
        enable: bool,
    },
    /// Change a profile that exists.
    Edit {
        /// The profile's name, as the router lists it.
        name: String,
        /// The change.
        #[command(subcommand)]
        change: EditCommand,
    },
    /// Remove a profile that no client or segment is assigned.
    Remove {
        /// The profile's name, as the router lists it.
        name: String,
    },
    /// Assign a profile to a client or a segment, or take the assignment away (the same
    /// commands as the application filter's).
    #[command(subcommand)]
    Assign(AssignCommand),
}

/// One change of a keyword filter profile.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum EditCommand {
    /// Set the description.
    Description {
        /// The description.
        text: String,
    },
    /// Clear the description.
    ClearDescription,
    /// Block another keyword group.
    ObjectGroup {
        /// The group, as the router lists it.
        group: String,
    },
    /// Block no keyword group.
    ClearObjectGroup,
    /// Hold the profile during a schedule.
    Schedule {
        /// The schedule.
        schedule: String,
    },
    /// Hold the profile always.
    ClearSchedule,
    /// Switch the profile on.
    Enable,
    /// Switch the profile off.
    Disable,
}
