//! The `ntce` commands: `IntelliQoS`, the traffic monitor and the application filter.

use clap::{Subcommand, ValueEnum};

use super::args_domains::Toggle;

/// A reference table of the analyser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum TableChoice {
    /// The applications the router recognises.
    Applications,
    /// The groups of applications.
    Groups,
    /// The sets of groups.
    Groupsets,
    /// The attributes of an application.
    Attributes,
    /// The operating systems of clients.
    Oses,
}

/// A switch of the analyser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum AnalyserChoice {
    /// The analyser watches its own memory use.
    MemoryWatcher,
    /// The analyser logs for debugging.
    Debug,
}

/// The direction of an upstream rate limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum DirectionChoice {
    /// What comes in through the interface.
    Input,
    /// What goes out through the interface.
    Output,
}

/// Whether a filter profile blocks what it names or allows only that.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum KindChoice {
    /// A blacklist.
    Deny,
    /// A whitelist.
    Permit,
}

/// The `ntce` commands.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum NtceCommand {
    /// Show `IntelliQoS`, the analyser's switches, the upstream limits, the application filter
    /// profiles and their assignments.
    Show,
    /// Show the analyser's counters.
    Status,
    /// List one page of a reference table of the analyser.
    Table {
        /// The table.
        #[arg(value_enum)]
        table: TableChoice,
        /// How many rows to skip.
        #[arg(long, default_value_t = 0)]
        offset: usize,
        /// How many rows to show, at most 200.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// List one page of the clients of the traffic table and what each used.
    Hosts {
        /// How many clients to skip.
        #[arg(long, default_value_t = 0)]
        offset: usize,
        /// How many clients to show, at most 50.
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
    /// Switch application classification and prioritisation (`IntelliQoS`) on or off.
    Qos {
        /// `on` or `off`.
        state: Toggle,
    },
    /// Set the priority of an `IntelliQoS` category, or return it to the default.
    QosPriority {
        /// The category, as the router lists it.
        category: String,
        /// The priority, a number from 1 up; a lower number is served first.
        #[arg(long, conflicts_with = "reset", required_unless_present = "reset")]
        priority: Option<u32>,
        /// Return the priority to the router's default.
        #[arg(long)]
        reset: bool,
    },
    /// Switch a switch of the analyser on or off.
    Analyser {
        /// The switch.
        #[arg(value_enum)]
        flag: AnalyserChoice,
        /// `on` or `off`.
        state: Toggle,
    },
    /// Limit the traffic of an interface for Smart Queue Management (a management change).
    UpstreamLimit {
        /// The interface, as the router lists it.
        #[arg(long)]
        interface: String,
        /// The direction.
        #[arg(long, value_enum)]
        direction: DirectionChoice,
        /// The rate in the router's unit, from 1 up.
        #[arg(long, conflicts_with = "auto", required_unless_present = "auto")]
        rate: Option<u32>,
        /// Let the router size the limit itself.
        #[arg(long)]
        auto: bool,
    },
    /// Remove an upstream rate limit; the router must list it.
    RemoveUpstreamLimit {
        /// The interface, as the router lists it.
        #[arg(long)]
        interface: String,
        /// The direction.
        #[arg(long, value_enum)]
        direction: DirectionChoice,
    },
    /// Application filter profiles.
    #[command(subcommand)]
    Profile(ProfileCommand),
    /// Assign an application filter profile to a client or to a segment, or take it away.
    #[command(subcommand)]
    Assign(AssignCommand),
}

/// The application filter profile commands.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum ProfileCommand {
    /// Create a profile, built and read back first, then switched on when asked.
    Add {
        /// The profile's name: one word.
        name: String,
        /// Block what it names, or allow only that.
        #[arg(long, value_enum, default_value = "deny")]
        kind: KindChoice,
        /// A description.
        #[arg(long)]
        description: Option<String>,
        /// The schedule during which the profile applies.
        #[arg(long)]
        schedule: Option<String>,
        /// The short name of an application it names; repeat for more.
        #[arg(long = "application")]
        applications: Vec<String>,
        /// The short name of a group it names; repeat for more.
        #[arg(long = "group")]
        groups: Vec<String>,
        /// Switch the profile on after it is built (firmware 5.1 and later).
        #[arg(long)]
        enable: bool,
    },
    /// Change a profile that exists.
    Edit {
        /// The profile's name, as the router lists it.
        name: String,
        /// The change.
        #[command(subcommand)]
        change: ProfileEditCommand,
    },
    /// Remove a profile that no client or segment is assigned.
    Remove {
        /// The profile's name, as the router lists it.
        name: String,
    },
}

/// One change of a profile.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum ProfileEditCommand {
    /// Block what the profile names, or allow only that.
    Kind {
        /// The kind.
        #[arg(value_enum)]
        kind: KindChoice,
    },
    /// Set the description.
    Description {
        /// The description.
        text: String,
    },
    /// Clear the description.
    ClearDescription,
    /// Hold the profile during a schedule.
    Schedule {
        /// The schedule.
        schedule: String,
    },
    /// Hold the profile always.
    ClearSchedule,
    /// Add an application, by its short name.
    AddApplication {
        /// The short name.
        application: String,
    },
    /// Remove an application, by its short name.
    RemoveApplication {
        /// The short name.
        application: String,
    },
    /// Add a group, by its short name.
    AddGroup {
        /// The short name.
        group: String,
    },
    /// Remove a group, by its short name.
    RemoveGroup {
        /// The short name.
        group: String,
    },
    /// Switch the profile on (firmware 5.1 and later); the router has no line that switches it
    /// off again.
    Enable,
}

/// The assignment commands.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum AssignCommand {
    /// Assign a profile to a client.
    Host {
        /// The client's MAC address.
        #[arg(long)]
        mac: String,
        /// The profile, as the router lists it.
        #[arg(long)]
        profile: String,
    },
    /// Take the profile of a client away; the router must list it.
    RemoveHost {
        /// The client's MAC address.
        #[arg(long)]
        mac: String,
        /// The profile the client must have.
        #[arg(long)]
        profile: Option<String>,
    },
    /// Assign a profile to a segment (a management change).
    Interface {
        /// The segment's interface, as the router lists it.
        #[arg(long)]
        interface: String,
        /// The profile, as the router lists it.
        #[arg(long)]
        profile: String,
    },
    /// Take the profile of a segment away; the router must list it.
    RemoveInterface {
        /// The segment's interface.
        #[arg(long)]
        interface: String,
        /// The profile the segment must have.
        #[arg(long)]
        profile: Option<String>,
    },
}
