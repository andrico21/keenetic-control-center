//! Connection policy commands.

use clap::{Subcommand, ValueEnum};

use super::args_domains::Toggle;

/// Rate-limit directions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum DirectionChoice {
    /// Traffic entering the interface.
    Input,
    /// Traffic leaving the interface.
    Output,
}

/// Connection policy commands.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum PoliciesCommand {
    /// List policies.
    List,
    /// Create a policy.
    Create {
        /// Policy name.
        name: String,
    },
    /// Delete a policy.
    Delete {
        /// Policy name.
        name: String,
    },
    /// Set the description, or clear it when `--text` is absent.
    Description {
        /// Policy name.
        name: String,
        /// Description.
        #[arg(long)]
        text: Option<String>,
    },
    /// Permit an interface in the policy.
    Permit {
        /// Policy name.
        name: String,
        /// Interface name.
        #[arg(long)]
        interface: String,
        /// Interface order.
        #[arg(long)]
        order: Option<u32>,
        /// Remove the interface instead.
        #[arg(long)]
        remove: bool,
    },
    /// Balance traffic over several interfaces.
    Multipath {
        /// Policy name.
        name: String,
        /// On or off.
        state: Toggle,
    },
    /// Add a route owned by the policy: a network with `--mask` and `--interface`, else
    /// a host through `--gateway`.
    Route {
        /// Policy name.
        name: String,
        /// Destination network or host.
        #[arg(long)]
        destination: String,
        /// Network mask.
        #[arg(long, requires = "interface")]
        mask: Option<String>,
        /// Egress interface of a network route.
        #[arg(long)]
        interface: Option<String>,
        /// Gateway of a host route.
        #[arg(long, conflicts_with = "mask", required_unless_present = "mask")]
        gateway: Option<String>,
        /// Route metric.
        #[arg(long)]
        metric: Option<u32>,
        /// Remove the route instead.
        #[arg(long)]
        remove: bool,
    },
    /// Limit an interface's rate; automatic when `--rate` is absent.
    RateLimit {
        /// Policy name.
        name: String,
        /// Interface name.
        #[arg(long)]
        interface: String,
        /// Traffic direction.
        #[arg(long, value_enum)]
        direction: DirectionChoice,
        /// Rate.
        #[arg(long)]
        rate: Option<u32>,
        /// Remove the limit instead.
        #[arg(long)]
        remove: bool,
    },
    /// List the routes by domain list (FQDN object group) of every policy (KeeneticOS 5.2).
    DnsRoutes,
    /// Add or remove a policy's route by domain list: the list, and a gateway or an
    /// interface (KeeneticOS 5.2).
    DnsRoute {
        /// Policy name.
        name: String,
        /// The domain list (FQDN object group).
        #[arg(long)]
        group: String,
        /// Next hop address.
        #[arg(long, required_unless_present = "interface")]
        gateway: Option<String>,
        /// Egress interface.
        #[arg(long)]
        interface: Option<String>,
        /// Route automatically while the interface is up.
        #[arg(long)]
        auto: bool,
        /// Reject the traffic instead of routing it.
        #[arg(long)]
        reject: bool,
        /// Remove the route instead.
        #[arg(long)]
        remove: bool,
    },
    /// Let the policy work on its own.
    Standalone {
        /// Policy name.
        name: String,
        /// On or off.
        state: Toggle,
    },
}
