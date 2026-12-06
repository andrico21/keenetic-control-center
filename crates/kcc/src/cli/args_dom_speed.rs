//! The speed-limit and segment-option commands, flattened into `clients` and `segments`.

use clap::{Subcommand, ValueEnum};

use super::args_domains::Toggle;

/// The speed-limit commands of `clients`.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum ClientSpeedCommand {
    /// List the speed limits of clients, of every unregistered client and of segments.
    SpeedLimits,
    /// Limit the speed of a client, or change its limit.
    SpeedLimit {
        /// Client MAC address.
        #[arg(long)]
        mac: String,
        /// Rate in kilobits per second, for both directions unless `--upstream` is given.
        #[arg(long)]
        rate: u32,
        /// Upload rate in kilobits per second of an asymmetric limit.
        #[arg(long)]
        upstream: Option<u32>,
        /// Schedule during which the limit holds.
        #[arg(long)]
        schedule: Option<String>,
    },
    /// Remove the speed limit of a client; the router must list it.
    RemoveSpeedLimit {
        /// Client MAC address.
        #[arg(long)]
        mac: String,
    },
    /// Limit the speed of every unregistered client, or change that limit.
    SpeedLimitUnregistered {
        /// Rate in kilobits per second, for both directions unless `--upstream` is given.
        #[arg(long)]
        rate: u32,
        /// Upload rate in kilobits per second of an asymmetric limit.
        #[arg(long)]
        upstream: Option<u32>,
    },
    /// Remove the speed limit of unregistered clients; the router must list it.
    RemoveSpeedLimitUnregistered,
}

/// The option commands of `segments`: the multicast, PPPoE and IPv6 options, and a segment's
/// speed limit.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum SegmentOptionCommand {
    /// Show the multicast DNS relay, the IGMP proxy and its roles, the PPPoE pass-through,
    /// the IPv6 subnets, the content filters of interfaces and the speed limits.
    Options,
    /// Switch the multicast DNS relay on or off, or enforce it.
    Mdns {
        /// Relay multicast DNS between segments: `on` or `off`.
        #[arg(long, value_enum)]
        relay: Option<Toggle>,
        /// Relay even where the router would not: `on` or `off`.
        #[arg(long, value_enum)]
        enforce: Option<Toggle>,
    },
    /// Set the IGMP proxy's fast leave or pin its IGMP version.
    IgmpProxy {
        /// Leave a multicast group at once when a viewer asks: `on` or `off`.
        #[arg(long, value_enum)]
        fast_leave: Option<Toggle>,
        /// Pin the IGMP version, or `auto` to let the router negotiate.
        #[arg(long, value_enum)]
        igmp_version: Option<IgmpVersionChoice>,
    },
    /// Give an interface an IGMP proxy role (IPTV), or take it away.
    IgmpRole {
        /// Interface name, e.g. `Bridge0`.
        #[arg(long)]
        interface: String,
        /// The role.
        #[arg(long, value_enum)]
        role: IgmpRoleChoice,
        /// Give the role (`on`) or take it away (`off`).
        state: Toggle,
    },
    /// Let PPPoE frames pass between a WAN interface and a segment.
    PppoePass {
        /// The interface facing the provider.
        #[arg(long)]
        wan: String,
        /// The segment's interface.
        #[arg(long)]
        lan: String,
    },
    /// Stop the PPPoE pass-through; the router must list one.
    RemovePppoePass,
    /// Create an IPv6 subnet on a segment, or change it.
    Ipv6Subnet {
        /// Subnet name, e.g. `Default`.
        name: String,
        /// The segment's interface the subnet is bound to.
        #[arg(long)]
        interface: String,
        /// How addresses are handed out.
        #[arg(long, value_enum)]
        mode: Option<Ipv6ModeChoice>,
        /// Prefix length, 1 to 128.
        #[arg(long)]
        prefix_length: Option<u8>,
        /// The delegated prefix the subnet is cut from.
        #[arg(long)]
        delegate: Option<u16>,
        /// The subnet's number.
        #[arg(long)]
        number: Option<u16>,
    },
    /// Remove an IPv6 subnet; the router must list it.
    RemoveIpv6Subnet {
        /// Subnet name.
        name: String,
    },
    /// Limit the speed of a segment, or change its limit.
    SpeedLimit {
        /// The segment's interface, e.g. `Bridge1`.
        #[arg(long)]
        interface: String,
        /// Rate in kilobits per second, for both directions unless `--upstream` is given.
        #[arg(long)]
        rate: u32,
        /// Upload rate in kilobits per second of an asymmetric limit.
        #[arg(long)]
        upstream: Option<u32>,
        /// Schedule during which the limit holds.
        #[arg(long)]
        schedule: Option<String>,
    },
    /// Remove the speed limit of a segment; the router must list it.
    RemoveSpeedLimit {
        /// The segment's interface.
        #[arg(long)]
        interface: String,
    },
}

/// The IGMP versions a router can be pinned to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum IgmpVersionChoice {
    /// IGMP version 1.
    #[value(name = "igmp-v1")]
    V1,
    /// IGMP version 2.
    #[value(name = "igmp-v2")]
    V2,
    /// Let the router negotiate.
    Auto,
}

/// The roles of an interface in the IGMP proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum IgmpRoleChoice {
    /// Faces the multicast source.
    Upstream,
    /// Faces the viewers.
    Downstream,
    /// Forks the group to the interface's own listeners.
    Fork,
}

/// How an IPv6 subnet hands out addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum Ipv6ModeChoice {
    /// Stateless address autoconfiguration.
    Slaac,
    /// `DHCPv6`.
    Dhcp,
}
