//! Client, DHCP and segment commands.

use core::net::Ipv4Addr;

use clap::{Args, Subcommand};

use super::{
    args_dom_charts::ClientTrafficCommand,
    args_dom_speed::{ClientSpeedCommand, SegmentOptionCommand},
    args_domains::Toggle,
};

/// A hotspot policy choice: permit, deny, or a named connection policy.
#[derive(Debug, Clone, Args)]
#[group(required = true, multiple = false)]
#[non_exhaustive]
pub struct SelectionArgs {
    /// Permit network access.
    #[arg(long)]
    pub permit: bool,
    /// Deny network access.
    #[arg(long)]
    pub deny: bool,
    /// Apply this connection policy.
    #[arg(long, value_name = "POLICY")]
    pub policy: Option<String>,
}

/// Client commands; a client is named by `--mac`.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum ClientsCommand {
    /// List clients.
    List,
    /// Show one client.
    Show {
        /// Client MAC address.
        #[arg(long)]
        mac: String,
    },
    /// Register or rename a client.
    Register {
        /// Client MAC address.
        #[arg(long)]
        mac: String,
        /// Name.
        #[arg(long)]
        name: String,
    },
    /// Forget a registered client.
    Remove {
        /// Client MAC address.
        #[arg(long)]
        mac: String,
    },
    /// Permit or deny network access.
    Access {
        /// Client MAC address.
        #[arg(long)]
        mac: String,
        /// Permit (`on`) or deny (`off`).
        state: Toggle,
    },
    /// Apply a schedule.
    Schedule {
        /// Client MAC address.
        #[arg(long)]
        mac: String,
        /// Schedule name.
        schedule: String,
    },
    /// Apply a connection policy.
    Policy {
        /// Client MAC address.
        #[arg(long)]
        mac: String,
        /// Policy name.
        policy: String,
    },
    /// Set the traffic priority.
    Priority {
        /// Client MAC address.
        #[arg(long)]
        mac: String,
        /// Priority.
        priority: u8,
    },
    /// Send Wake-on-LAN.
    Wake {
        /// Client MAC address.
        #[arg(long)]
        mac: String,
    },
    /// Set the hotspot policy of unregistered clients.
    DefaultPolicy(SelectionArgs),
    /// Set the hotspot policy of one interface.
    InterfacePolicy {
        /// Interface name, e.g. `Bridge0`.
        #[arg(long)]
        interface: String,
        /// The policy.
        #[command(flatten)]
        selection: SelectionArgs,
    },
    /// The speed limits of clients and of every unregistered client.
    #[command(flatten)]
    Speed(ClientSpeedCommand),
    /// The traffic charts of clients.
    #[command(flatten)]
    Traffic(ClientTrafficCommand),
}

/// DHCP commands.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum DhcpCommand {
    /// DHCP pools.
    Pools,
    /// Static leases.
    Leases,
    /// Current bindings.
    Bindings,
    /// ARP neighbours.
    Neighbours,
    /// Add a static lease.
    StaticLease {
        /// Client MAC address.
        #[arg(long)]
        mac: String,
        /// Reserved address.
        #[arg(long)]
        address: Ipv4Addr,
    },
    /// Remove the static lease of a client; the router must list it.
    RemoveStaticLease {
        /// Client MAC address.
        #[arg(long)]
        mac: String,
    },
    /// Remove a DHCP pool; refused while it is the only pool serving a static lease.
    RemovePool {
        /// Pool name.
        name: String,
    },
    /// Create or replace a DHCP pool. Replacing an existing pool needs `--lease-seconds`
    /// and `--state`, so they are not reset; an omitted `--interface` or `--dns` keeps
    /// the pool's own.
    Pool {
        /// Pool name, e.g. `_WEBADMIN`.
        name: String,
        /// First address handed out.
        #[arg(long)]
        begin: Ipv4Addr,
        /// Last address handed out.
        #[arg(long)]
        end: Ipv4Addr,
        /// Interface the pool serves, e.g. `Bridge0`.
        #[arg(long)]
        interface: Option<String>,
        /// Advertised default router, usually the interface's own address.
        #[arg(long)]
        gateway: Ipv4Addr,
        /// Advertised DNS server; a pool takes one.
        #[arg(long = "dns")]
        dns: Vec<Ipv4Addr>,
        /// Lease time in seconds (a new pool: 86400).
        #[arg(long)]
        lease_seconds: Option<u64>,
        /// Serve (`on`, a new pool's default) or stop serving (`off`) the pool.
        #[arg(long, value_enum)]
        state: Option<Toggle>,
    },
}

/// Segment commands.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum SegmentsCommand {
    /// List segments.
    List,
    /// Create a segment: VLAN, bridge, address, DHCP pool and switch ports.
    Create {
        /// Segment number, used in the generated object names.
        id: u16,
        /// VLAN id.
        #[arg(long)]
        vlan: u16,
        /// Bridge address.
        #[arg(long)]
        address: Ipv4Addr,
        /// Bridge network mask.
        #[arg(long)]
        mask: Ipv4Addr,
        /// First DHCP address.
        #[arg(long)]
        dhcp_begin: Ipv4Addr,
        /// Last DHCP address.
        #[arg(long)]
        dhcp_end: Ipv4Addr,
        /// Switch port carrying the VLAN; repeat for several.
        #[arg(long = "port")]
        ports: Vec<String>,
        /// Access point to join to the segment.
        #[arg(long)]
        access_point: Option<String>,
        /// Connection policy to create for the segment.
        #[arg(long)]
        policy: Option<String>,
    },
    /// Delete a segment and the objects it created.
    Delete {
        /// Segment number.
        id: u16,
    },
    /// The multicast, PPPoE and IPv6 options of segments and their speed limits.
    #[command(flatten)]
    Option(SegmentOptionCommand),
}
