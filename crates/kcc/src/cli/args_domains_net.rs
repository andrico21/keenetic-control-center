//! Domain commands: router users, routes, NAT and storage, and the component queue actions.

use clap::{Subcommand, ValueEnum};

use super::{args_dom_ipv6::Ipv6NatCommand, args_domains::Toggle};

/// Router account commands.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum RouterUsersCommand {
    /// List router accounts.
    List,
    /// Add an account (management change).
    Add {
        /// Account name.
        name: String,
        /// Service tag, e.g. `cli` or `http`; repeat for several.
        #[arg(long = "tag")]
        tags: Vec<String>,
    },
    /// Grant or revoke one service tag.
    Tag {
        /// Account name.
        name: String,
        /// Service tag.
        tag: String,
        /// Grant (`on`) or revoke (`off`).
        state: Toggle,
    },
    /// Set an account password (from `--password-file`, `KCC_PASSWORD` or a prompt).
    Passwd {
        /// Account name.
        name: String,
    },
    /// Delete an account.
    Delete {
        /// Account name.
        name: String,
    },
}

/// One static route on the command line.
#[derive(Debug, Clone, clap::Args)]
#[non_exhaustive]
pub struct RouteArgs {
    /// Destination network, host, or `default`; an IPv6 prefix with `--ipv6`.
    #[arg(long)]
    pub destination: String,
    /// IPv4 network mask.
    #[arg(long)]
    pub mask: Option<String>,
    /// Next hop.
    #[arg(long)]
    pub gateway: Option<String>,
    /// Egress interface.
    #[arg(long)]
    pub interface: Option<String>,
    /// IPv4 metric.
    #[arg(long)]
    pub metric: Option<u32>,
    /// The route is IPv6.
    #[arg(long)]
    pub ipv6: bool,
}

/// Routing commands.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum RoutesCommand {
    /// The routing table.
    List {
        /// Show the IPv6 table.
        #[arg(long)]
        ipv6: bool,
    },
    /// Add a static route.
    Add(RouteArgs),
    /// Remove one static route (guarded against router-wide clears).
    Remove(RouteArgs),
    /// VRRP tracking objects and their attachment to a VRRP group (KeeneticOS 5.2).
    Tracking {
        /// The tracking command.
        #[command(subcommand)]
        command: TrackingCommand,
    },
}

/// VRRP tracking commands.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum TrackingCommand {
    /// List the tracking objects, the VRRP groups and their attachments.
    List,
    /// Add an object that watches an interface's routing, or remove the object.
    IpRouting {
        /// Object id.
        id: String,
        /// The watched interface.
        #[arg(long, required_unless_present = "remove")]
        interface: Option<String>,
        /// Remove the object instead (a management change while a VRRP group has it attached).
        #[arg(long)]
        remove: bool,
    },
    /// Add an object that combines other objects, or remove the object.
    ListBoolean {
        /// Object id.
        id: String,
        /// Composition type.
        #[arg(long, required_unless_present = "remove")]
        composition: Option<String>,
        /// Remove the object instead (a management change while a VRRP group has it attached).
        #[arg(long)]
        remove: bool,
    },
    /// Attach an object to a VRRP group, or change its decrement (a management change).
    Attach {
        /// Object id.
        id: String,
        /// The VRRP interface.
        #[arg(long)]
        interface: String,
        /// The VRRP group, 1 to 255.
        #[arg(long)]
        group: u32,
        /// The priority taken off the group while the object is down, 1 to 255.
        #[arg(long)]
        decrement: u32,
    },
    /// Take an object off a VRRP group (a management change).
    Detach {
        /// Object id.
        id: String,
        /// The VRRP interface.
        #[arg(long)]
        interface: String,
        /// The VRRP group.
        #[arg(long)]
        group: u32,
    },
}

/// Forwarded protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum ForwardProtocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

/// One port forward on the command line.
#[derive(Debug, Clone, clap::Args)]
#[non_exhaustive]
pub struct ForwardArgs {
    /// Protocol.
    #[arg(long, value_enum)]
    pub protocol: ForwardProtocol,
    /// Inbound interface, e.g. `ISP`.
    #[arg(long)]
    pub interface: String,
    /// Inbound port.
    #[arg(long)]
    pub port: u16,
    /// LAN address to forward to.
    #[arg(long)]
    pub to_address: String,
    /// LAN port, when it differs.
    #[arg(long)]
    pub to_port: Option<u16>,
}

/// A port forward to remove, named by the whole row the router lists: the protocol and ports
/// it has, and the one target it forwards to.
#[derive(Debug, Clone, clap::Args)]
#[non_exhaustive]
pub struct RemoveForwardArgs {
    /// Protocol, when the rule names one.
    #[arg(long, value_enum)]
    pub protocol: Option<RemovedProtocol>,
    /// Inbound interface, e.g. `ISP`.
    #[arg(long, conflicts_with_all = ["network", "mask"], required_unless_present = "network")]
    pub interface: Option<String>,
    /// Inbound network address, with `--mask`, of a rule that names a network.
    #[arg(long, requires = "mask")]
    pub network: Option<String>,
    /// Mask of `--network`.
    #[arg(long, requires = "network")]
    pub mask: Option<String>,
    /// Inbound port, when the rule names one.
    #[arg(long)]
    pub port: Option<u16>,
    /// Last inbound port of a range.
    #[arg(long, requires = "port")]
    pub end_port: Option<u16>,
    /// LAN address the rule forwards to.
    #[arg(long, conflicts_with_all = ["to_host", "to_interface"])]
    pub to_address: Option<String>,
    /// Registered host (MAC address) the rule forwards to.
    #[arg(long, conflicts_with = "to_interface")]
    pub to_host: Option<String>,
    /// Interface the rule forwards to.
    #[arg(long)]
    pub to_interface: Option<String>,
    /// LAN port, when the rule names one.
    #[arg(long)]
    pub to_port: Option<u16>,
}

/// The protocols a removed port forward may name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum RemovedProtocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// TCP and UDP.
    Tcpudp,
    /// ICMP.
    Icmp,
    /// GRE.
    Gre,
    /// IP-in-IP.
    Ipip,
}

/// The connection tracking tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum ConntrackTable {
    /// IPv4 connections.
    Ipv4,
    /// IPv6 connections.
    Ipv6,
}

/// NAT commands.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum NatCommand {
    /// Running port forwards.
    Forwards,
    /// Saved port forwards.
    StartupForwards,
    /// Interfaces with NAT.
    Interfaces,
    /// One page of NAT sessions.
    Sessions {
        /// First row.
        #[arg(long, default_value_t = 0)]
        offset: usize,
    },
    /// One page of a connection tracking table (the IPv4 table is an assumed shape).
    Conntrack {
        /// The table.
        #[arg(value_enum)]
        table: ConntrackTable,
        /// First row.
        #[arg(long, default_value_t = 0)]
        offset: usize,
    },
    /// Add a port forward.
    AddForward(ForwardArgs),
    /// Remove a port forward, named by the whole row the router lists.
    RemoveForward(RemoveForwardArgs),
    /// Enable NAT on an interface.
    AddInterface {
        /// Interface name.
        name: String,
    },
    /// Disable NAT on an interface.
    RemoveInterface {
        /// Interface name.
        name: String,
    },
    /// IPv6 pinholes.
    #[command(subcommand)]
    Ipv6(Ipv6NatCommand),
}

/// Component queue actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum QueueChoice {
    /// Stage installation.
    Install,
    /// Stage removal.
    Remove,
}

/// Storage commands.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum StorageCommand {
    /// Mounted volumes.
    Media,
    /// USB devices.
    Usb,
    /// Eject a volume (destructive).
    Eject {
        /// Volume name.
        media: String,
        /// Acknowledge that the volume is the drive Entware runs from.
        #[arg(long)]
        entware_ok: bool,
    },
    /// Wipe a drive and create a swap and an ext4 partition (destructive); waits until
    /// the router reports ext4.
    Initialize {
        /// Medium name, e.g. `Media0`.
        media: String,
        /// Acknowledge that the medium is the drive Entware runs from.
        #[arg(long)]
        entware_ok: bool,
    },
    /// List a directory of the router's file system.
    Files {
        /// Directory as `<volume>:/<name>`, e.g. `Media0:/docs`.
        path: String,
    },
    /// Show the text of a file (needs the destructive permission; secrets are replaced and long
    /// text is cut).
    View {
        /// File as `<volume>:/<name>/<file>`.
        path: String,
    },
    /// Make a directory in a directory the router lists.
    Mkdir {
        /// Directory to make.
        path: String,
    },
    /// Remove an empty directory (the undo of `mkdir`).
    Rmdir {
        /// Directory to remove.
        path: String,
    },
    /// Erase a file (destructive).
    Erase {
        /// File to erase.
        path: String,
    },
    /// Copy a file; a file at the destination is replaced (destructive).
    Copy {
        /// File to copy.
        source: String,
        /// Where the copy goes.
        destination: String,
    },
    /// The file permission rows.
    Access,
    /// Set the permission of a user for a directory.
    AccessSet {
        /// Directory the router lists.
        directory: String,
        /// Router user.
        user: String,
        /// What the user may do.
        #[arg(value_enum, ignore_case = true)]
        mode: AccessModeArg,
    },
    /// Remove the permission row of a user for a directory.
    AccessRemove {
        /// Directory of the row.
        directory: String,
        /// User of the row.
        user: String,
    },
}

/// What a user may do in a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum AccessModeArg {
    /// No access.
    Forbidden,
    /// The access of the directory above.
    Inherited,
    /// Read only.
    Read,
    /// Read and write.
    #[value(name = "read/write")]
    ReadWrite,
    /// Write only.
    Write,
}
