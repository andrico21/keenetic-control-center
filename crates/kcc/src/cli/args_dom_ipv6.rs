//! IPv6 firewall and pinhole commands.

use clap::{Args, Subcommand, ValueEnum};

use super::args_dom_admin::{AclDirection, VerdictChoice};

/// IPv6 access-list protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum Ipv6ProtocolChoice {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// `ICMPv6`.
    Icmp,
    /// Any IPv6 packet.
    Ipv6,
    /// ESP.
    Esp,
    /// AH.
    Ahp,
    /// PCP.
    Pcp,
    /// SCTP.
    Sctp,
}

/// IPv6 pinhole protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum PinholeProtocolChoice {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// TCP and UDP.
    Tcpudp,
    /// `ICMPv6`.
    Icmp6,
}

/// An IPv6 access-list rule to add or remove.
#[derive(Debug, Args)]
#[non_exhaustive]
pub struct Ipv6RuleArgs {
    /// Access-list name.
    pub acl: String,
    /// Verdict.
    #[arg(long, value_enum, default_value = "permit")]
    pub action: VerdictChoice,
    /// Protocol.
    #[arg(long, value_enum)]
    pub protocol: Ipv6ProtocolChoice,
    /// Source: `any`, an IPv6 address or an `address/length` prefix.
    #[arg(long)]
    pub source: String,
    /// Destination: `any`, an IPv6 address or an `address/length` prefix.
    #[arg(long)]
    pub destination: String,
    /// Source port (TCP and UDP rules only).
    #[arg(long)]
    pub source_port: Option<u16>,
    /// Destination port, or the first of a range (TCP and UDP rules only).
    #[arg(long)]
    pub port: Option<u16>,
    /// The last destination port of a range that starts at `--port`.
    #[arg(long)]
    pub end_port: Option<u16>,
    /// Remove exactly this rule instead.
    #[arg(long)]
    pub remove: bool,
}

/// An IPv6 access list to bind to an interface or to take off it.
#[derive(Debug, Args)]
#[non_exhaustive]
pub struct Ipv6BindArgs {
    /// Access-list name.
    pub acl: String,
    /// Interface name, as the router lists it.
    #[arg(long)]
    pub interface: String,
    /// Direction.
    #[arg(long, value_enum, default_value = "in")]
    pub direction: AclDirection,
    /// Unbind instead.
    #[arg(long)]
    pub remove: bool,
}

/// An IPv6 pinhole to add or remove.
#[derive(Debug, Args)]
#[non_exhaustive]
pub struct PinholeArgs {
    /// The MAC address of the host.
    pub mac: String,
    /// Protocol (every protocol when absent).
    #[arg(long, value_enum)]
    pub protocol: Option<PinholeProtocolChoice>,
    /// The interface the traffic arrives on, as the router lists it.
    #[arg(long)]
    pub interface: Option<String>,
    /// Port, or the first of a range (needs a TCP or UDP protocol).
    #[arg(long)]
    pub port: Option<u16>,
    /// The last port of a range that starts at `--port`.
    #[arg(long)]
    pub end_port: Option<u16>,
    /// Remove exactly this pinhole instead.
    #[arg(long)]
    pub remove: bool,
}

/// IPv6 firewall commands.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum Ipv6Command {
    /// IPv6 access lists with their rules and bindings.
    Lists,
    /// Pinholes that UPnP clients opened.
    UpnpPinholes,
    /// Add an IPv6 access-list rule.
    Rule(Ipv6RuleArgs),
    /// Bind an IPv6 access list to an interface.
    Bind(Ipv6BindArgs),
}

/// IPv6 NAT-side commands: the pinholes.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum Ipv6NatCommand {
    /// IPv6 pinholes.
    Pinholes,
    /// Add an IPv6 pinhole.
    Pinhole(PinholeArgs),
}
