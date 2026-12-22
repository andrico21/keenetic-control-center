//! Tunnel connection commands: PPTP, L2TP and SSTP connections and IPIP, GRE, `EoIP` and
//! IPv6-in-IPv4 tunnels.
//!
//! A password comes only from `--password-file`, `KCC_PASSWORD` or a hidden prompt; the server or
//! far end, which kcc never logs, is the `--peer` argument.

use clap::{Subcommand, ValueEnum};

use super::args_domains::Toggle;

/// The kinds of connection kcc adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum TunnelKindChoice {
    /// A PPTP client connection.
    Pptp,
    /// An L2TP client connection.
    L2tp,
    /// An SSTP client connection.
    Sstp,
    /// An IP-in-IP tunnel.
    Ipip,
    /// A GRE tunnel.
    Gre,
    /// An Ethernet-over-IP (`EoIP`) tunnel.
    Eoip,
    /// An IPv6-in-IPv4 tunnel.
    Ipv6in4,
}

/// The kinds of connection kcc imports from a profile the router fetches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum ImportKindChoice {
    /// An OpenVPN connection.
    Openvpn,
    /// A WireGuard connection.
    Wireguard,
}

/// Tunnel connection commands.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum TunnelCommand {
    /// List the tunnel connections (PPTP, L2TP, SSTP, OpenVPN, IPIP, GRE, `EoIP`, IPv6-in-IPv4).
    #[command(name = "tunnel-list")]
    List,
    /// Add a tunnel connection, built down and read back before it is brought up; a PPTP,
    /// L2TP or SSTP connection takes its password from `--password-file`, `KCC_PASSWORD` or a
    /// hidden prompt.
    #[command(name = "tunnel-add")]
    Add {
        /// The kind of connection.
        #[arg(value_enum)]
        kind: TunnelKindChoice,
        /// The new interface name: the kind's prefix and a number, e.g. `PPTP0` or `Gre0`.
        name: String,
        /// The server of a PPTP, L2TP or SSTP connection, or the far end of an IP tunnel.
        #[arg(long)]
        peer: String,
        /// The login of a PPTP, L2TP or SSTP connection.
        #[arg(long)]
        login: Option<String>,
        /// A description.
        #[arg(long)]
        description: Option<String>,
        /// The interface a PPTP, L2TP or SSTP connection is made through.
        #[arg(long)]
        via: Option<String>,
        /// The near end of an IP tunnel: an IPv4 address or an interface.
        #[arg(long)]
        source: Option<String>,
        /// The address of an IP tunnel's own interface (with `--mask`).
        #[arg(long, requires = "mask")]
        address: Option<String>,
        /// The mask of `--address`.
        #[arg(long, requires = "address")]
        mask: Option<String>,
        /// The number of an `EoIP` tunnel.
        #[arg(long)]
        eoip_id: Option<u16>,
        /// Bring the connection up once it is built and verified.
        #[arg(long)]
        up: bool,
    },
    /// Import an OpenVPN or WireGuard connection (KeeneticOS 5.2): the ROUTER fetches the
    /// profile from a URL and makes the interface from it. The URL can carry an access token, so
    /// it is never an argument: it comes from `--password-file`, `KCC_PASSWORD` or a hidden
    /// prompt. The connection is imported down and read back before `--up` brings it up; an
    /// import over an existing connection of that name replaces its keys and peers and needs
    /// `--confirm-destructive`.
    #[command(name = "import")]
    Import {
        /// The kind of connection.
        #[arg(value_enum)]
        kind: ImportKindChoice,
        /// The interface name: `OpenVPN` or `Wireguard` and a number, e.g. `Wireguard1`.
        name: String,
        /// Bring the connection up once it is imported and verified.
        #[arg(long)]
        up: bool,
    },
    /// Remove a tunnel connection; the router must list it under exactly that name.
    #[command(name = "tunnel-remove")]
    Remove {
        /// Interface name.
        name: String,
    },
    /// Bring a tunnel connection up or down; the router must list it under exactly that name.
    #[command(name = "tunnel-enable")]
    Enable {
        /// Interface name.
        name: String,
        /// On or off.
        state: Toggle,
    },
}
