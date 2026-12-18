//! KeenDNS remote-access and transfer-code commands.

use clap::{Subcommand, ValueEnum};

use super::args_domains::Toggle;

/// How remote access to a published web application is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum AccessChoice {
    /// Nobody from the Internet.
    None,
    /// Anybody.
    Unrestricted,
    /// Anybody who signs in with a router account.
    Password,
}

/// The protocol a published web application speaks to its LAN host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum UpstreamChoice {
    /// Plain HTTP.
    Http,
    /// HTTPS.
    Https,
    /// HTTP CONNECT.
    Connect,
}

/// The LAN host a published web application forwards to.
#[derive(Debug, Clone, clap::Args)]
#[non_exhaustive]
pub struct UpstreamArgs {
    /// Protocol.
    #[arg(long, value_enum, ignore_case = true)]
    pub protocol: UpstreamChoice,
    /// LAN host: an address, a MAC address or a host name.
    #[arg(long)]
    pub host: String,
    /// LAN host port.
    #[arg(long)]
    pub port: u16,
}

/// How the router is reached under a booked name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum BookAccess {
    /// The router chooses.
    Auto,
    /// Through the KeenDNS cloud.
    Cloud,
    /// Directly.
    Direct,
}

impl BookAccess {
    /// The router's word for the mode.
    #[inline]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Cloud => "cloud",
            Self::Direct => "direct",
        }
    }
}

/// Remote access and transfer code commands.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum KeenDnsAccessCommand {
    /// The published web applications and who may reach them.
    Access,
    /// Set who may reach a published web application from the Internet (management
    /// change: needs `--yes`).
    SetAccess {
        /// Entry name.
        name: String,
        /// The mode.
        #[arg(value_enum)]
        mode: AccessChoice,
    },
    /// Publish a web application of the home network under the KeenDNS name, private unless
    /// `--access` says otherwise (management change: needs `--yes`).
    AddProxy {
        /// Entry name.
        name: String,
        /// Where it forwards to.
        #[command(flatten)]
        upstream: UpstreamArgs,
        /// Redirect HTTP to HTTPS.
        #[arg(long)]
        ssl_redirect: bool,
        /// Publish it under the booked KeenDNS domain.
        #[arg(long)]
        ndns_domain: bool,
        /// Who may reach it from the Internet.
        #[arg(long, value_enum, ignore_case = true, default_value = "none")]
        access: AccessChoice,
    },
    /// Change where a published web application forwards to and its options (management
    /// change: needs `--yes`).
    SetProxy {
        /// Entry name.
        name: String,
        /// The new protocol; give it with `--host` and `--port`, or none of the three to keep the
        /// destination.
        #[arg(long, value_enum, ignore_case = true, requires_all = ["host", "port"])]
        protocol: Option<UpstreamChoice>,
        /// The new LAN host: an address, a MAC address or a host name.
        #[arg(long, requires_all = ["protocol", "port"])]
        host: Option<String>,
        /// The new LAN host port.
        #[arg(long, requires_all = ["protocol", "host"])]
        port: Option<u16>,
        /// Redirect HTTP to HTTPS: `on` or `off`.
        #[arg(long, value_enum, ignore_case = true)]
        ssl_redirect: Option<Toggle>,
        /// Publish it under the booked KeenDNS domain: `on` or `off`.
        #[arg(long, value_enum, ignore_case = true)]
        ndns_domain: Option<Toggle>,
    },
    /// Remove a published web application (management change: needs `--yes`).
    RemoveProxy {
        /// Entry name.
        name: String,
    },
    /// Obtain a transfer code for the booked name and show it once (needs the reveal
    /// permission and `--yes`: what the router does beyond issuing a code is not known).
    TransferCode,
}
