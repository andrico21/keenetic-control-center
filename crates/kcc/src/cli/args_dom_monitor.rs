//! Packet capture, cable test and self-test arguments.

use clap::{Args, Subcommand};
use kcc_app::permissions::Permission;

/// The fields of a capture rule; the domain validates every one before anything is sent.
#[derive(Debug, Clone, Args)]
#[non_exhaustive]
pub struct RuleArguments {
    /// Interface, spelled as `kcc interfaces list` shows it.
    pub interface: String,
    /// Direction of the captured frames: in, out or both.
    #[arg(long)]
    pub direction: Option<String>,
    /// Capture buffer in kilobytes.
    #[arg(long)]
    pub buffer_kb: Option<String>,
    /// Most data one capture writes, in kilobytes: bounds the capture.
    #[arg(long)]
    pub capture_kb: Option<String>,
    /// How long one capture runs, in milliseconds: bounds the capture.
    #[arg(long)]
    pub timeout_ms: Option<String>,
    /// Largest frame kept, in bytes.
    #[arg(long)]
    pub max_frame: Option<String>,
    /// Packet filter program, for example `tcp port 443`.
    #[arg(long)]
    pub filter: Option<String>,
    /// Listen in promiscuous mode.
    #[arg(long)]
    pub promiscuous: bool,
    /// Listen in monitor mode.
    #[arg(long)]
    pub monitor_mode: bool,
}

/// Packet capture, cable diagnostics and the self-test.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum MonitorCommand {
    /// The capture rules of the running configuration.
    Rules,
    /// How the captures stand: running or not, and their counters.
    Status,
    /// The router's self-test.
    SelfTest,
    /// Set the capture rule of an interface; it never starts the capture.
    Set(RuleArguments),
    /// Start the capture of an interface; refused while nothing bounds the capture.
    Start {
        /// Interface.
        interface: String,
    },
    /// Stop the capture of an interface and discard its rule and its data.
    Reset {
        /// Interface.
        interface: String,
    },
    /// Test the cable of an Ethernet port; it takes the port's link down for a moment.
    CableTest {
        /// Ethernet port.
        port: String,
    },
    /// The result of the last cable test of an Ethernet port.
    CableResult {
        /// Ethernet port.
        port: String,
    },
}

impl MonitorCommand {
    /// The permission the command needs: a read for the reads, the destructive permission for
    /// everything that writes a capture, a write for the cable test.
    pub(crate) const fn permission(&self) -> Permission {
        match self {
            Self::Rules | Self::Status | Self::SelfTest | Self::CableResult { port: _ } => {
                Permission::Read
            }
            Self::Set(_) | Self::Start { interface: _ } | Self::Reset { interface: _ } => {
                Permission::Destructive
            }
            Self::CableTest { port: _ } => Permission::Write,
        }
    }
}
