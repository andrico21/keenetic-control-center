//! The monitoring reads: a radio's channels, utilisation and spectrum, and the clients'
//! traffic charts. Reads only.

use clap::{Args, Subcommand};

/// What a series read asks for.
#[derive(Debug, Clone, Args)]
#[non_exhaustive]
pub struct SeriesArgs {
    /// The attribute: `load` or `valid` for a utilisation, `active`, `dfs`, `load`, `radar`
    /// or `valid` for a spectrum, `rxbytes`, `rxspeed`, `txbytes` or `txspeed` for traffic.
    #[arg(long)]
    pub attribute: String,
    /// The detail level of the series, 0 to 11 for a client series, 0 to 3 for a utilisation, 0
    /// to 2 for a spectrum and 0 to 3 for the summary; the router's default when absent.
    #[arg(long)]
    pub detail: Option<u8>,
}

/// The monitoring commands of `wifi`.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum RadioMonitorCommand {
    /// The channels of a radio.
    Channels {
        /// Radio name, e.g. `WifiMaster0`.
        #[arg(long)]
        radio: String,
    },
    /// The utilisation of a radio's channel over time.
    Utilization {
        /// Radio name, e.g. `WifiMaster0`.
        #[arg(long)]
        radio: String,
        /// What to chart.
        #[command(flatten)]
        series: SeriesArgs,
    },
    /// The spectrum of one channel of a radio over time.
    Spectrum {
        /// Radio name, e.g. `WifiMaster0`.
        #[arg(long)]
        radio: String,
        /// Channel number.
        #[arg(long)]
        channel: u32,
        /// What to chart.
        #[command(flatten)]
        series: SeriesArgs,
    },
}

/// The traffic-chart commands of `clients`.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum ClientTrafficCommand {
    /// The clients that moved the most traffic.
    #[command(name = "traffic-summary")]
    Summary {
        /// What to rank by.
        #[command(flatten)]
        series: SeriesArgs,
        /// How many clients to ask for; at most 100 are kept.
        #[arg(long)]
        count: Option<u32>,
    },
    /// The router's traffic chart of the clients.
    #[command(name = "traffic-chart")]
    Chart,
    /// One client's traffic over time; the router must list the client.
    #[command(name = "traffic-series")]
    Series {
        /// Client MAC address.
        #[arg(long)]
        mac: String,
        /// What to chart.
        #[command(flatten)]
        series: SeriesArgs,
    },
}
