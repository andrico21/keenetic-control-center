//! Wi-Fi uplink commands: a station of the router's own radio connected to a provider's
//! access point.
//!
//! A password comes only from `--password-file`, `KCC_PASSWORD` or a hidden prompt, and only
//! for a network that takes one.

use clap::{Subcommand, ValueEnum};
use kcc_app::permissions::Permission;
use kcc_domain::wifi::uplink::{WpsDirection, spec::UplinkSecurity};

/// The security of the network a station connects to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum UplinkSecurityChoice {
    /// An open network, no password.
    Open,
    /// WPA2 with a password.
    Wpa2,
    /// WPA3 with a password.
    Wpa3,
    /// Opportunistic wireless encryption, no password.
    Owe,
}

impl UplinkSecurityChoice {
    /// The domain's security.
    pub(crate) const fn security(self) -> UplinkSecurity {
        match self {
            Self::Open => UplinkSecurity::Open,
            Self::Wpa2 => UplinkSecurity::Wpa2,
            Self::Wpa3 => UplinkSecurity::Wpa3,
            Self::Owe => UplinkSecurity::Owe,
        }
    }
}

/// The direction of a WPS exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum WpsDirectionChoice {
    /// The station receives the access point's credentials.
    Receive,
    /// The station sends its credentials.
    Send,
}

impl WpsDirectionChoice {
    /// The domain's direction.
    pub(crate) const fn direction(self) -> WpsDirection {
        match self {
            Self::Receive => WpsDirection::Receive,
            Self::Send => WpsDirection::Send,
        }
    }
}

/// Wi-Fi uplink commands; a station is named as the router lists it, e.g.
/// `WifiMaster0/WifiStation0`.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum WifiUplinkCommand {
    /// List the stations.
    List,
    /// Connect a station to a network, built and read back before it is brought up; a network
    /// that takes a password reads it from `--password-file`, `KCC_PASSWORD` or a hidden prompt.
    Connect {
        /// The station.
        station: String,
        /// Network name.
        ssid: String,
        /// Security of the network.
        #[arg(long, value_enum, default_value = "wpa2", ignore_case = true)]
        security: UplinkSecurityChoice,
        /// The name of the provider, kept as the station's description.
        #[arg(long)]
        provider: Option<String>,
    },
    /// Forget the connection of a station: it goes down and loses its network, password and
    /// description.
    Forget {
        /// The station.
        station: String,
    },
    /// Start a WPS push-button exchange on a station.
    Wps {
        /// The station.
        station: String,
        /// The direction of the exchange.
        #[arg(long, value_enum, default_value = "receive", ignore_case = true)]
        direction: WpsDirectionChoice,
    },
    /// Show the WPS status of a station.
    WpsStatus {
        /// The station.
        station: String,
    },
}

impl WifiUplinkCommand {
    /// The permission the command needs: a read for the listings, a write for every change.
    pub(crate) const fn permission(&self) -> Permission {
        match self {
            Self::List | Self::WpsStatus { station: _ } => Permission::Read,
            Self::Connect {
                station: _,
                ssid: _,
                security: _,
                provider: _,
            }
            | Self::Forget { station: _ }
            | Self::Wps {
                station: _,
                direction: _,
            } => Permission::Write,
        }
    }
}
