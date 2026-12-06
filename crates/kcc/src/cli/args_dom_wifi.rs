//! Wi-Fi network and radio option arguments.

use clap::{Subcommand, ValueEnum};
use kcc_app::permissions::Permission;
use kcc_domain::wifi::{NetworkSwitch, RadioSwitch, network_spec::NetworkEncryption};

use super::args_domains::Toggle;

/// A radio option that is a switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum RadioOptionChoice {
    /// Transmit bursting.
    TxBurst,
    /// Explicit beamforming.
    BeamformingExplicit,
    /// Implicit beamforming.
    BeamformingImplicit,
    /// Downlink multi-user MIMO.
    DownlinkMuMimo,
    /// Uplink multi-user MIMO.
    UplinkMuMimo,
    /// Downlink OFDMA.
    DownlinkOfdma,
    /// Uplink OFDMA.
    UplinkOfdma,
    /// Target wake time.
    TargetWakeTime,
    /// Spatial reuse.
    SpatialReuse,
}

impl RadioOptionChoice {
    /// The domain's switch.
    pub(crate) const fn switch(self) -> RadioSwitch {
        match self {
            Self::TxBurst => RadioSwitch::TxBurst,
            Self::BeamformingExplicit => RadioSwitch::BeamformingExplicit,
            Self::BeamformingImplicit => RadioSwitch::BeamformingImplicit,
            Self::DownlinkMuMimo => RadioSwitch::DownlinkMuMimo,
            Self::UplinkMuMimo => RadioSwitch::UplinkMuMimo,
            Self::DownlinkOfdma => RadioSwitch::DownlinkOfdma,
            Self::UplinkOfdma => RadioSwitch::UplinkOfdma,
            Self::TargetWakeTime => RadioSwitch::TargetWakeTime,
            Self::SpatialReuse => RadioSwitch::SpatialReuse,
        }
    }
}

/// A Wi-Fi network option that is a switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum NetworkOptionChoice {
    /// Band steering.
    BandSteering,
    /// 802.11r fast roaming.
    FastTransition,
    /// Multi-link operation.
    MultiLink,
    /// Isolation of the clients of the network from each other.
    ClientIsolation,
    /// 802.11k radio resource measurements.
    RadioMeasurement,
    /// Wi-Fi Protected Setup.
    ProtectedSetup,
}

impl NetworkOptionChoice {
    /// The domain's switch.
    pub(crate) const fn switch(self) -> NetworkSwitch {
        match self {
            Self::BandSteering => NetworkSwitch::BandSteering,
            Self::FastTransition => NetworkSwitch::FastTransition,
            Self::MultiLink => NetworkSwitch::MultiLink,
            Self::ClientIsolation => NetworkSwitch::ClientIsolation,
            Self::RadioMeasurement => NetworkSwitch::RadioMeasurement,
            Self::ProtectedSetup => NetworkSwitch::ProtectedSetup,
        }
    }
}

/// The security of a new network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[non_exhaustive]
pub enum NetworkEncryptionChoice {
    /// WPA2.
    Wpa2,
    /// WPA3.
    Wpa3,
}

impl WifiNetworkCommand {
    /// The permission the command needs: a read for the list, a write for every change.
    pub(crate) const fn permission(&self) -> Permission {
        match self {
            Self::List => Permission::Read,
            Self::Option {
                network: _,
                option: _,
                state: _,
            }
            | Self::MobilityDomain {
                network: _,
                domain: _,
                clear: _,
            }
            | Self::FtKey {
                network: _,
                clear: _,
            }
            | Self::Add {
                network: _,
                ssid: _,
                segment: _,
                encryption: _,
            }
            | Self::Remove { network: _ } => Permission::Write,
        }
    }
}

impl NetworkEncryptionChoice {
    /// The domain's security.
    pub(crate) const fn encryption(self) -> NetworkEncryption {
        match self {
            Self::Wpa2 => NetworkEncryption::Wpa2,
            Self::Wpa3 => NetworkEncryption::Wpa3,
        }
    }
}

/// Wi-Fi network commands; a network is a `mws wlan` group named by its id.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum WifiNetworkCommand {
    /// List the networks.
    List,
    /// Turn a network option on or off.
    Option {
        /// Network id.
        network: String,
        /// The option.
        #[arg(value_enum)]
        option: NetworkOptionChoice,
        /// On or off.
        state: Toggle,
    },
    /// Set the 802.11r mobility domain (four hexadecimal digits), or clear it.
    MobilityDomain {
        /// Network id.
        network: String,
        /// The mobility domain; omit with `--clear`.
        #[arg(required_unless_present = "clear")]
        domain: Option<String>,
        /// Remove the mobility domain.
        #[arg(long, conflicts_with = "domain")]
        clear: bool,
    },
    /// Set the 802.11r key (from `--password-file`, `KCC_PASSWORD` or a hidden prompt), or
    /// clear it.
    FtKey {
        /// Network id.
        network: String,
        /// Remove the key.
        #[arg(long)]
        clear: bool,
    },
    /// Add a network (its password from `--password-file`, `KCC_PASSWORD` or a hidden prompt).
    Add {
        /// The new network's id.
        network: String,
        /// Network name.
        ssid: String,
        /// The segment the network is bound to, e.g. `Bridge0`.
        #[arg(long)]
        segment: String,
        /// Security.
        #[arg(long, value_enum, default_value = "wpa2")]
        encryption: NetworkEncryptionChoice,
    },
    /// Remove a network.
    Remove {
        /// Network id.
        network: String,
    },
}
