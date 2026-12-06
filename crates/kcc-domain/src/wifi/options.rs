//! The switches of a radio and of a Wi-Fi network: their names on every surface, the catalog
//! command that sets each and where the router reports it.

use serde::Serialize;

/// A radio option that is a switch, set with `interface <radio> <words>` and unset with `no`
/// in front of it.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
#[expect(
    clippy::exhaustive_enums,
    reason = "callers match every switch; a new one has to break their build"
)]
pub enum RadioSwitch {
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

impl RadioSwitch {
    /// Every radio switch, in the order the pages list them.
    pub const ALL: [Self; 9] = [
        Self::TxBurst,
        Self::BeamformingExplicit,
        Self::BeamformingImplicit,
        Self::DownlinkMuMimo,
        Self::UplinkMuMimo,
        Self::DownlinkOfdma,
        Self::UplinkOfdma,
        Self::TargetWakeTime,
        Self::SpatialReuse,
    ];

    /// The switch with the route, command and tool word `slug`.
    #[inline]
    #[must_use]
    pub fn from_slug(slug: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|switch| switch.slug() == slug)
    }

    /// The registry operation, the route and tool word, the catalog path and the words after
    /// the interface name of the command that sets it.
    const fn row(self) -> [&'static str; 4] {
        match self {
            Self::TxBurst => ["tx-burst", "tx_burst", "interface tx-burst", "tx-burst"],
            Self::BeamformingExplicit => [
                "beamforming-explicit",
                "beamforming_explicit",
                "interface beamforming explicit",
                "beamforming explicit",
            ],
            Self::BeamformingImplicit => [
                "beamforming-implicit",
                "beamforming_implicit",
                "interface beamforming implicit",
                "beamforming implicit",
            ],
            Self::DownlinkMuMimo => [
                "downlink-mu-mimo",
                "downlink_mumimo",
                "interface downlink-mumimo",
                "downlink-mumimo",
            ],
            Self::UplinkMuMimo => [
                "uplink-mu-mimo",
                "uplink_mumimo",
                "interface uplink-mumimo",
                "uplink-mumimo",
            ],
            Self::DownlinkOfdma => [
                "downlink-ofdma",
                "downlink_ofdma",
                "interface downlink-ofdma",
                "downlink-ofdma",
            ],
            Self::UplinkOfdma => [
                "uplink-ofdma",
                "uplink_ofdma",
                "interface uplink-ofdma",
                "uplink-ofdma",
            ],
            Self::TargetWakeTime => [
                "target-wake-time",
                "target_waketime",
                "interface target-waketime",
                "target-waketime",
            ],
            Self::SpatialReuse => [
                "spatial-reuse",
                "spatial_reuse",
                "interface spatial-reuse",
                "spatial-reuse",
            ],
        }
    }

    /// The route, command and tool word of the switch, such as `tx-burst`.
    #[inline]
    #[must_use]
    pub const fn slug(self) -> &'static str {
        self.row()[0]
    }

    /// The registry write operation that sets and unsets the switch.
    #[inline]
    #[must_use]
    pub const fn operation(self) -> &'static str {
        self.row()[1]
    }

    /// The catalog path of the command that sets the switch.
    #[inline]
    #[must_use]
    pub const fn path(self) -> &'static str {
        self.row()[2]
    }

    /// The words of the command after the interface name.
    pub(super) const fn words(self) -> &'static str {
        self.row()[3]
    }
}

/// A Wi-Fi network option that is a switch, set with `mws wlan <id> <words>` and unset with
/// `no` in front of it.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
#[expect(
    clippy::exhaustive_enums,
    reason = "callers match every switch; a new one has to break their build"
)]
pub enum NetworkSwitch {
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

impl NetworkSwitch {
    /// Every network switch, in the order the pages list them.
    pub const ALL: [Self; 6] = [
        Self::BandSteering,
        Self::FastTransition,
        Self::MultiLink,
        Self::ClientIsolation,
        Self::RadioMeasurement,
        Self::ProtectedSetup,
    ];

    /// The switch with the route, command and tool word `slug`.
    #[inline]
    #[must_use]
    pub fn from_slug(slug: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|switch| switch.slug() == slug)
    }

    /// The route and tool word, the registry operation, the catalog path and the words after
    /// the network id of the command that sets it.
    const fn row(self) -> [&'static str; 4] {
        match self {
            Self::BandSteering => [
                "band-steering",
                "network_band_steering",
                "mws wlan band-steering enable",
                "band-steering enable",
            ],
            Self::FastTransition => [
                "fast-transition",
                "network_ft",
                "mws wlan ft enable",
                "ft enable",
            ],
            Self::MultiLink => [
                "multi-link",
                "network_mlo",
                "mws wlan mlo enable",
                "mlo enable",
            ],
            Self::ClientIsolation => [
                "client-isolation",
                "network_isolation",
                "mws wlan peer-isolation",
                "peer-isolation",
            ],
            Self::RadioMeasurement => [
                "radio-measurement",
                "network_rrm",
                "mws wlan rrm enable",
                "rrm enable",
            ],
            Self::ProtectedSetup => [
                "protected-setup",
                "network_wps",
                "mws wlan wps enable",
                "wps enable",
            ],
        }
    }

    /// The route and tool word of the switch, such as `band-steering`.
    #[inline]
    #[must_use]
    pub const fn slug(self) -> &'static str {
        self.row()[0]
    }

    /// The registry write operation that sets and unsets the switch.
    #[inline]
    #[must_use]
    pub const fn operation(self) -> &'static str {
        self.row()[1]
    }

    /// The catalog path of the command that sets the switch.
    #[inline]
    #[must_use]
    pub const fn path(self) -> &'static str {
        self.row()[2]
    }

    /// The words of the command after the network id.
    pub(super) const fn words(self) -> &'static str {
        self.row()[3]
    }
}
