//! The Wi-Fi leaves of the simulator's CLI grammar: the options of a radio and the lines of
//! a Wi-Fi network, a `mws wlan` group.

use super::rules::{LeafRule, leaf};

/// Radio option leaves beneath `interface <radio>`.
pub(super) const RADIO_RULES: &[LeafRule] = &[
    leaf(&["tx-burst"], 1, Some(1), 1),
    leaf(&["beamforming", "explicit"], 2, Some(3), 2),
    leaf(&["beamforming", "implicit"], 2, Some(2), 2),
    leaf(&["downlink-mumimo"], 1, Some(1), 1),
    leaf(&["uplink-mumimo"], 1, Some(1), 1),
    leaf(&["downlink-ofdma"], 1, Some(1), 1),
    leaf(&["uplink-ofdma"], 1, Some(1), 1),
    leaf(&["target-waketime"], 1, Some(1), 1),
    leaf(&["spatial-reuse"], 1, Some(1), 1),
    leaf(&["vht"], 1, Some(1), 1),
    leaf(&["compatibility"], 1, Some(2), 1),
];

/// Leaves beneath `mws wlan <id>`.
pub(super) const WLAN_RULES: &[LeafRule] = &[
    leaf(&["enable"], 1, Some(1), 1),
    leaf(&["ssid", "name"], 2, Some(3), 2),
    leaf(&["wpa", "psk"], 2, Some(4), 2),
    leaf(&["encryption"], 1, Some(2), 1),
    leaf(&["bind"], 1, Some(2), 1),
    leaf(&["band"], 1, None, 1),
    leaf(&["band-steering", "enable"], 2, Some(2), 2),
    leaf(&["ft", "enable"], 2, Some(2), 2),
    leaf(&["ft", "mdid"], 2, Some(3), 2),
    leaf(&["ft", "iapp", "key"], 3, Some(4), 3),
    leaf(&["mlo", "enable"], 2, Some(2), 2),
    leaf(&["peer-isolation"], 1, Some(1), 1),
    leaf(&["rrm", "enable"], 2, Some(2), 2),
    leaf(&["wps", "enable"], 2, Some(2), 2),
];
