//! The Wi-Fi domain's read and write operations.

use crate::{OperationDescriptor, descriptor};

/// Wi-Fi read inventory.
pub(super) const READS: &[OperationDescriptor] = &[
    descriptor::read("access_point", "show interface"),
    descriptor::read("radios", "show interface"),
    descriptor::read("stations", "show associations"),
    descriptor::read("acl", "interface mac access-list type"),
    descriptor::read("uplinks", "show interface"),
];

/// Wi-Fi write inventory.
pub(super) const WRITES: &[OperationDescriptor] = &[
    descriptor::write("ssid", "interface ssid"),
    descriptor::write("wpa_psk", "interface authentication wpa-psk"),
    descriptor::write("encryption_enable", "interface encryption enable"),
    descriptor::write("encryption_wpa2", "interface encryption wpa2"),
    descriptor::write("encryption_wpa3", "interface encryption wpa3"),
    descriptor::write("hide_ssid", "interface hide-ssid"),
    descriptor::write("up", "interface up"),
    descriptor::write("schedule", "interface schedule"),
    descriptor::write("channel", "interface channel"),
    descriptor::write("channel_width", "interface channel width"),
    descriptor::write("power", "interface power"),
    descriptor::write("country_code", "interface country-code"),
    descriptor::write("band_steering", "interface band-steering"),
    descriptor::write("standard", "interface compatibility"),
    descriptor::write("tx_burst", "interface tx-burst"),
    descriptor::write("beamforming_explicit", "interface beamforming explicit"),
    descriptor::write("beamforming_implicit", "interface beamforming implicit"),
    descriptor::write("downlink_mumimo", "interface downlink-mumimo"),
    descriptor::write("uplink_mumimo", "interface uplink-mumimo"),
    descriptor::write("downlink_ofdma", "interface downlink-ofdma"),
    descriptor::write("uplink_ofdma", "interface uplink-ofdma"),
    descriptor::write("target_waketime", "interface target-waketime"),
    descriptor::write("spatial_reuse", "interface spatial-reuse"),
    descriptor::write("network_add", "mws wlan"),
    descriptor::write("network_remove", "mws wlan"),
    descriptor::write("network_band_steering", "mws wlan band-steering enable"),
    descriptor::write("network_ft", "mws wlan ft enable"),
    descriptor::write("network_ft_mdid", "mws wlan ft mdid"),
    descriptor::write("network_ft_key", "mws wlan ft iapp key"),
    descriptor::write("network_mlo", "mws wlan mlo enable"),
    descriptor::write("network_isolation", "mws wlan peer-isolation"),
    descriptor::write("network_rrm", "mws wlan rrm enable"),
    descriptor::write("network_wps", "mws wlan wps enable"),
    descriptor::write("acl_type", "interface mac access-list type"),
    descriptor::write("acl_address", "interface mac access-list address"),
    descriptor::write("acl_clear", "interface mac access-list address"),
    descriptor::write("uplink_connect", "interface ssid"),
    descriptor::write("uplink_forget", "interface ssid"),
    descriptor::write("uplink_wps", "interface wps button"),
];
