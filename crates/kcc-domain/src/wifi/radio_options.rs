//! The options of a radio: the switches its configuration names, its Wi-Fi standard and
//! 256-QAM, and the plans that set them.
//!
//! A 5.1.10 router keeps them only in `show rc interface`, below the radio: a switch is a
//! member `true` (`false` when a `no` line turned it off), beamforming is a node of its kind
//! and the standard a list of rows naming the annex. A switch the configuration does not name
//! is at the router's default, which no read says.

use alloc::collections::BTreeMap;

use kcc_app::workflow::CliCommand as ValidatedCli;
use kcc_rci::ObjectName;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{RadioSwitch, plan::bound, radios, toggle_body};
use crate::{ChangeOp, Result, RouterCtx, lenient, planning::validate};

/// The options of one radio, as its configuration reports them.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct RadioOptions {
    /// Each switch the configuration names: `true` when it is on, `false` when a `no` line
    /// turned it off. A switch that is not listed is at the router's default.
    pub switches: BTreeMap<RadioSwitch, bool>,
    /// The Wi-Fi standard (the compatibility annex), when the configuration sets one.
    pub standard: Option<String>,
    /// Whether 256-QAM (`vht`) is on, when the configuration names it. Shown, not changed:
    /// the router's own command tree lists `vht` as an action and no `no` form of it can be
    /// validated.
    #[serde(rename = "qam-256")]
    pub qam256: Option<bool>,
}

/// Beamforming as the configuration keeps it: one member per kind.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Beamforming {
    /// Explicit beamforming.
    #[serde(deserialize_with = "lenient::opt_boolean")]
    explicit: Option<bool>,
    /// Implicit beamforming.
    #[serde(deserialize_with = "lenient::opt_boolean")]
    implicit: Option<bool>,
}

/// One row of the `compatibility` list.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Compatibility {
    /// The annex.
    #[serde(deserialize_with = "lenient::opt_text")]
    annex: Option<String>,
}

/// The option members of one radio of the `interface` configuration node.
#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct Members {
    /// Transmit bursting.
    #[serde(rename = "tx-burst", deserialize_with = "lenient::opt_boolean")]
    tx_burst: Option<bool>,
    /// Beamforming.
    beamforming: Beamforming,
    /// Downlink multi-user MIMO.
    #[serde(rename = "downlink-mumimo", deserialize_with = "lenient::opt_boolean")]
    downlink_mumimo: Option<bool>,
    /// Uplink multi-user MIMO.
    #[serde(rename = "uplink-mumimo", deserialize_with = "lenient::opt_boolean")]
    uplink_mumimo: Option<bool>,
    /// Downlink OFDMA.
    #[serde(rename = "downlink-ofdma", deserialize_with = "lenient::opt_boolean")]
    downlink_ofdma: Option<bool>,
    /// Uplink OFDMA.
    #[serde(rename = "uplink-ofdma", deserialize_with = "lenient::opt_boolean")]
    uplink_ofdma: Option<bool>,
    /// Target wake time.
    #[serde(rename = "target-waketime", deserialize_with = "lenient::opt_boolean")]
    target_waketime: Option<bool>,
    /// Spatial reuse.
    #[serde(rename = "spatial-reuse", deserialize_with = "lenient::opt_boolean")]
    spatial_reuse: Option<bool>,
    /// 256-QAM.
    #[serde(deserialize_with = "lenient::opt_boolean")]
    vht: Option<bool>,
    /// The Wi-Fi standard rows.
    compatibility: Vec<Compatibility>,
}

impl Members {
    /// The options these members report.
    pub(super) fn options(self) -> RadioOptions {
        let named = [
            (RadioSwitch::TxBurst, self.tx_burst),
            (RadioSwitch::BeamformingExplicit, self.beamforming.explicit),
            (RadioSwitch::BeamformingImplicit, self.beamforming.implicit),
            (RadioSwitch::DownlinkMuMimo, self.downlink_mumimo),
            (RadioSwitch::UplinkMuMimo, self.uplink_mumimo),
            (RadioSwitch::DownlinkOfdma, self.downlink_ofdma),
            (RadioSwitch::UplinkOfdma, self.uplink_ofdma),
            (RadioSwitch::TargetWakeTime, self.target_waketime),
            (RadioSwitch::SpatialReuse, self.spatial_reuse),
        ];
        RadioOptions {
            switches: named
                .into_iter()
                .filter_map(|(switch, on)| Some((switch, on?)))
                .collect(),
            standard: self
                .compatibility
                .into_iter()
                .find_map(|row| row.annex.filter(|annex| !annex.is_empty())),
            qam256: self.vht,
        }
    }
}

/// Plans a radio switch on or off.
///
/// The radio must be listed, so a line never names an access point, a bridge or an interface
/// the router lacks. It is a write like the radio's channel, width and power, which restart the
/// radio the same way; it carries no management risk of its own.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router lists no radio of that name,
/// [`crate::DomainError::Validation`] when the router's catalog lacks the command, and the
/// read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_radio_switch(
    router: &RouterCtx,
    name: &ObjectName,
    switch: RadioSwitch,
    enabled: bool,
) -> Result<ChangeOp> {
    radios::require(router, name).await?;
    let validated = validate(router, switch.path(), &toggle_body(enabled))?;
    let line = format!(
        "{}interface {name} {}",
        if enabled { "" } else { "no " },
        switch.words()
    );
    Ok(bound(ValidatedCli::new(line, validated)?))
}

/// Plans the Wi-Fi standard of a radio.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router lists no radio of that name,
/// [`crate::DomainError::Validation`] when the annex is not one the catalog lists or the
/// router's catalog lacks the command, and the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_radio_standard(
    router: &RouterCtx,
    name: &ObjectName,
    annex: &str,
) -> Result<ChangeOp> {
    radios::require(router, name).await?;
    let validated = validate(router, "interface compatibility", &json!({"annex": annex}))?;
    let line = format!("interface {name} compatibility {annex}");
    Ok(bound(ValidatedCli::new(line, validated)?))
}
