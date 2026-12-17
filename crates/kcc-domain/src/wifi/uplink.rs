//! The Wi-Fi uplink: a station of the router's own radio that joins a provider's access point.
//!
//! A station is `WifiMaster<n>/WifiStation<m>`, and the router calls the feature its "wireless
//! ISP".
//!
//! A station always exists as hardware, so connecting one configures it: a network name, the
//! security and password, then bringing it up. Forgetting it is the matching removal. The
//! station's password is a secret: a read shows only whether one is set, and a plan holds it in
//! protected storage.
//!
//! Evidence: a capture of a KN-1811 on 5.1.10 lists two stations in `show interface` (type
//! `WifiStation`) and `show rc interface` (the members `encryption`, `ip`, `security-level` and
//! `standby`; a configured station adds `ssid`, `authentication` and `up`, as an access point
//! does). The answer of `show interface wps status` is assumed: the capture holds only the
//! router's refusal of the read without a station. The catalog has no station scan command
//! (`interface mobile scan` is the only scan), so kcc offers none.

pub mod add;
mod item;
mod plan;
mod read;
pub mod spec;
mod undo;

use core::result::Result as CoreResult;

use kcc_app::workflow::{ChangeSet, CliChangeRequest, CliChangeResult};
use serde::Serialize;

use self::{add::UplinkAddError, spec::UplinkSpec};
use crate::{ChangeOp, Result, RouterCtx};

/// A station as the router lists it.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub struct Uplink {
    /// The interface name, exactly as the router spells it.
    pub id: String,
    /// The radio the station belongs to: the word before the slash of its name.
    pub radio: Option<String>,
    /// Whether the configuration brings the station up.
    pub up: bool,
    /// The state the router reports.
    pub state: Option<String>,
    /// The link the router reports.
    pub link: Option<String>,
    /// Whether the station is connected to an access point, when the router says.
    pub connected: Option<bool>,
    /// The network name the station is configured for.
    pub ssid: Option<String>,
    /// The security words the configuration holds, e.g. `wpa2`.
    pub security: Vec<String>,
    /// The description.
    pub description: Option<String>,
    /// Whether a password is set; its value is never read into this model.
    pub password_set: bool,
}

impl Uplink {
    /// Whether the station holds a connection: a network name, a password, a security or an
    /// up state.
    #[inline]
    #[must_use]
    pub const fn is_configured(&self) -> bool {
        self.up || self.ssid.is_some() || self.password_set || !self.security.is_empty()
    }
}

/// The direction of a WPS push-button exchange the station takes part in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum WpsDirection {
    /// The station receives the access point's credentials.
    Receive,
    /// The station sends its credentials.
    Send,
}

impl WpsDirection {
    /// The word the router's command and the tool arguments call the direction.
    #[inline]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Receive => "receive",
            Self::Send => "send",
        }
    }

    /// The direction `word` names, in any letter case.
    #[inline]
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        [Self::Receive, Self::Send]
            .into_iter()
            .find(|direction| direction.word().eq_ignore_ascii_case(word))
    }
}

/// What `show interface wps status` reports of a station.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct WpsStatus {
    /// The status text the router gives, when it gives one.
    pub status: Option<String>,
}

/// Reads the stations of the router in name order.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
#[inline]
pub async fn read(router: &RouterCtx) -> Result<Vec<Uplink>> {
    read::uplinks(router).await
}

/// Reads the stations of the router in name order, with the `interface` node `configuration`
/// that [`crate::wifi::radios::read_configuration`] returned, so a page that reads the node for
/// the radios reads it once.
///
/// # Errors
///
/// As [`read`].
// NOT cancel-safe: see [`read`].
#[inline]
pub async fn read_with(
    router: &RouterCtx,
    configuration: Option<&serde_json::Value>,
) -> Result<Vec<Uplink>> {
    read::with(router, configuration).await
}

/// Reads the WPS status of the station listed as `typed`.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router lists no station of that name,
/// [`crate::DomainError::Validation`] when the catalog refuses the read, and the read's errors.
// NOT cancel-safe: see [`read`].
#[inline]
pub async fn wps_status(router: &RouterCtx, typed: &str) -> Result<WpsStatus> {
    read::wps_status(router, typed).await
}

/// Plans a connection: its lines and read-backs, as the one operation [`apply_connect`] sends
/// in two changes.
///
/// The plan is a management change when the station may carry kcc's own connection to the
/// router, and the verdict fails closed.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router lists no station of that name
/// (spelled exactly), [`crate::DomainError::ItemExists`] when the station already holds a
/// connection, [`crate::DomainError::Validation`] when a field breaks a rule or the catalog
/// refuses a line, and the read's errors.
// NOT cancel-safe: see [`read`].
#[inline]
pub async fn plan_connect(router: &RouterCtx, spec: &UplinkSpec) -> Result<ChangeOp> {
    plan::whole(router, spec).await
}

/// Connects the station `spec` describes, as the plan of [`plan_connect`] and the removal of
/// a connection that fails to be made.
///
/// # Errors
///
/// Returns [`UplinkAddError::Domain`] for what [`plan_connect`] refuses, and otherwise the
/// error that says what is left on the router.
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the removal
// never runs.
#[inline]
pub async fn apply_connect(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    spec: &UplinkSpec,
) -> CoreResult<CliChangeResult, UplinkAddError> {
    add::run(changes, router, spec).await
}

/// Plans forgetting the connection of the station listed as `typed`.
///
/// The station goes down and loses its network name, password, security and description. The
/// removal is a write, and a management change when the station may carry kcc's own
/// connection.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router lists no station of that name
/// or the station holds no connection, [`crate::DomainError::Validation`] when the catalog
/// refuses a line, and the read's errors.
// NOT cancel-safe: see [`read`].
#[inline]
pub async fn plan_forget(router: &RouterCtx, typed: &str) -> Result<ChangeOp> {
    item::forget(router, typed).await
}

/// Plans a WPS push-button exchange on the station listed as `typed`.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router lists no station of that name,
/// [`crate::DomainError::Validation`] when the catalog refuses the line, and the read's errors.
// NOT cancel-safe: see [`read`].
#[inline]
pub async fn plan_wps(
    router: &RouterCtx,
    typed: &str,
    direction: WpsDirection,
) -> Result<ChangeOp> {
    item::wps(router, typed, direction).await
}

/// The request that sends `operation`, a plan of the station `id`.
///
/// # Errors
///
/// Returns [`crate::DomainError::InvalidResponse`] when a line cannot be read back.
#[inline]
pub fn change_request(operation: &ChangeOp, id: &str) -> Result<CliChangeRequest> {
    plan::request(operation, "change", id)
}
