//! What the telephony service reports about itself: its state, the phone ports, the SIP lines'
//! registrations and the handsets.
//!
//! Captured on KN-1811 5.1.10: `show nvox status` (`state`, `details[]`), `show nvox info` (the
//! versions, `plugged`, `sip_status`, `supported_codecs` and device identifiers, which kcc does
//! not keep) and `show nvox fxs-ports` (`ports.port.<id>{status, name, ...}`). Assumed, because the
//! capture holds neither: `show nvox sip-lines` and `show nvox handsets`, read as tables of rows of
//! text members (their members are shown as the router names them).

use alloc::collections::BTreeMap;

use kcc_rci::RciError;
use serde::Serialize;
use serde_json::Value;

use super::rows::{self, Page, Row};
use crate::{DomainError, Result, RouterCtx, read_show_with};

/// The most detail lines of the status a read keeps.
const MAX_DETAILS: usize = 8;

/// The members of `show nvox info` kcc keeps: versions and states, never an identifier.
const INFO: &[&str] = &[
    "plugged",
    "sip_status",
    "supported_codecs",
    "app_version",
    "sip_version",
    "tel_fw_version",
    "tel_type",
];

/// What the telephony service reports.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Live {
    /// Whether the router answers the telephony reads at all.
    pub available: bool,
    /// The service's state, as text.
    pub state: Option<String>,
    /// The lines of detail the status adds.
    pub details: Vec<String>,
    /// The versions and states of `show nvox info`.
    pub info: BTreeMap<String, String>,
    /// The phone ports and how each is doing.
    pub ports: Vec<Row>,
    /// The SIP lines and how each is registered.
    pub lines: Vec<Row>,
    /// The handsets and how each is doing.
    pub handsets: Vec<Row>,
}

/// A member of `show nvox info` as text.
fn info_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.chars().take(128).collect()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}

/// Reads `show <words>` as a JSON value.
///
/// # Errors
///
/// As [`read_show_with`].
// NOT cancel-safe: see [`read`].
async fn show(router: &RouterCtx, words: &[&str]) -> Result<Value> {
    read_show_with(&router.client, words, |_resource, body| Ok(body.clone())).await
}

/// The rows of the table `show <words>`, or none when the router answers "not found": the
/// telephony service is not there to list them.
///
/// # Errors
///
/// Returns every other failure of the read.
// NOT cancel-safe: see [`show`].
async fn table(router: &RouterCtx, words: &[&str]) -> Result<Vec<Row>> {
    match rows::read(router, words, Page::default()).await {
        Ok(found) => Ok(found.rows),
        Err(DomainError::Rci(RciError::NotFound)) => Ok(Vec::new()),
        Err(other) => Err(other),
    }
}

/// Reads what the telephony service reports, asking only for the reads the router's catalog has;
/// a router that answers "not found" for the state has no telephony service.
///
/// # Errors
///
/// Returns an error when a read the catalog lists fails or does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read-only requests; cancellation changes nothing on the router.
pub(super) async fn read(router: &RouterCtx) -> Result<Live> {
    let listed = |path: &str| router.catalog.lookup(path).is_some();
    if !listed("show nvox status") {
        return Ok(Live::default());
    }
    let status = match show(router, &["show", "nvox", "status"]).await {
        Ok(found) => found,
        Err(DomainError::Rci(RciError::NotFound)) => return Ok(Live::default()),
        Err(other) => return Err(other),
    };
    let mut live = Live {
        available: true,
        state: status.get("state").and_then(info_text),
        details: status
            .get("details")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(info_text)
            .take(MAX_DETAILS)
            .collect(),
        ..Live::default()
    };
    if listed("show nvox info") {
        let info = show(router, &["show", "nvox", "info"]).await?;
        live.info = INFO
            .iter()
            .filter_map(|name| Some(((*name).to_owned(), info_text(info.get(*name)?)?)))
            .collect();
    }
    if listed("show nvox fxs-ports") {
        live.ports = table(router, &["show", "nvox", "fxs-ports"]).await?;
    }
    if listed("show nvox sip-lines") {
        live.lines = table(router, &["show", "nvox", "sip-lines"]).await?;
    }
    if listed("show nvox handsets") {
        live.handsets = table(router, &["show", "nvox", "handsets"]).await?;
    }
    Ok(live)
}
