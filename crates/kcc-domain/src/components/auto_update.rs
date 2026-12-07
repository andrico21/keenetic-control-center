//! The automatic-update policy of the router: `components auto-update`.
//!
//! `show rc components auto-update` answers `{channel, disable}` on KN-1811 5.1.10 (captured);
//! the schedule member is assumed to be `schedule` by the catalog's argument name. A router
//! that keeps no `disable` line updates itself.

use kcc_catalog::Risk;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    ChangeOp, DomainError, Result, RouterCtx, cli_token, decode, lenient,
    planning::plan_one,
    rc_nodes,
    request_words::{first_argument, negated},
};

/// What the router does about updates on its own.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct AutoUpdate {
    /// Whether the router checks for and installs updates by itself.
    pub enabled: bool,
    /// The update channel, when one is set.
    pub channel: Option<String>,
    /// The schedule the updates follow, when one is set.
    pub schedule: Option<String>,
}

/// The router's members of `components auto-update`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Raw {
    /// `auto-update disable`.
    #[serde(deserialize_with = "lenient::boolean")]
    disable: bool,
    /// `auto-update channel`.
    #[serde(deserialize_with = "lenient::opt_text")]
    channel: Option<String>,
    /// `auto-update schedule`.
    #[serde(deserialize_with = "lenient::opt_text")]
    schedule: Option<String>,
}

/// Reads the automatic-update policy; a router that keeps none (the configuration node is
/// "not found") updates itself with no channel and no schedule set.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn read(router: &RouterCtx) -> Result<AutoUpdate> {
    let nodes = rc_nodes::read(router, &[("components", json!({"auto-update": {}}))]).await?;
    let node = nodes
        .into_iter()
        .next()
        .flatten()
        .and_then(|components| components.get("auto-update").cloned())
        .unwrap_or_else(|| json!({}));
    let raw: Raw = decode::value(
        router.client.log_id(),
        "show rc components auto-update",
        &node,
    )?;
    Ok(AutoUpdate {
        enabled: !raw.disable,
        channel: raw.channel,
        schedule: raw.schedule,
    })
}

/// Plans switching automatic updates on or off (`components auto-update disable`, or its
/// `no` form).
///
/// # Errors
///
/// Returns an error when the catalog refuses the request ([`DomainError::Validation`]).
#[inline]
pub fn plan_enabled(router: &RouterCtx, enabled: bool) -> Result<ChangeOp> {
    let body = if enabled {
        json!({"no": true})
    } else {
        json!({})
    };
    plan_one(router, "components auto-update disable", &body, Risk::Write)
}

/// Plans returning the update channel to the router's default (`no components auto-update
/// channel`).
///
/// # Errors
///
/// Returns an error when the catalog refuses the request ([`DomainError::Validation`]).
#[inline]
pub fn plan_channel_reset(router: &RouterCtx) -> Result<ChangeOp> {
    plan_one(
        router,
        "components auto-update channel",
        &json!({"no": true}),
        Risk::Write,
    )
}

/// Plans removing the update schedule (`no components auto-update schedule`).
///
/// # Errors
///
/// Returns an error when the catalog refuses the request ([`DomainError::Validation`]).
#[inline]
pub fn plan_schedule_clear(router: &RouterCtx) -> Result<ChangeOp> {
    plan_one(
        router,
        "components auto-update schedule",
        &json!({"no": true}),
        Risk::Write,
    )
}

/// Refuses removing a channel or a schedule the router does not keep, before anything is
/// sent; any other plan passes unread.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the plan removes a channel or schedule that is
/// not set, and the read's error when the router cannot be read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read; cancellation changes nothing on the router.
#[inline]
pub async fn require_listed(router: &RouterCtx, operation: &ChangeOp) -> Result<()> {
    let Some(request) = operation.requests.first() else {
        return Ok(());
    };
    if request.value().get("no").and_then(Value::as_bool) != Some(true) {
        return Ok(());
    }
    let current = read(router).await?;
    let kept = match request.path.as_str() {
        "components auto-update channel" => current.channel.is_some(),
        "components auto-update schedule" => current.schedule.is_some(),
        _ => return Ok(()),
    };
    if kept {
        Ok(())
    } else {
        Err(DomainError::ItemAbsent)
    }
}

/// The policy line of a validated request, `no` prefix included, for the workflow.
///
/// # Errors
///
/// Returns [`DomainError::InvalidCliToken`] when an argument is not one safe CLI word.
pub(super) fn line(path: &str, value: &Value) -> Result<String> {
    let argument = first_argument(value)
        .and_then(Value::as_str)
        .map(cli_token::token)
        .transpose()?;
    let positive = argument.map_or_else(|| path.to_owned(), |word| format!("{path} {word}"));
    Ok(negated(value, positive))
}
