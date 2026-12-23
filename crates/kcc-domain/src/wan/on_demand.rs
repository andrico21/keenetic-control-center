//! The on-demand connection type of an Internet connection: its read, and its plans to switch it
//! and to set the time the router tries to connect.
//!
//! A connection on demand is kept down while a connection of higher priority is up, and is
//! brought up when that one fails; the router ignores the setting on an interface without a
//! priority, so only interfaces that have one are connections here. Switching the connection kcc
//! itself reaches the router through can cut it off, so such a change is a management change,
//! with its recovery timer.

use alloc::collections::BTreeMap;

use kcc_app::workflow::{PresencePredicate, VerificationSpec};
use kcc_catalog::{Risk, ValidationIssue};
use kcc_rci::ObjectName;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{classified, plan_with_risk};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx, decode, lenient, pointer, rc_nodes, read_show,
};

/// The path of the line that switches the connection type.
pub(super) const ENABLE_PATH: &str = "interface standby enable";

/// The path of the line that sets the time.
pub(super) const TIMEOUT_PATH: &str = "interface standby timeout";

/// The shortest time, in seconds, the router takes.
pub const MIN_TIMEOUT: u32 = 10;

/// The longest time, in seconds, the router takes.
pub const MAX_TIMEOUT: u32 = 3600;

/// The time, in seconds, a router tries to connect when none is set.
pub const DEFAULT_TIMEOUT: u32 = 600;

/// One Internet connection and its connection type.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct ConnectionType {
    /// The interface name, spelled as the router spells it.
    pub id: String,
    /// Whether the connection is made on demand instead of being kept up.
    pub on_demand: bool,
    /// The seconds the router tries to connect, when other than the default.
    pub timeout: Option<u32>,
}

/// The `standby.timeout` member.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Timeout {
    /// The time in seconds.
    #[serde(deserialize_with = "lenient::opt_text")]
    seconds: Option<String>,
}

/// The `standby` member of an interface of the `interface` configuration node.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Standby {
    /// Whether the connection is made on demand.
    #[serde(deserialize_with = "lenient::opt_boolean_from_text")]
    enable: Option<bool>,
    /// The configured time.
    timeout: Timeout,
}

/// The `ip` member of a configured interface, as far as the priority is read from it.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Ip {
    /// The priority, in whatever form the router keeps it.
    global: Option<Value>,
}

/// One interface of the `interface` configuration node, as far as this module reads it.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Configured {
    /// The standby settings.
    standby: Standby,
    /// The IPv4 settings.
    ip: Ip,
}

/// Reads the Internet connections with their connection type: `show interface` for the
/// interfaces the router has and the `interface` configuration node for their priorities and
/// settings.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`], [`DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
#[inline]
pub async fn read(router: &RouterCtx) -> Result<Vec<ConnectionType>> {
    let listed: BTreeMap<String, Value> = read_show(&router.client, &["show", "interface"]).await?;
    let node = rc_nodes::read(router, &[("interface", json!({}))])
        .await?
        .pop()
        .flatten();
    let mut configured: BTreeMap<String, Configured> = match &node {
        Some(tree) => decode::value(router.client.log_id(), "show rc interface", tree)?,
        None => BTreeMap::new(),
    };
    Ok(listed
        .into_keys()
        .filter_map(|id| {
            let interface = configured.remove(&id)?;
            let _priority = interface.ip.global?;
            let timeout = interface
                .standby
                .timeout
                .seconds
                .and_then(|seconds| seconds.parse().ok())
                .filter(|seconds| *seconds != DEFAULT_TIMEOUT);
            Some(ConnectionType {
                id,
                on_demand: interface.standby.enable == Some(true),
                timeout,
            })
        })
        .collect())
}

/// The read-back of the connection type of `id`.
fn type_spec(id: &str, on: bool) -> VerificationSpec {
    let path = vec!["show".to_owned(), "rc".to_owned()];
    let field = format!("/interface/{}/standby/enable", pointer::escape(id));
    if on {
        VerificationSpec::new(path, field, json!(true))
    } else {
        VerificationSpec::absent_or(path, field, json!(false))
    }
}

/// The read-back of the time of `id`: set to `seconds`, or back to the default.
fn timeout_spec(id: &str, seconds: Option<u32>) -> VerificationSpec {
    let path = vec!["show".to_owned(), "rc".to_owned()];
    let field = format!("/interface/{}/standby/timeout/seconds", pointer::escape(id));
    seconds.map_or_else(
        || VerificationSpec::absent_or(path.clone(), field.clone(), json!(DEFAULT_TIMEOUT)),
        |time| VerificationSpec::new(path.clone(), field.clone(), json!(time)),
    )
}

/// The row of `rows` the router spells `typed`.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when no connection has exactly that name.
fn row<'rows>(rows: &'rows [ConnectionType], typed: &str) -> Result<&'rows ConnectionType> {
    rows.iter()
        .find(|row| row.id == typed)
        .ok_or(DomainError::ItemAbsent)
}

/// The change `path` of the connection `id` with `body`, read back by `changed` beside the
/// priority of `id` and the settings of every other connection of `rows`.
///
/// # Errors
///
/// Returns an error when the catalog refuses the request or the management check fails.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, management classification performs read-only topology requests.
async fn planned(
    router: &RouterCtx,
    (path, body): (&str, Value),
    id: &str,
    changed: VerificationSpec,
    rows: &[ConnectionType],
) -> Result<ChangeOp> {
    let mut verify = vec![
        changed,
        VerificationSpec::presence(
            vec!["show".to_owned(), "rc".to_owned()],
            format!("/interface/{}/ip/global", pointer::escape(id)),
            PresencePredicate::Present,
        ),
    ];
    for other in rows.iter().filter(|other| other.id != id) {
        if other.on_demand {
            verify.push(type_spec(&other.id, true));
        }
        if let Some(seconds) = other.timeout {
            verify.push(timeout_spec(&other.id, Some(seconds)));
        }
    }
    let name =
        ObjectName::try_from(id.to_owned()).map_err(|_error| DomainError::InvalidResponse)?;
    let operation = plan_with_risk(router, path, &body, verify, Risk::Write)?;
    classified(router, &name, operation).await
}

/// Plans making the connection the router lists as `typed` on demand (`on`) or keeping it up.
///
/// The connection must be listed under exactly that spelling and have a priority; its row's own
/// name goes into the line, the verdict and the read-back. The read-back holds the priority of
/// the connection and the settings of every other connection beside it. The change is a
/// management change, with the recovery timer, when the connection carries kcc's own.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no connection of that name or when
/// a connection that is not on demand is to be kept up, [`DomainError::Validation`] when the
/// catalog refuses the line (a router without the command included), and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
#[inline]
pub async fn plan_enabled(router: &RouterCtx, typed: &str, on: bool) -> Result<ChangeOp> {
    let rows = read(router).await?;
    let found = row(&rows, typed)?;
    if !on && !found.on_demand {
        return Err(DomainError::ItemAbsent);
    }
    let body = if on { json!({}) } else { json!({"no": true}) };
    planned(
        router,
        (ENABLE_PATH, body),
        &found.id,
        type_spec(&found.id, on),
        &rows,
    )
    .await
}

/// Plans setting the seconds the connection `typed` tries to connect, or returning them to the
/// default with `None`.
///
/// The time is checked before anything is read: [`MIN_TIMEOUT`] to [`MAX_TIMEOUT`] seconds. The
/// connection, the read-back and the risk follow [`plan_enabled`].
///
/// # Errors
///
/// Returns [`DomainError::Validation`] for a time outside the range or that the catalog refuses,
/// [`DomainError::ItemAbsent`] when the router lists no connection of that name or when a time at
/// the default is to be reset, and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
#[inline]
pub async fn plan_timeout(
    router: &RouterCtx,
    typed: &str,
    seconds: Option<i64>,
) -> Result<ChangeOp> {
    let time = seconds
        .map(|wanted| {
            u32::try_from(wanted)
                .ok()
                .filter(|time| (MIN_TIMEOUT..=MAX_TIMEOUT).contains(time))
                .ok_or_else(|| DomainError::Validation {
                    issues: vec![ValidationIssue::InvalidValue {
                        field: "seconds".to_owned(),
                    }],
                })
        })
        .transpose()?;
    let rows = read(router).await?;
    let found = row(&rows, typed)?;
    if time.is_none() && found.timeout.is_none() {
        return Err(DomainError::ItemAbsent);
    }
    let body = time.map_or_else(|| json!({"no": true}), |value| json!({"seconds": value}));
    planned(
        router,
        (TIMEOUT_PATH, body),
        &found.id,
        timeout_spec(&found.id, time),
        &rows,
    )
    .await
}
