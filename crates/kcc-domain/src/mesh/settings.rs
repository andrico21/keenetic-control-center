//! The mesh settings: backhaul shutdown, conditional Wi-Fi broadcast and a member's update
//! channel, with the automatic-update policy of the components domain.
//!
//! Captured on KN-1811 5.1.10 (`show rc mws`): `auto-ap-shutdown` is a flag, `member[]` rows
//! are `{member, update.channel, port[]}` and `backhaul` is an object that was empty on the
//! captured router; its `shutdown` flag is assumed by the catalog's command (`mws backhaul
//! shutdown`). Every write is one catalog-validated line, read back as that exact line in the
//! running configuration.
//!
//! Shutting the backhaul or the conditional broadcast down can cut the Wi-Fi path kcc reaches
//! the router by, and no single interface tells which, so both take the management class
//! (confirmation and the fail-safe timer); switching them off again, and a member's update
//! channel, are plain writes. A removal needs the same permission as the setting.

use alloc::vec;

use kcc_app::workflow::{CliChangeRequest, CliCommand as ValidatedCli};
use kcc_catalog::Risk;
use serde::Serialize;
use serde_json::{Value, json};

use self::raw::{Backhaul, Flag, MemberRow, node};
use super::read_members;
use crate::{
    ChangeOp, DomainError, Result, RouterCtx, cli_token, components, decode, lenient,
    planning::plan_one, rc_nodes, request_words::negated, verification,
};

mod checks;
mod raw;

/// The mesh settings of the router.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the public name is the vocabulary the Web, MCP and CLI front ends use"
)]
pub struct MeshSettings {
    /// Whether the Wi-Fi backhaul between members is shut down.
    pub backhaul_shutdown: bool,
    /// Whether the access points shut down on their own when the mesh does not need them.
    pub auto_ap_shutdown: bool,
    /// The automatic-update policy.
    pub auto_update: components::auto_update::AutoUpdate,
    /// The update channel each member has set, in the router's order.
    pub member_channels: Vec<MemberChannel>,
}

/// The update channel set for one mesh member.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct MemberChannel {
    /// The member id (`cid`).
    pub member: String,
    /// The channel, when the member has one set.
    pub channel: Option<String>,
}

/// One change of the mesh settings.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum MeshSetting {
    /// Shut the Wi-Fi backhaul down (`true`) or bring it back (`false`).
    BackhaulShutdown(bool),
    /// Switch the conditional Wi-Fi broadcast on (`true`) or off (`false`).
    AutoApShutdown(bool),
    /// Set a member's update channel, or return it to the router's default with `None`.
    MemberChannel {
        /// The member id.
        member: String,
        /// The channel, or none to remove the setting.
        channel: Option<String>,
    },
}

/// Reads the mesh settings; a configuration node the router lacks is a setting left at its
/// default.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only; cancellation changes nothing on the router.
#[inline]
#[expect(
    clippy::module_name_repetitions,
    reason = "the read is named after the settings it returns, like the reads of the other domain modules"
)]
pub async fn read_settings(router: &RouterCtx) -> Result<MeshSettings> {
    let nodes = rc_nodes::read(
        router,
        &[
            ("mws", json!({"backhaul": {}})),
            ("mws", json!({"auto-ap-shutdown": {}})),
            ("mws", json!({"member": {}})),
        ],
    )
    .await?;
    let [backhaul_node, auto_ap_node, members_node] = nodes.as_slice() else {
        return Err(DomainError::InvalidResponse);
    };
    let log = router.client.log_id();
    let backhaul: Backhaul = decode::value(
        log,
        "show rc mws backhaul",
        &node(backhaul_node.as_ref(), "backhaul", json!({})),
    )?;
    let auto_ap: Flag = decode::value(
        log,
        "show rc mws auto-ap-shutdown",
        &json!({"on": node(auto_ap_node.as_ref(), "auto-ap-shutdown", Value::Bool(false))}),
    )?;
    let rows: Vec<MemberRow> = decode::value(
        log,
        "show rc mws member",
        &lenient::rows(&node(members_node.as_ref(), "member", json!({}))),
    )?;
    Ok(MeshSettings {
        backhaul_shutdown: backhaul.shutdown,
        auto_ap_shutdown: auto_ap.on,
        auto_update: components::auto_update::read(router).await?,
        member_channels: rows
            .into_iter()
            .filter_map(|row| {
                Some(MemberChannel {
                    member: row.member?,
                    channel: row.update.channel,
                })
            })
            .collect(),
    })
}

/// Plans one mesh setting: the catalog-validated line, at the class its direction has.
///
/// A removal of a member's channel the router does not keep, and any change of a member the
/// router does not list, are refused before anything is sent: a line for an unlisted member
/// would write a setting for a mesh node that is not there.
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word, or a channel is not
/// one short name ([`DomainError::InvalidCliToken`]), when the catalog refuses the request
/// ([`DomainError::Validation`]), when the member is not listed or has no channel to remove
/// ([`DomainError::ItemAbsent`]) and when the router cannot be read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only; cancellation changes nothing on the router.
#[inline]
pub async fn plan_setting(router: &RouterCtx, setting: &MeshSetting) -> Result<ChangeOp> {
    match setting {
        MeshSetting::BackhaulShutdown(shut) => plan_flag(router, "mws backhaul shutdown", *shut),
        MeshSetting::AutoApShutdown(on) => plan_flag(router, "mws auto-ap-shutdown", *on),
        MeshSetting::MemberChannel { member, channel } => {
            cli_token::validate(member)?;
            if let Some(name) = channel {
                drop(cli_token::object_name(name)?);
            }
            let channels = require_member(router, member, channel.is_none()).await?;
            let body = channel.as_ref().map_or_else(
                || json!({"member": member, "no": true}),
                |name| json!({"member": member, "channel": name}),
            );
            let mut operation = plan_one(router, "mws member update channel", &body, Risk::Write)?;
            operation.verify = checks::channel_checks(&channels, member, channel.as_deref());
            Ok(operation)
        }
    }
}

/// A flag setting: the management class when it is switched on (it can drop a path), a
/// plain write when it is switched off.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog refuses the request.
fn plan_flag(router: &RouterCtx, path: &str, on: bool) -> Result<ChangeOp> {
    let (body, risk) = if on {
        (json!({}), Risk::Management)
    } else {
        (json!({"no": true}), Risk::Write)
    };
    plan_one(router, path, &body, risk)
}

/// Requires the router to list `member`, and, for a removal, to keep a channel for it, and
/// returns the channels the members keep.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when it does not.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn require_member(
    router: &RouterCtx,
    member: &str,
    removal: bool,
) -> Result<Vec<MemberChannel>> {
    let listed = read_members(router)
        .await?
        .iter()
        .any(|row| row.id.as_deref() == Some(member));
    let channels = read_settings(router).await?.member_channels;
    let kept = !removal
        || channels
            .iter()
            .any(|row| row.member == member && row.channel.is_some());
    if listed && kept {
        Ok(channels)
    } else {
        Err(DomainError::ItemAbsent)
    }
}

/// Whether the catalog `path` is a mesh setting rather than a member action.
pub(super) fn is_setting(path: &str) -> bool {
    matches!(
        path,
        "mws backhaul shutdown" | "mws auto-ap-shutdown" | "mws member update channel"
    )
}

/// Converts a mesh setting plan into a protected request: the line and its exact read-back.
///
/// # Errors
///
/// Returns [`DomainError::InvalidCliToken`] when an argument is not one safe CLI word, and
/// [`DomainError::InvalidResponse`] when the plan is not a mesh setting.
#[inline]
pub fn setting_request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    let request = operation
        .requests
        .first()
        .ok_or(DomainError::InvalidResponse)?;
    let value = request.value();
    let line = match request.path.as_str() {
        "mws backhaul shutdown" | "mws auto-ap-shutdown" => negated(value, request.path.clone()),
        "mws member update channel" => {
            let member = field(value, "member")?;
            let channel = value
                .get("channel")
                .and_then(Value::as_str)
                .map(cli_token::token)
                .transpose()?
                .map_or_else(String::new, |name| format!(" {name}"));
            negated(
                value,
                format!("mws member {member} update channel{channel}"),
            )
        }
        _ => return Err(DomainError::InvalidResponse),
    };
    let mut checked = verification::complete(CliChangeRequest::new(
        vec![ValidatedCli::new(line, request.clone())?],
        Vec::new(),
        operation.permission,
        json!({"operation": request.path}),
    ))?;
    checked.verify.extend(operation.verify.iter().cloned());
    Ok(checked)
}

/// The one-word text field `name` of a request body.
///
/// # Errors
///
/// Returns an error when the field is missing or is not one safe CLI word.
fn field<'body>(value: &'body Value, name: &str) -> Result<&'body str> {
    cli_token::token(
        value
            .get(name)
            .and_then(Value::as_str)
            .ok_or(DomainError::InvalidResponse)?,
    )
}
