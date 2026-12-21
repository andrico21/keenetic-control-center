//! `kcc_ntce_write`: `IntelliQoS`, the upstream rate limits, the application filter profiles and
//! their assignments, and the keyword filter profiles and their assignments.
//!
//! Every value is checked by the domain planner the Web and the CLI use; this file only parses
//! the words of an operation. An operation that adds an item has its removal beside it.

mod keyword;
mod plan;

use kcc_app::workflow::WorkflowError;
use kcc_domain::ntce::{self, profile_add::ProfileSpec};
use kcc_i18n::bundle::MessageKey;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use self::plan::{kind, plan};
use super::common::{
    Opened, applied, apply, apply_cli, check_op, check_remove, object, open, text,
};
use crate::{
    KccMcp, McpFailure,
    domains::table::Area,
    support::{
        errors::{map_domain, map_workflow},
        route::parse,
    },
};

/// `ntce` write operations.
pub(super) const NTCE_OPS: &[&str] = &[
    "qos",
    "qos_priority",
    "analyser_flag",
    "upstream_limit",
    "profile_add",
    "profile_edit",
    "profile_remove",
    "assign_host",
    "assign_interface",
    "keyword_profile_add",
    "keyword_profile_edit",
    "keyword_profile_remove",
    "keyword_assign_host",
    "keyword_assign_interface",
];

/// The operations that also remove: `remove: true` resets a priority, removes an upstream limit
/// or takes an assignment away.
const REMOVING: &[&str] = &[
    "qos_priority",
    "upstream_limit",
    "assign_host",
    "assign_interface",
    "keyword_assign_host",
    "keyword_assign_interface",
];

/// Arguments of `kcc_ntce_write`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct NtceInput {
    /// Router profile id.
    host: String,
    /// Write operation.
    op: String,
    /// Confirms a management change: an upstream rate limit, or a profile assigned to a
    /// segment.
    #[serde(default)]
    confirm: bool,
    /// `qos` (on or off), `analyser_flag` (on or off), `profile_add` and `keyword_profile_add`
    /// (switch the profile on after it is built).
    #[serde(default)]
    enabled: Option<bool>,
    /// The analyser switch for `analyser_flag`: `memory_watcher` or `debug`.
    #[serde(default)]
    flag: Option<String>,
    /// The `IntelliQoS` category for `qos_priority`, as the router lists it.
    #[serde(default)]
    category: Option<String>,
    /// The priority for `qos_priority`, from 1 up; a lower number is served first.
    #[serde(default)]
    priority: Option<u32>,
    /// The interface for `upstream_limit` and `assign_interface`, as the router lists it.
    #[serde(default)]
    interface: Option<String>,
    /// The direction for `upstream_limit`: `input` or `output`.
    #[serde(default)]
    direction: Option<String>,
    /// The rate for `upstream_limit`, from 1 up, in the router's unit.
    #[serde(default)]
    rate: Option<u32>,
    /// Lets the router size an `upstream_limit` itself.
    #[serde(default)]
    auto: Option<bool>,
    /// The profile's name for `profile_add`, `profile_edit`, `profile_remove` and the
    /// `keyword_profile_*` operations.
    #[serde(default)]
    name: Option<String>,
    /// `deny` or `permit`, for `profile_add`.
    #[serde(default)]
    kind: Option<String>,
    /// The description for `profile_add` and `keyword_profile_add`.
    #[serde(default)]
    description: Option<String>,
    /// The schedule for `profile_add` and `keyword_profile_add`.
    #[serde(default)]
    schedule: Option<String>,
    /// The keyword group (`object-group`) for `keyword_profile_add`, as the router lists it.
    #[serde(default)]
    object_group: Option<String>,
    /// The short names of the applications of `profile_add`.
    #[serde(default)]
    applications: Option<Vec<String>>,
    /// The short names of the groups of `profile_add`.
    #[serde(default)]
    groups: Option<Vec<String>>,
    /// The change of `profile_edit`: `kind`, `description`, `clear_description`, `schedule`,
    /// `clear_schedule`, `add_application`, `remove_application`, `add_group`, `remove_group`
    /// or `enable`.
    #[serde(default)]
    change: Option<String>,
    /// The change of `keyword_profile_edit`: `description`, `clear_description`, `object_group`,
    /// `clear_object_group`, `schedule`, `clear_schedule`, `enable` or `disable`; its value is
    /// `value`.
    ///
    /// The value of the `profile_edit` change.
    #[serde(default)]
    value: Option<String>,
    /// The client's MAC address for `assign_host`.
    #[serde(default)]
    mac: Option<String>,
    /// The profile for `assign_host` and `assign_interface`; with `remove`, the profile the
    /// client or segment must have.
    #[serde(default)]
    profile: Option<String>,
    /// Resets a `qos_priority`, removes an `upstream_limit`, or takes an `assign_host` or
    /// `assign_interface` away; the router must list it.
    #[serde(default)]
    remove: bool,
}

/// The failure of a profile addition: the error that stopped it, and what it left on the
/// router (`left`, the message of the addition error).
fn add_failure<E>(name: &str, left: Option<MessageKey>, error: E) -> McpFailure
where
    WorkflowError: From<E>,
{
    let cause = map_workflow(WorkflowError::from(error));
    match left {
        Some(message) => McpFailure::Incomplete {
            left: message,
            name: name.to_owned(),
            cause: Box::new(cause),
        },
        None => cause,
    }
}

/// Adds the profile the call describes: built and read back, then switched on when asked, and
/// removed again when a change fails and the profile still holds what the addition set.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the removal
// never runs.
async fn add(server: &KccMcp, opened: &Opened, input: &NtceInput) -> Result<Value, McpFailure> {
    let name = text(input.name.as_deref())?;
    let mut spec = ProfileSpec::new(name.to_owned(), kind(input.kind.as_deref())?);
    spec.description.clone_from(&input.description);
    spec.schedule = input
        .schedule
        .as_deref()
        .map(|schedule| object(Some(schedule)))
        .transpose()?;
    spec.applications = input.applications.clone().unwrap_or_default();
    spec.groups = input.groups.clone().unwrap_or_default();
    spec.enabled = input.enabled.unwrap_or(false);
    let operation = ntce::filter::plan_profile_add(&opened.2, &spec)
        .await
        .map_err(map_domain)?;
    let result = apply(
        server,
        opened,
        (&operation, input.confirm, async |changes| {
            ntce::filter::apply_profile_add(changes, &opened.2, &spec)
                .await
                .map_err(|error| add_failure(name, error.left(), error))
        }),
    )
    .await?;
    Ok(applied(result.unsaved, &result.audit))
}

/// Runs one `kcc_ntce_write` call.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: a transmitted change may apply before read-back or timer cleanup.
pub(super) async fn ntce(server: &KccMcp, arguments: Value) -> Result<Value, McpFailure> {
    let input: NtceInput = parse(arguments)?;
    check_op(NTCE_OPS, &input.op)?;
    check_remove(REMOVING, &input.op, input.remove)?;
    let opened = open(
        server,
        Area::Ntce,
        (input.host.clone(), input.op.as_str(), input.confirm),
    )
    .await?;
    if input.op == "profile_add" {
        return add(server, &opened, &input).await;
    }
    if input.op == "keyword_profile_add" {
        return keyword::add(server, &opened, &input).await;
    }
    if input.op.starts_with("keyword_") {
        let planning = keyword::plan(&opened.2, &input).await?;
        return apply_cli(
            server,
            &opened,
            (planning, input.confirm, ntce::keyword::change_request),
        )
        .await;
    }
    let planning = plan(&opened.2, &input).await?;
    apply_cli(
        server,
        &opened,
        (planning, input.confirm, ntce::change_request),
    )
    .await
}
