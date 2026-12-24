//! `kcc_logging_write` and `kcc_schedules_write`.

use kcc_domain::{
    ChangeOp, DomainError, RouterCtx, logging,
    schedules::{self, ActionTime, ScheduleAction},
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use super::common::{Opened, apply_cli, check_op, check_remove, needed, open, text};
use crate::{KccMcp, McpFailure, domains::table::Area, support::route::parse};

/// Logging write operations.
pub(super) const LOGGING_OPS: &[&str] = &["server", "reduction", "suppress", "clear"];

/// Schedule write operations.
pub(super) const SCHEDULE_OPS: &[&str] = &["create", "description", "action"];

/// The schedule operations that remove what they otherwise add.
const SCHEDULE_REMOVE_OPS: &[&str] = &["create", "action"];

/// Arguments of `kcc_logging_write`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct LoggingInput {
    /// Router profile id.
    host: String,
    /// Write operation.
    op: String,
    /// Confirms a destructive operation.
    #[serde(default)]
    confirm: bool,
    /// Log server address or suppressed ident.
    #[serde(default)]
    name: Option<String>,
    /// Log server port.
    #[serde(default)]
    port: Option<u16>,
    /// Flag for enable operations.
    #[serde(default)]
    enabled: Option<bool>,
}

/// Arguments of `kcc_schedules_write`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ScheduleInput {
    /// Router profile id.
    host: String,
    /// Write operation.
    op: String,
    /// Confirms a destructive operation.
    #[serde(default)]
    confirm: bool,
    /// Schedule name.
    #[serde(default)]
    name: Option<String>,
    /// Schedule description or schedule action (`start` or `stop`).
    #[serde(default)]
    value: Option<String>,
    /// Schedule action minute and hour.
    #[serde(default)]
    at: Option<[u8; 2]>,
    /// Schedule action days: `*` for daily, or numbers from 0 (Sunday) to 6 separated by
    /// commas, such as `1,2,3,4,5`; a removal gives them as the router lists them.
    #[serde(default)]
    days: Option<String>,
    /// Schedule `create` and `action`: removes the schedule `name`, or the action `value`
    /// at `at` of it, instead of adding it; the router must list it. Every other operation
    /// refuses it.
    #[serde(default)]
    remove: bool,
}

/// Plans one logging change.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
fn plan_logging(
    opened: &Opened,
    input: &LoggingInput,
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    let (identity, router, ctx) = opened;
    Ok(match input.op.as_str() {
        "server" => logging::plan_server(
            ctx,
            text(input.name.as_deref())?,
            input.port,
            needed(input.enabled)?,
        ),
        "reduction" => logging::plan_reduction(ctx, needed(input.enabled)?),
        "suppress" => {
            logging::plan_suppress(ctx, text(input.name.as_deref())?, needed(input.enabled)?)
        }
        _ => logging::plan_clear(ctx, router.as_str(), &identity.role, input.confirm),
    })
}

/// Plans one schedule change.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn plan_schedule(
    ctx: &RouterCtx,
    input: &ScheduleInput,
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    let name = text(input.name.as_deref())?;
    Ok(match (input.op.as_str(), input.remove) {
        ("create", false) => schedules::plan_create(ctx, name),
        ("create", true) => schedules::plan_remove(ctx, name).await,
        ("description", _) => schedules::plan_description(ctx, name, text(input.value.as_deref())?),
        (_, remove) => {
            let action = match text(input.value.as_deref())? {
                "start" => ScheduleAction::Start,
                "stop" => ScheduleAction::Stop,
                _ => return Err(McpFailure::InvalidArguments),
            };
            let [minute, hour] = needed(input.at)?;
            let days = text(input.days.as_deref())?
                .parse()
                .map_err(|_error| McpFailure::InvalidArguments)?;
            let timed = ActionTime::new(action, minute, hour, days);
            if remove {
                schedules::plan_remove_action(ctx, name, &timed).await
            } else {
                schedules::plan_action(ctx, name, &timed)
            }
        }
    })
}

/// Runs one logging write.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it sends the planned change through `apply_cli`; dropped mid-way, the change may
// be applied before its read-back or timer cleanup.
pub(super) async fn write_logging(server: &KccMcp, arguments: Value) -> Result<Value, McpFailure> {
    let input: LoggingInput = parse(arguments)?;
    check_op(LOGGING_OPS, &input.op)?;
    let opened = open(
        server,
        Area::Logging,
        (input.host.clone(), &input.op, input.confirm),
    )
    .await?;
    let planned = plan_logging(&opened, &input)?;
    apply_cli(
        server,
        &opened,
        (planned, input.confirm, logging::change_request),
    )
    .await
}

/// Runs one schedule write; `remove` is refused before anything is planned on an operation
/// that has no removal.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it sends the planned change through `apply_cli`; dropped mid-way, the change may
// be applied before its read-back or timer cleanup.
pub(super) async fn write_schedules(
    server: &KccMcp,
    arguments: Value,
) -> Result<Value, McpFailure> {
    let input: ScheduleInput = parse(arguments)?;
    check_op(SCHEDULE_OPS, &input.op)?;
    check_remove(SCHEDULE_REMOVE_OPS, &input.op, input.remove)?;
    let opened = open(
        server,
        Area::Schedules,
        (input.host.clone(), &input.op, input.confirm),
    )
    .await?;
    let planned = plan_schedule(&opened.2, &input).await?;
    apply_cli(
        server,
        &opened,
        (planned, input.confirm, schedules::change_request),
    )
    .await
}
