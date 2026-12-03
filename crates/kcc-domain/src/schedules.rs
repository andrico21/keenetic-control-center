//! Named router schedules and their timed actions.

use alloc::{collections::BTreeMap, vec};

mod configured;
mod references;
mod verification;

use kcc_app::{
    permissions::Permission,
    workflow::{CliChangeRequest, CliCommand as ValidatedCli},
};
use kcc_catalog::{Risk, ValidatedRequest};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    ChangeOp, DomainDescriptor, DomainError, DomainId, OperationDescriptor, Result, RouterCtx,
    cli_token, cli_token::validate as validate_token, decode, descriptor, lenient, planning,
    planning::validate, read_show, verification as checks,
};

/// One configured schedule.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct ScheduleState {
    /// Schedule name.
    pub name: Option<String>,
    /// Human-readable description.
    pub description: Option<String>,
    /// Whether the schedule is currently active.
    pub active: Option<bool>,
    /// Unmodelled router fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Schedule action kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ScheduleAction {
    /// Starts the controlled resource.
    Start,
    /// Stops the controlled resource.
    Stop,
}

impl ScheduleAction {
    /// Stable CLI word.
    #[inline]
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
        }
    }
}

/// One schedule action with minute, hour, and day-of-week fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct ActionTime {
    /// Action kind.
    pub action: ScheduleAction,
    /// Minute field.
    pub minute: u8,
    /// Hour field.
    pub hour: u8,
    /// Day-of-week bit field.
    pub day_of_week: u8,
}

impl ActionTime {
    /// Creates a schedule action.
    #[inline]
    #[must_use]
    pub const fn new(action: ScheduleAction, minute: u8, hour: u8, day_of_week: u8) -> Self {
        Self {
            action,
            minute,
            hour,
            day_of_week,
        }
    }
}

/// Schedule read inventory.
const READS: &[OperationDescriptor] = &[descriptor::operation(
    "list",
    "show schedule",
    Risk::Read,
    Permission::Read,
)];

/// Schedule write inventory.
const WRITES: &[OperationDescriptor] = &[
    descriptor::operation("create", "schedule", Risk::Write, Permission::Write),
    descriptor::operation(
        "description",
        "schedule description",
        Risk::Write,
        Permission::Write,
    ),
    descriptor::operation("action", "schedule action", Risk::Write, Permission::Write),
];

/// Schedules domain metadata.
pub const DESCRIPTOR: DomainDescriptor = DomainDescriptor {
    id: DomainId::Schedules,
    read_ops: READS,
    write_ops: WRITES,
    required_components: &[],
};

/// Reads configured schedules.
///
/// `show schedule` on 5.1.10 is an object keyed by schedule name, which becomes each row's
/// `name`; the list of named rows of other firmware still reads. Each schedule's
/// description comes from `show rc schedule`, where 5.1.10 keeps it; a schedule the
/// configuration gives none keeps the description `show schedule` reports.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`], [`DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, two read requests; cancellation changes nothing on the router.
#[inline]
#[expect(
    clippy::module_name_repetitions,
    reason = "the read is named after the router list it returns, like the reads of the other domain modules"
)]
pub async fn read_schedules(router: &RouterCtx) -> Result<Vec<ScheduleState>> {
    let answer: Value = read_show(&router.client, &["show", "schedule"]).await?;
    let mut rows: Vec<ScheduleState> = decode::value(
        router.client.log_id(),
        "show schedule",
        &lenient::keyed_rows(&answer, "name"),
    )?;
    let mut described = configured::descriptions(router).await?;
    for row in &mut rows {
        if let Some(text) = row.name.as_ref().and_then(|name| described.remove(name)) {
            row.description = Some(text);
        }
    }
    Ok(rows)
}

/// Plans schedule creation.
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`DomainError::InvalidCliToken`]), or when the catalog refuses a planned request
/// ([`DomainError::Validation`]).
#[inline]
pub fn plan_create(router: &RouterCtx, name: &str) -> Result<ChangeOp> {
    validate_token(name)?;
    Ok(plan(vec![validate(
        router,
        "schedule",
        &json!({"name":name}),
    )?]))
}

/// Plans a schedule description.
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`DomainError::InvalidCliToken`]), or when the catalog refuses a planned request
/// ([`DomainError::Validation`]).
#[inline]
pub fn plan_description(router: &RouterCtx, name: &str, description: &str) -> Result<ChangeOp> {
    validate_token(name)?;
    Ok(plan(vec![
        validate(router, "schedule", &json!({"name":name}))?,
        validate(
            router,
            "schedule description",
            &json!({"description":description}),
        )?,
    ]))
}

/// Plans one timed schedule action.
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`DomainError::InvalidCliToken`]), or when the catalog refuses a planned request
/// ([`DomainError::Validation`]).
#[inline]
pub fn plan_action(router: &RouterCtx, name: &str, action: ActionTime) -> Result<ChangeOp> {
    validate_token(name)?;
    Ok(plan(vec![
        validate(router, "schedule", &json!({"name":name}))?,
        validate(
            router,
            "schedule action",
            &json!({
                "action":action.action.name(),
                "min":action.minute,
                "hour":action.hour,
                "dow":action.day_of_week,
            }),
        )?,
    ]))
}

/// Plans removing the schedule `name`, named by its whole key.
///
/// A schedule the configuration still refers to is refused: a client, an access-list rule, a
/// port forward or an access point names it, and what the router does with such a name once
/// the schedule is gone is not settled.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no schedule `name`,
/// [`DomainError::ItemAmbiguous`] when it lists more than one, [`DomainError::ScheduleInUse`]
/// when a line of the configuration names it, [`DomainError::InvalidCliToken`] when `name`
/// cannot be one safe router CLI word, the reads' errors ([`DomainError::Rci`],
/// [`DomainError::UnreadableAnswer`], [`DomainError::InvalidResponse`]), and
/// [`DomainError::Validation`] when the catalog refuses the request.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, only read requests; cancellation changes nothing on the router.
#[inline]
pub async fn plan_remove(router: &RouterCtx, name: &str) -> Result<ChangeOp> {
    validate_token(name)?;
    let listed = configured::read(router).await?;
    planning::only(listed.iter().filter(|row| row.is_named(name))).map(|_row| ())?;
    references::unused(router, name).await?;
    Ok(plan(vec![validate(
        router,
        "schedule",
        &json!({"name":name,"no":true}),
    )?]))
}

/// Plans removing one timed action of the schedule `name`: the row the router keeps with
/// the same action, minute, hour and days.
///
/// The days are named in the form the catalog takes (a number); a row whose days the router
/// writes in another form, such as a list of day numbers, is refused rather than guessed.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no such schedule or action,
/// [`DomainError::ItemAmbiguous`] when it lists the action twice,
/// [`DomainError::InvalidCliToken`] when `name` cannot be one safe router CLI word, the
/// reads' errors ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`],
/// [`DomainError::InvalidResponse`]), and [`DomainError::Validation`] when the catalog
/// refuses the request.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, only read requests; cancellation changes nothing on the router.
#[inline]
pub async fn plan_remove_action(
    router: &RouterCtx,
    name: &str,
    action: ActionTime,
) -> Result<ChangeOp> {
    validate_token(name)?;
    let listed = configured::read(router).await?;
    let schedule = planning::only(listed.iter().filter(|row| row.is_named(name)))?;
    let (minute, hour, days) = (
        action.minute.to_string(),
        action.hour.to_string(),
        action.day_of_week.to_string(),
    );
    drop(planning::only(
        schedule
            .actions(router)?
            .into_iter()
            .filter(|row| row.is((action.action.name(), &minute, &hour, &days))),
    )?);
    Ok(plan(vec![
        validate(router, "schedule", &json!({"name":name}))?,
        validate(
            router,
            "schedule action",
            &json!({
                "action":action.action.name(),
                "min":action.minute,
                "hour":action.hour,
                "dow":action.day_of_week,
                "no":true,
            }),
        )?,
    ]))
}

/// Converts a schedule plan into a protected workflow request.
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`DomainError::InvalidCliToken`]), or when a reply or a plan does not have the
/// expected shape ([`DomainError::InvalidResponse`]).
#[inline]
pub fn change_request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    let first = operation
        .requests
        .first()
        .ok_or(DomainError::InvalidResponse)?;
    let name = first
        .value()
        .get("name")
        .and_then(Value::as_str)
        .ok_or(DomainError::InvalidResponse)?;
    if first.value().get("no") == Some(&Value::Bool(true)) {
        return checks::complete(CliChangeRequest::new(
            vec![ValidatedCli::new(
                format!("no schedule {name}"),
                first.clone(),
            )?],
            Vec::new(),
            Permission::Write,
            json!({"operation":"schedule","name":name}),
        ));
    }
    let mut commands = vec![ValidatedCli::new(
        format!("schedule {name}"),
        first.clone(),
    )?];
    for request in operation.requests.iter().skip(1) {
        let line = match request.path.as_str() {
            "schedule description" => format!(
                "schedule {name} description {}",
                cli_token::quoted_text(
                    request
                        .value()
                        .get("description")
                        .and_then(Value::as_str)
                        .ok_or(DomainError::InvalidResponse)?
                )?
            ),
            "schedule action" => format!(
                "{}schedule {name} action {} {} {} {}",
                if request.value().get("no") == Some(&Value::Bool(true)) {
                    "no "
                } else {
                    ""
                },
                request
                    .value()
                    .get("action")
                    .and_then(Value::as_str)
                    .ok_or(DomainError::InvalidResponse)?,
                request
                    .value()
                    .get("min")
                    .and_then(Value::as_u64)
                    .ok_or(DomainError::InvalidResponse)?,
                request
                    .value()
                    .get("hour")
                    .and_then(Value::as_u64)
                    .ok_or(DomainError::InvalidResponse)?,
                request
                    .value()
                    .get("dow")
                    .and_then(Value::as_u64)
                    .ok_or(DomainError::InvalidResponse)?
            ),
            _ => return Err(DomainError::InvalidResponse),
        };
        commands.push(ValidatedCli::new(line, request.clone())?);
    }
    Ok(CliChangeRequest::new(
        commands,
        verification::specs(operation, name)?,
        Permission::Write,
        json!({"operation":"schedule","name":name}),
    ))
}

/// Constructs the shared schedule operation shape.
const fn plan(requests: Vec<ValidatedRequest>) -> ChangeOp {
    ChangeOp::new(requests, Vec::new(), Risk::Write, Permission::Write, false)
}
