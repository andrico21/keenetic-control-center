//! `kcc_dyndns_write`.

use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    ChangeOp, DomainError, RouterCtx,
    dyndns::{
        self,
        add::AddError,
        create::ProfileSpec,
        plan,
        setting::{Field, Setting},
        values::{AccountName, DomainName, Interval, ProfileName, UpdateUrl},
    },
};
use schemars::JsonSchema;
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::Value;

use super::common::{Opened, applied, apply, apply_cli, check_op, needed, open, secret};
use crate::{
    KccMcp, McpFailure,
    domains::table::Area,
    support::{
        errors::{map_domain, map_workflow},
        route::parse,
    },
};

/// Dynamic DNS write operations.
pub(super) const OPS: &[&str] = &[
    "create",
    "remove",
    "service",
    "domain",
    "username",
    "password",
    "url",
    "send_address",
    "update_interval",
];

/// Arguments of `kcc_dyndns_write`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct DyndnsInput {
    /// Router profile id.
    host: String,
    /// Write operation.
    op: String,
    /// Confirms a management change: a profile whose domain is the name the router is
    /// reached by.
    #[serde(default)]
    confirm: bool,
    /// Profile name: 1 to 32 letters, digits, `_`, `.` or `-`.
    name: String,
    /// Service word of the router's catalog, for `create` and `service`.
    #[serde(default)]
    service: Option<String>,
    /// Domain name, for `create` and `domain`.
    #[serde(default)]
    domain: Option<String>,
    /// Account name, for `create` and `username`.
    #[serde(default)]
    username: Option<String>,
    /// Account password, for `create` (with `username`) and `password`; never returned or
    /// logged.
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    password: Option<SecretString>,
    /// Update URL (`http://` or `https://`), for `create` and `url`.
    #[serde(default)]
    url: Option<String>,
    /// Whether the router sends its address in the update request: `create` and
    /// `send_address` (`false` clears it).
    #[serde(default)]
    send_address: Option<bool>,
    /// Update interval days, for `create` and `update_interval`.
    #[serde(default)]
    days: Option<u32>,
    /// Update interval hours (0 to 23).
    #[serde(default)]
    hours: Option<u32>,
    /// Update interval minutes (0 to 59).
    #[serde(default)]
    minutes: Option<u32>,
    /// Update interval seconds (0 to 59); the interval is at least a minute.
    #[serde(default)]
    seconds: Option<u32>,
    /// Clears the option instead of setting it: `service`, `domain`, `username`, `password`,
    /// `url` and `update_interval`.
    #[serde(default)]
    clear: bool,
}

impl DyndnsInput {
    /// The update interval the call gives, when it gives any part of one.
    ///
    /// # Errors
    ///
    /// [`McpFailure::InvalidArguments`] for parts that are not an interval within its ranges.
    fn interval(&self) -> Result<Option<Interval>, McpFailure> {
        if [self.days, self.hours, self.minutes, self.seconds]
            .iter()
            .all(Option::is_none)
        {
            return Ok(None);
        }
        Interval::new(
            self.days.unwrap_or(0),
            self.hours.unwrap_or(0),
            self.minutes.unwrap_or(0),
            self.seconds.unwrap_or(0),
        )
        .map(Some)
        .ok_or(McpFailure::InvalidArguments)
    }
}

/// The profile named `text`.
///
/// # Errors
///
/// [`McpFailure::InvalidArguments`] for a text that is not a profile name.
fn profile(text: &str) -> Result<ProfileName, McpFailure> {
    ProfileName::parse(text).ok_or(McpFailure::InvalidArguments)
}

/// The failure of a profile addition: the error that stopped it, and what it left on the
/// router.
fn add_failure(name: &ProfileName, error: AddError) -> McpFailure {
    let left = error.left();
    let cause = map_workflow(WorkflowError::from(error));
    match left {
        Some(message) => McpFailure::Incomplete {
            left: message,
            name: name.as_str().to_owned(),
            cause: Box::new(cause),
        },
        None => cause,
    }
}

/// The profile a `create` call describes.
///
/// # Errors
///
/// [`McpFailure::InvalidArguments`] for a missing or invalid service, domain, account, URL or
/// interval, or a password without an account.
fn spec(name: &ProfileName, input: DyndnsInput) -> Result<ProfileSpec, McpFailure> {
    let interval = input.interval()?;
    let service = input.service.ok_or(McpFailure::InvalidArguments)?;
    let domain = DomainName::parse(
        input
            .domain
            .as_deref()
            .ok_or(McpFailure::InvalidArguments)?,
    )
    .ok_or(McpFailure::InvalidArguments)?;
    let mut created = ProfileSpec::new(name.clone(), service, domain);
    match (input.username.as_deref(), input.password) {
        (Some(user), password) => {
            let account = AccountName::parse(user).ok_or(McpFailure::InvalidArguments)?;
            created = created.with_account(account, password);
        }
        (None, Some(_)) => return Err(McpFailure::InvalidArguments),
        (None, None) => {}
    }
    if let Some(url) = input.url.as_deref() {
        created = created.with_url(UpdateUrl::parse(url).ok_or(McpFailure::InvalidArguments)?);
    }
    if input.send_address == Some(true) {
        created = created.with_send_address();
    }
    if let Some(found) = interval {
        created = created.with_update_interval(found);
    }
    Ok(created)
}

/// Plans one option change or the removal of the profile `name`.
///
/// # Errors
///
/// Returns an `McpFailure` for a missing or malformed argument; the planning error is the
/// inner result.
// cancel-safe: planning only reads router state; cancellation changes nothing on the router.
async fn plan_change(
    ctx: &RouterCtx,
    name: &ProfileName,
    input: DyndnsInput,
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    let field = match input.op.as_str() {
        "remove" => return Ok(plan::plan_remove(ctx, name).await),
        "service" => Field::Service,
        "domain" => Field::Domain,
        "username" => Field::Username,
        "password" => Field::Password,
        "url" => Field::Url,
        "send_address" => Field::SendAddress,
        _ => Field::UpdateInterval,
    };
    let clearing = if field == Field::SendAddress {
        !needed(input.send_address)?
    } else {
        input.clear
    };
    if clearing {
        return Ok(plan::plan_clear(ctx, name, field).await);
    }
    let setting = match field {
        Field::Service => Setting::Service(needed(input.service)?),
        Field::Domain => Setting::Domain(
            DomainName::parse(needed(input.domain.as_deref())?)
                .ok_or(McpFailure::InvalidArguments)?,
        ),
        Field::Username => Setting::Username(
            AccountName::parse(needed(input.username.as_deref())?)
                .ok_or(McpFailure::InvalidArguments)?,
        ),
        Field::Password => Setting::Password(secret(input.password)?),
        Field::Url => Setting::Url(
            UpdateUrl::parse(needed(input.url.as_deref())?).ok_or(McpFailure::InvalidArguments)?,
        ),
        Field::SendAddress => Setting::SendAddress,
        Field::UpdateInterval => Setting::UpdateInterval(needed(input.interval()?)?),
        _ => return Err(McpFailure::InvalidArguments),
    };
    Ok(plan::plan_set(ctx, name, &setting).await)
}

/// Creates the profile `name`: the plan decides the permission and confirmation, and the
/// change makes the profile one option at a time, sets it going last and removes it again
/// when that fails.
///
/// # Errors
///
/// Returns an `McpFailure` naming a missing or malformed argument, the refusal or the failure
/// to report to the client.
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the
// removal never runs.
async fn create(
    server: &KccMcp,
    opened: &Opened,
    name: &ProfileName,
    input: DyndnsInput,
) -> Result<Value, McpFailure> {
    let confirm = input.confirm;
    let created = spec(name, input)?;
    let operation = dyndns::plan_create(&opened.2, &created)
        .await
        .map_err(map_domain)?;
    let result = apply(
        server,
        opened,
        (&operation, confirm, async |changes| {
            dyndns::apply_create(changes, &opened.2, &created)
                .await
                .map_err(|error| add_failure(name, error))
        }),
    )
    .await?;
    Ok(applied(result.unsaved, &result.audit))
}

/// Runs one dynamic DNS write.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it sends the planned change through `apply_cli`; dropped mid-way, the change may
// be applied before its read-back or timer cleanup.
pub(super) async fn dyndns(server: &KccMcp, arguments: Value) -> Result<Value, McpFailure> {
    let input: DyndnsInput = parse(arguments)?;
    check_op(OPS, &input.op)?;
    let opened = open(
        server,
        Area::Dyndns,
        (input.host.clone(), &input.op, input.confirm),
    )
    .await?;
    let name = profile(&input.name)?;
    if input.op == "create" {
        return create(server, &opened, &name, input).await;
    }
    let confirm = input.confirm;
    let planned = plan_change(&opened.2, &name, input).await?;
    apply_cli(
        server,
        &opened,
        (planned, confirm, |operation: &ChangeOp| {
            Ok(dyndns::change_request(operation))
        }),
    )
    .await
}
