//! `kcc_nvox_write`: the options of the telephony node, SIP lines, the incoming call filter and the
//! call history.
//!
//! Every value is checked by the domain planner the Web and the CLI use; this file only parses the
//! words of an operation. Adding a SIP line has its removal beside it.

use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    ChangeOp, DomainError, RouterCtx,
    nvox::{
        self,
        setting::Change,
        sip_add::{LineAddError, LineSpec},
    },
};
use schemars::JsonSchema;
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::Value;

use super::common::{
    Opened, applied, apply, apply_cli, check_op, check_remove, open, secret, text,
};
use crate::{
    KccMcp, McpFailure,
    domains::table::Area,
    support::{
        errors::{map_domain, map_workflow},
        route::parse,
    },
};

mod filter;

/// `nvox` write operations.
pub(super) const NVOX_OPS: &[&str] = &[
    "option",
    "line_add",
    "line_remove",
    "history_clear",
    "filter_add",
    "filter_remove",
    "filter_edit",
];

/// The operations that also remove: `reset: true` returns an option to its default.
const REMOVING: &[&str] = &["option"];

/// Arguments of `kcc_nvox_write`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct NvoxInput {
    /// Router profile id.
    host: String,
    /// Write operation.
    op: String,
    /// Confirms a management change (the DECT PIN) or a destructive one (`history_clear`).
    #[serde(default)]
    confirm: bool,
    /// The option's key for `option`, as the member `option` of `kcc_nvox_read` op `options`; the
    /// list (`blacklist` or `whitelist`) for `filter_add`, `filter_remove` and `filter_edit`.
    #[serde(default)]
    option: Option<String>,
    /// The item an option belongs to (a SIP line id, a phone port id or a handset's `ipui`), the
    /// new line's id for `line_add`, the line `line_remove` removes and the line of a filter
    /// operation; exactly as the router lists it.
    #[serde(default)]
    item: Option<String>,
    /// The values of an option, one for each argument that takes one; none switches a switch on.
    /// One number for `filter_add` and `filter_remove`; the old and the new number for
    /// `filter_edit`.
    #[serde(default)]
    values: Option<Vec<String>>,
    /// The credential of an option that is one (a SIP password, the DECT PIN) and the new line's
    /// password for `line_add`; never returned or logged.
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    secret: Option<SecretString>,
    /// Returns the option to its default: switches a switch off, or takes the rows of a list
    /// option away; the router must list it as set.
    #[serde(default)]
    reset: bool,
    /// The account name of `line_add`.
    #[serde(default)]
    login: Option<String>,
    /// The provider's domain of `line_add`.
    #[serde(default)]
    domain: Option<String>,
    /// The name of `line_add`.
    #[serde(default)]
    name: Option<String>,
    /// The outbound proxy of `line_add`.
    #[serde(default)]
    proxy: Option<String>,
    /// The transport of `line_add`, as the router's catalog spells it.
    #[serde(default)]
    transport: Option<String>,
    /// Whether `line_add` enables the line once it is built, as a second change.
    #[serde(default)]
    enabled: Option<bool>,
}

/// The failure of a line addition: the error that stopped it, and what it left on the router.
fn add_failure(id: &str, error: LineAddError) -> McpFailure {
    let left = error.left();
    let cause = map_workflow(WorkflowError::from(error));
    match left {
        Some(message) => McpFailure::Incomplete {
            left: message,
            name: id.to_owned(),
            cause: Box::new(cause),
        },
        None => cause,
    }
}

/// The line `input` describes.
///
/// # Errors
///
/// Returns an `McpFailure` naming a missing argument.
fn line_spec(input: &mut NvoxInput) -> Result<LineSpec, McpFailure> {
    let mut line = LineSpec::new(
        text(input.item.as_deref())?.to_owned(),
        text(input.login.as_deref())?.to_owned(),
        secret(input.secret.take())?,
        text(input.domain.as_deref())?.to_owned(),
    );
    line.name.clone_from(&input.name);
    line.proxy.clone_from(&input.proxy);
    line.transport.clone_from(&input.transport);
    line.enabled = input.enabled.unwrap_or(false);
    Ok(line)
}

/// Adds the line the call describes: built disabled and read back, then enabled when asked, and
/// removed again when a change fails and the line still holds what the addition set.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the removal
// never runs.
async fn add(server: &KccMcp, opened: &Opened, mut input: NvoxInput) -> Result<Value, McpFailure> {
    let line = line_spec(&mut input)?;
    let operation = nvox::plan_line_add(&opened.2, &line)
        .await
        .map_err(map_domain)?;
    let result = apply(
        server,
        opened,
        (&operation, input.confirm, async |changes| {
            nvox::apply_line_add(changes, &opened.2, &line)
                .await
                .map_err(|error| add_failure(&line.id, error))
        }),
    )
    .await?;
    Ok(applied(result.unsaved, &result.audit))
}

/// Plans the change of an operation other than a line addition.
///
/// # Errors
///
/// Returns an `McpFailure` naming a missing or malformed argument; a refusal of the domain is the
/// inner result.
// NOT cancel-safe: it only plans from read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
async fn plan(
    ctx: &RouterCtx,
    input: &mut NvoxInput,
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    Ok(match input.op.as_str() {
        "option" => {
            let key = text(input.option.as_deref())?;
            let change = match (input.reset, input.secret.take(), input.values.take()) {
                (true, None, None) => Change::Reset,
                (false, Some(credential), None) => Change::SetSecret(credential),
                (false, None, values) => Change::Set(values.unwrap_or_default()),
                (true, Some(_), _) | (true, _, Some(_)) | (false, Some(_), Some(_)) => {
                    return Err(McpFailure::InvalidArguments);
                }
            };
            nvox::plan_option(ctx, key, input.item.as_deref(), &change).await
        }
        "line_remove" => nvox::plan_line_remove(ctx, text(input.item.as_deref())?).await,
        "history_clear" => nvox::plan_history_clear(ctx),
        op if filter::OPS.contains(&op) => {
            let named = (input.option.as_deref(), input.item.as_deref());
            filter::plan(ctx, op, (named.0, named.1, input.values.take())).await?
        }
        _ => return Err(McpFailure::InvalidArguments),
    })
}

/// Runs one `kcc_nvox_write` call.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: a transmitted change may apply before read-back or timer cleanup.
pub(super) async fn nvox(server: &KccMcp, arguments: Value) -> Result<Value, McpFailure> {
    let mut input: NvoxInput = parse(arguments)?;
    check_op(NVOX_OPS, &input.op)?;
    check_remove(REMOVING, &input.op, input.reset)?;
    let opened = open(
        server,
        Area::Nvox,
        (input.host.clone(), input.op.as_str(), input.confirm),
    )
    .await?;
    if input.op == "line_add" {
        return add(server, &opened, input).await;
    }
    let planning = plan(&opened.2, &mut input).await?;
    let confirm = input.confirm;
    apply_cli(server, &opened, (planning, confirm, nvox::change_request)).await
}
