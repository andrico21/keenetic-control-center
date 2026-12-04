//! Catalog-validated raw RCI and CLI tools.

use alloc::sync::Arc;
use core::slice::from_ref;

use kcc_app::{
    permissions::Permission,
    workflow::{
        BatchChangeRequest, BatchItem, ChangeRequest, CliChangeRequest, CliCommand as ValidatedCli,
    },
};
use kcc_catalog::{Catalog, CommandKind, HttpMethod, RawAuthorization, Risk, ValidatedRequest};
use kcc_rci::{RciClient, RciError, RciPath, RciResponse};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use super::persists::{applied, batch_applied, cli_applied};
use crate::{
    KccMcp, McpFailure, RouterId, authorize_routers,
    support::{
        access::reply_for,
        errors::{map_rci, map_workflow, rci_body_value, statuses},
        raw_change,
        shape::noting,
        validate::{
            MAX_BATCH_ITEMS, MAX_LINE_CHARS, empty_object, valid_host, valid_text,
            valid_value_size, validate_fields, validate_rci_input,
        },
    },
};

/// How a raw read reaches the router. Selector reads (`show rc`/`show sc`) are not offered:
/// the catalog holds no such commands, so what was validated could not be what was sent.
#[derive(Debug, Clone, Copy, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReadKind {
    /// GET of a show resource; a command classed above a read is refused.
    #[default]
    Get,
}

/// One validated raw read.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct RciReadInput {
    /// Router profile id.
    host: String,
    /// Catalog command path.
    catalog_path: String,
    /// RCI path segments.
    path: Vec<String>,
    /// Query or selector body.
    #[serde(default = "empty_object")]
    value: Value,
    /// Read transport.
    #[serde(default)]
    kind: ReadKind,
    /// Projected fields.
    #[serde(default)]
    fields: Option<Vec<String>>,
}

/// One validated raw mutation.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct RciWriteInput {
    /// Router profile id.
    host: String,
    /// Catalog command path.
    catalog_path: String,
    /// RCI path segments.
    path: Vec<String>,
    /// Request body.
    #[serde(default = "empty_object")]
    value: Value,
    /// Confirms a destructive request.
    #[serde(default)]
    confirm: bool,
}

/// A validated root batch.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct RciBatchInput {
    /// Router profile id.
    host: String,
    /// Root request bodies.
    items: Vec<Value>,
    /// Confirms destructive items.
    #[serde(default)]
    confirm: bool,
}

/// One validated CLI line.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CliInput {
    /// Router profile id.
    host: String,
    /// CLI line.
    line: String,
    /// Confirms a destructive line.
    #[serde(default)]
    confirm: bool,
}

impl RciReadInput {
    /// Router id retained for failure auditing.
    pub(crate) fn router(&self) -> &str {
        &self.host
    }

    /// Item members the caller asked to keep.
    pub(crate) fn fields(&self) -> &[String] {
        self.fields.as_deref().unwrap_or_default()
    }
}

impl RciWriteInput {
    /// Router id retained for failure auditing.
    pub(crate) fn router(&self) -> &str {
        &self.host
    }
}

impl RciBatchInput {
    /// Router id retained for failure auditing.
    pub(crate) fn router(&self) -> &str {
        &self.host
    }
}

impl CliInput {
    /// Router id retained for failure auditing.
    pub(crate) fn router(&self) -> &str {
        &self.host
    }
}

/// Selects the generic catalog of a firmware line.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
pub(crate) fn catalog_for_version(version: &str) -> Result<Catalog, McpFailure> {
    use kcc_rci::version::{FirmwareVersion, Stage};

    let firmware = match version {
        "4.3" => FirmwareVersion::new(4, 3, Stage::Release, 0, 0),
        "5.0" => FirmwareVersion::new(5, 0, Stage::Release, 0, 0),
        "5.1" => FirmwareVersion::new(5, 1, Stage::Release, 0, 0),
        _ => return Err(McpFailure::InvalidArguments),
    };
    Catalog::for_firmware_and_model(firmware, None).map_err(|_error| McpFailure::Internal)
}

/// Validates `value` for `catalog_path` and `method`, logging the issues.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
fn checked(
    catalog: &Catalog,
    catalog_path: &str,
    method: HttpMethod,
    value: &Value,
) -> Result<ValidatedRequest, McpFailure> {
    catalog
        .validate(catalog_path, method, value)
        .map_err(|issues| {
            tracing::warn!(?issues, ?method, "MCP RCI validation failed");
            McpFailure::ValidationFailed
        })
}

/// Takes the strongest classification from every embedded catalog accepting the input.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
fn preliminary_risk<F>(validate: F) -> Result<Risk, McpFailure>
where
    F: Fn(&Catalog) -> Result<ValidatedRequest, Vec<kcc_catalog::ValidationIssue>>,
{
    let mut risk: Option<Risk> = None;
    for version in ["4.3", "5.0", "5.1"] {
        if let Ok(request) = validate(&catalog_for_version(version)?) {
            risk = Some(risk.map_or(request.risk, |previous| previous.max(request.risk)));
        }
    }
    risk.ok_or(McpFailure::ValidationFailed)
}

/// The shared read client of `host`.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// cancel-safe: it only builds or reuses the router client; nothing is sent.
async fn client(server: &KccMcp, host: &RouterId) -> Result<Arc<RciClient>, McpFailure> {
    server
        .registry
        .client(host.as_str())
        .await
        .map_err(|error| {
            tracing::warn!(host = host.as_str(), error = ?error, "MCP RCI client failed");
            McpFailure::RouterUnreachable
        })
}

/// Refuses a read of a request the catalog classes above a read.
///
/// A setting's class is the class of changing it, and a GET of a path that is not a `show` can
/// run the command, so no kind is exempt: a setting is read through a typed read tool or a
/// `show`.
///
/// # Errors
///
/// Returns `McpFailure::ValidationFailed` for a request classed above a read.
pub(crate) fn read_class(validated: &ValidatedRequest) -> Result<(), McpFailure> {
    if validated.risk > Risk::Read {
        tracing::warn!(path = %validated.path, "MCP RCI read refused: class above a read");
        return Err(McpFailure::ValidationFailed);
    }
    Ok(())
}

/// Runs a catalog-validated read.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, only validated reads reach the client, including show-only fallback
// POSTs.
pub(crate) async fn rci_read(server: &KccMcp, input: RciReadInput) -> Result<Value, McpFailure> {
    validate_rci_input(&input.host, &input.catalog_path, &input.path, &input.value)?;
    validate_fields(input.fields.as_deref())?;
    let ReadKind::Get = input.kind;
    let (identity, host) = server.authorize_host(Permission::Read, input.host)?;
    let catalog = server.catalog(host.as_str()).await?;
    let validated = checked(&catalog, &input.catalog_path, HttpMethod::Get, &input.value)?;
    read_class(&validated)?;
    let kind = catalog
        .lookup(&input.catalog_path)
        .map(|command| command.kind);
    let client = client(server, &host).await?;
    let path =
        RciPath::from_segments(&input.path).map_err(|_error| McpFailure::InvalidArguments)?;
    let body = if kind == Some(CommandKind::Show) {
        client.show(&path, &input.value).await
    } else {
        client.get(&path, &input.value).await
    }
    .map_err(|error| map_rci(&error))?;
    Ok(reply_for(&identity, &host, rci_body_value(body)))
}

/// Applies a catalog-validated mutation without saving.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: transmission can precede the workflow audit receipt.
pub(crate) async fn rci_execute(
    server: &KccMcp,
    input: RciWriteInput,
) -> Result<Value, McpFailure> {
    validate_rci_input(&input.host, &input.catalog_path, &input.path, &input.value)?;
    let (identity, host) = server.authorize_host(Permission::RawRci, input.host)?;
    let preliminary = preliminary_risk(|catalog| {
        catalog.validate(&input.catalog_path, HttpMethod::Post, &input.value)
    })?;
    raw_change::authorize(server, (&identity, &host), (preliminary, input.confirm))?;
    let catalog = server.catalog(host.as_str()).await?;
    let validated = checked(
        &catalog,
        &input.catalog_path,
        HttpMethod::Post,
        &input.value,
    )?;
    raw_change::authorize(
        server,
        (&identity, &host),
        (validated.risk.max(preliminary), input.confirm),
    )?;
    let result = raw_change::run(
        server,
        (
            &host,
            &identity,
            validated
                .contains_management()
                .then_some(Permission::RawRci),
        ),
        async |changes| {
            changes
                .apply(ChangeRequest::new(
                    input.catalog_path,
                    input.path,
                    input.value,
                    Vec::new(),
                    Permission::RawRci,
                    json!({ "validated": true }),
                ))
                .await
                .map_err(map_workflow)
        },
    )
    .await?;
    Ok(noting(applied(result.unsaved, &validated), &result.audit))
}

/// Applies a catalog-validated deletion without saving.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: transmission can precede the workflow audit receipt.
pub(crate) async fn rci_delete(server: &KccMcp, input: RciWriteInput) -> Result<Value, McpFailure> {
    validate_rci_input(&input.host, &input.catalog_path, &input.path, &input.value)?;
    let (identity, host) = server.authorize_host(Permission::RawRci, input.host)?;
    let preliminary = preliminary_risk(|catalog| {
        catalog.validate(&input.catalog_path, HttpMethod::Delete, &input.value)
    })?;
    raw_change::authorize(server, (&identity, &host), (preliminary, input.confirm))?;
    let catalog = server.catalog(host.as_str()).await?;
    let validated = checked(
        &catalog,
        &input.catalog_path,
        HttpMethod::Delete,
        &input.value,
    )?;
    raw_change::authorize(server, (&identity, &host), (validated.risk, input.confirm))?;
    let result = raw_change::run(
        server,
        (
            &host,
            &identity,
            validated
                .contains_management()
                .then_some(Permission::RawRci),
        ),
        async |changes| {
            changes
                .apply(ChangeRequest::delete(
                    input.catalog_path,
                    input.path,
                    input.value,
                    Vec::new(),
                    Permission::RawRci,
                    json!({ "validated": true }),
                ))
                .await
                .map_err(map_workflow)
        },
    )
    .await?;
    Ok(noting(applied(result.unsaved, &validated), &result.audit))
}

/// Applies a catalog-validated root batch without saving.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: transmission can precede the workflow audit receipt.
pub(crate) async fn rci_batch(server: &KccMcp, input: RciBatchInput) -> Result<Value, McpFailure> {
    valid_host(&input.host)?;
    if input.items.is_empty() || input.items.len() > MAX_BATCH_ITEMS {
        return Err(McpFailure::InvalidArguments);
    }
    let (identity, host) = server.authorize_host(Permission::RawRci, input.host)?;
    let mut risk = Risk::Read;
    for value in &input.items {
        valid_value_size(value)?;
        let preliminary =
            preliminary_risk(|catalog| catalog.validate("", HttpMethod::Post, value))?;
        risk = risk.max(preliminary);
        raw_change::authorize(server, (&identity, &host), (preliminary, input.confirm))?;
    }
    let catalog = server.catalog(host.as_str()).await?;
    let mut management = false;
    let mut items = Vec::with_capacity(input.items.len());
    for value in input.items {
        valid_value_size(&value)?;
        let validated = checked(&catalog, "", HttpMethod::Post, &value)?;
        risk = risk.max(validated.risk);
        management |= validated.contains_management();
        items.push(BatchItem::new(value));
    }
    raw_change::authorize(server, (&identity, &host), (risk, input.confirm))?;
    if risk == Risk::Read {
        authorize_routers(&identity, Permission::Read, from_ref(&host))?;
        let values = items
            .iter()
            .map(|item| item.value.expose_for_send().expose_secret().clone())
            .collect();
        let responses = client(server, &host)
            .await?
            .batch(values)
            .await
            .map_err(|failure| map_rci(&failure.error))?;
        return Ok(reply_for(
            &identity,
            &host,
            batch_applied(&batch_values(responses), false, false, &[]),
        ));
    }
    let mut completion = None;
    let outcome = raw_change::run_completed(
        server,
        (&host, &identity, management.then_some(Permission::RawRci)),
        async |changes| {
            let result = changes
                .apply_batch(BatchChangeRequest::new(
                    items,
                    Vec::new(),
                    Permission::RawRci,
                    json!({ "validated": true }),
                ))
                .await
                .map_err(map_workflow)?;
            let applied = result.applied_management_changes != 0;
            completion = Some(result);
            Ok(((), applied))
        },
    )
    .await;
    let Some(result) = completion else {
        return outcome.and(Err(McpFailure::Internal));
    };
    let document = noting(
        reply_for(
            &identity,
            &host,
            batch_applied(
                &batch_values(result.responses),
                result.unsaved,
                result.persists_immediately,
                &result.persisted_paths,
            ),
        ),
        &result.audit,
    );
    match outcome {
        Ok(()) => Ok(document),
        Err(error) => Err(McpFailure::BatchFailSafeArmed {
            applied: matches!(error, McpFailure::ManagementAppliedFailSafeArmed),
            completion: Box::new(document),
        }),
    }
}

/// The per-item result values of a root batch.
fn batch_values(responses: Vec<Result<RciResponse, RciError>>) -> Vec<Value> {
    responses
        .into_iter()
        .map(|outcome| match outcome {
            Ok(response) => {
                json!({ "ok": true, "value": response.value, "statuses": statuses(&response) })
            }
            Err(error) => json!({ "ok": false, "error": map_rci(&error).code() }),
        })
        .collect()
}

/// Validates and applies one CLI line without saving.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: transmission can precede the workflow audit receipt and timer cleanup.
pub(crate) async fn cli_parse(server: &KccMcp, input: CliInput) -> Result<Value, McpFailure> {
    valid_host(&input.host)?;
    valid_text(&input.line, MAX_LINE_CHARS)?;
    let (identity, host) = server.authorize_host(Permission::RawRci, input.host)?;
    let mut raw_authorization = RawAuthorization::default();
    raw_authorization.raw_rci = identity.role.grants(Permission::RawRci);
    raw_authorization.admin_manage_routers = identity.role.grants(Permission::ManageRouters);
    let preliminary =
        preliminary_risk(|catalog| catalog.validate_cli(&input.line, raw_authorization))?;
    raw_change::authorize(server, (&identity, &host), (preliminary, input.confirm))?;
    let catalog = server.catalog(host.as_str()).await?;
    let validated = catalog
        .validate_cli(&input.line, raw_authorization)
        .map_err(|issues| {
            tracing::warn!(host = host.as_str(), ?issues, "MCP CLI validation failed");
            McpFailure::ValidationFailed
        })?;
    if validated.unvalidated {
        authorize_routers(&identity, Permission::ManageRouters, from_ref(&host))?;
    }
    raw_change::authorize(
        server,
        (&identity, &host),
        (validated.risk.max(preliminary), input.confirm),
    )?;
    let persistence = (
        validated.persists_immediately,
        validated.persisted_paths.clone(),
    );
    let result = raw_change::run(
        server,
        (
            &host,
            &identity,
            validated
                .contains_management()
                .then_some(Permission::RawRci),
        ),
        async |changes| {
            changes
                .apply_cli(CliChangeRequest::new(
                    vec![
                        ValidatedCli::new(input.line, validated)
                            .map_err(|_error| McpFailure::ValidationFailed)?,
                    ],
                    Vec::new(),
                    Permission::RawRci,
                    json!({ "validated": true }),
                ))
                .await
                .map_err(map_workflow)
        },
    )
    .await?;
    Ok(noting(
        reply_for(
            &identity,
            &host,
            cli_applied(result.responses, result.unsaved, persistence),
        ),
        &result.audit,
    ))
}
