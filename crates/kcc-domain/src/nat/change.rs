//! Catalog-validated NAT mutations with fresh configuration verification.

use alloc::{format, vec};

use kcc_app::workflow::{
    ChangeSet, CliChangeRequest, CliChangeResult, CliCommand as ValidatedCli, WorkflowError,
};
use kcc_catalog::{Risk, ValidatedRequest};
use serde_json::{Map, Value, json};

use super::{
    model::{ConfiguredRule, ForwardTarget, PortForward},
    read, removal,
};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx,
    planning::plan_one,
    request_words::{field_word, negated},
    verification,
};

/// Plans adding one static forwarding rule.
///
/// # Errors
///
/// Returns an error when the catalog refuses a planned request
/// ([`DomainError::Validation`]).
#[inline]
pub fn plan_add_forward(router: &RouterCtx, rule: &PortForward) -> Result<ChangeOp> {
    plan_forward(router, rule, false)
}

/// Plans removing exactly one static forwarding rule.
///
/// # Errors
///
/// Returns an error when the catalog refuses a planned request
/// ([`DomainError::Validation`]).
#[inline]
pub fn plan_remove_forward(router: &RouterCtx, rule: &PortForward) -> Result<ChangeOp> {
    plan_forward(router, rule, true)
}

/// Plans enabling NAT on one interface.
///
/// # Errors
///
/// Returns an error when the catalog refuses a planned request
/// ([`DomainError::Validation`]).
#[inline]
pub fn plan_add_interface(router: &RouterCtx, interface: &str) -> Result<ChangeOp> {
    plan_one(
        router,
        "ip nat",
        &json!({"interface":interface}),
        Risk::Write,
    )
}

/// Plans disabling NAT on one interface.
///
/// # Errors
///
/// Returns an error when the catalog refuses a planned request
/// ([`DomainError::Validation`]).
#[inline]
pub fn plan_remove_interface(router: &RouterCtx, interface: &str) -> Result<ChangeOp> {
    plan_one(
        router,
        "ip nat",
        &json!({"interface":interface,"no":true}),
        Risk::Write,
    )
}

/// Refuses the removal `operation` plans unless `rows` hold exactly one row with its words.
///
/// `rows` are the forwards the router lists. This is the check [`apply`] makes before it sends
/// the removal, for a page that wants to say why a removal cannot be sent before it asks.
///
/// # Errors
///
/// Returns [`DomainError::NatEntryAbsent`] when no row has the words of the removal,
/// [`DomainError::ItemAmbiguous`] when another row has them too or its words extend them, and
/// [`DomainError::InvalidResponse`] when `operation` plans no request.
#[inline]
pub fn check_forward_removal(operation: &ChangeOp, rows: &[ConfiguredRule]) -> Result<()> {
    let validated = operation
        .requests
        .first()
        .ok_or(DomainError::InvalidResponse)?;
    let words: Vec<Vec<String>> = rows.iter().map(ConfiguredRule::words).collect();
    removal::resolve(&words, &row_words(&render(validated)))
}

/// Applies a NAT plan and verifies the exact command against a fresh `show rc` read.
///
/// A removal is sent only when the router lists exactly one row with the words of its line
/// (a row's words are its `command`, or its named members in the order of the line, after the
/// command path) and no other row's words start with them, since a `no` line may remove every
/// row it is the beginning of. A removal of a row the router does not list is refused before
/// anything is sent. After a removal the router is read again: the row must be gone and every
/// other row must still be listed. The rows a removal took besides its own are not restored.
///
/// # Errors
///
/// Returns an error when the change workflow fails: dispatch, read-back or audit
/// ([`DomainError::Workflow`]), when a reply or a plan does not have the expected shape
/// ([`DomainError::InvalidResponse`]), when a removal names a row the router does not list
/// ([`DomainError::NatEntryAbsent`]), when it names more than one row or a row another row
/// extends ([`DomainError::ItemAmbiguous`]), or when the read-back does not show the change or
/// shows a row of the router gone that the removal did not name
/// ([`WorkflowError::VerificationFailed`]).
// NOT cancel-safe: cancelled after the CLI request is sent, the router stays changed
// and the read-back verification never runs.
#[inline]
pub async fn apply(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    operation: &ChangeOp,
) -> Result<CliChangeResult> {
    let validated = operation
        .requests
        .first()
        .ok_or(DomainError::InvalidResponse)?;
    let line = render(validated);
    let tail = row_words(&line);
    let removing = validated.value().get("no") == Some(&Value::Bool(true));
    let forward = validated.path == "ip static";
    let before = if removing {
        let rows = listed(router, forward).await?;
        removal::resolve(&rows, &tail)?;
        rows
    } else {
        Vec::new()
    };
    let result = changes
        .apply_cli(verification::complete(CliChangeRequest::new(
            vec![ValidatedCli::new(line.clone(), validated.clone())?],
            Vec::new(),
            operation.permission,
            json!({"domain":"nat"}),
        ))?)
        .await?;
    let after = listed(router, forward).await?;
    let present = after.contains(&tail);
    let lost = if removing {
        removal::others_lost(&before, &after, &tail)
    } else {
        0
    };
    if lost > 0 {
        tracing::error!(lost, "a NAT removal also removed rows it did not name");
    }
    if present == removing || lost > 0 {
        return Err(WorkflowError::VerificationFailed {
            field: format!("/{}", validated.path.replace(' ', "/")),
        }
        .into());
    }
    Ok(result)
}

/// The words of every forwarding rule (or translated interface) the router lists, one list per
/// row, after the command path.
///
/// # Errors
///
/// Returns the read's error ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
async fn listed(router: &RouterCtx, forward: bool) -> Result<Vec<Vec<String>>> {
    let rows = if forward {
        read::running_forwards(router).await?
    } else {
        read::interfaces(router).await?
    };
    Ok(rows.iter().map(ConfiguredRule::words).collect())
}

/// Plans adding or removing one static forwarding rule.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog refuses the request.
fn plan_forward(router: &RouterCtx, rule: &PortForward, remove: bool) -> Result<ChangeOp> {
    let mut body = rule.network.as_ref().map_or_else(
        || json!({"interface":rule.interface}),
        |(address, mask)| json!({"address":address,"mask":mask}),
    );
    let fields = body.as_object_mut().ok_or(DomainError::InvalidResponse)?;
    if let Some(protocol) = rule.protocol {
        insert(fields, "protocol", json!(protocol.name()));
    }
    if let Some(port) = rule.port {
        insert(fields, "port", json!(port));
    }
    if let Some(port) = rule.end_port {
        insert(fields, "end-port", json!(port));
    }
    match &rule.target {
        ForwardTarget::Address(address) => insert(fields, "to-address", json!(address)),
        ForwardTarget::Host(host) => insert(fields, "to-host", json!(host)),
        ForwardTarget::Interface(interface) => insert(fields, "to-interface", json!(interface)),
    }
    if let Some(port) = rule.to_port {
        insert(fields, "to-port", json!(port));
    }
    if remove {
        insert(fields, "no", json!(true));
    }
    plan_one(router, "ip static", &body, Risk::Write)
}

/// The words of the row the CLI `line` names, after its command path, as a router lists the
/// row; a leading `no` is not one of them.
fn row_words(line: &str) -> Vec<String> {
    line.strip_prefix("no ")
        .unwrap_or(line)
        .split_whitespace()
        .skip(2)
        .map(ToOwned::to_owned)
        .collect()
}

/// The CLI line of one validated NAT request.
fn render(request: &ValidatedRequest) -> String {
    let value = request.value();
    let mut words = vec![request.path.clone()];
    for field in ["protocol", "interface", "address", "mask", "port"] {
        words.extend(field_word(value, field));
    }
    if let Some(end) = value.get("end-port") {
        words.push("through".to_owned());
        words.push(end.to_string());
    }
    for field in ["to-address", "to-host", "to-interface", "to-port"] {
        words.extend(field_word(value, field));
    }
    negated(value, words.join(" "))
}

/// Inserts `value` as the member `name` of `fields`.
fn insert(fields: &mut Map<String, Value>, name: &str, value: Value) {
    drop(fields.insert(name.to_owned(), value));
}
